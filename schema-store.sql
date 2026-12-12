-- I01-C01 bootstrap store schema; fresh isolated SQLite stores ONLY.
-- No live migration, provider enablement, or store upgrade; stores of other
-- schema versions are discarded.
-- circle_id is the Provider-assigned CircleID from the namespace record, never a
-- descriptor field. No CircleID tombstone or lifetime ceiling (CP-FP-001 §6.3, RL-001 §6).
-- Install in a native atomic initialization cut, not per request.
-- All private operations still require the authenticated/qualified transaction
-- policy; structural constraints are not authorization or actual conformance.
-- Version registry is local implementation metadata, not protocol or authority state.
-- Never use PRAGMA user_version on SQLite-backed Durable Objects.
CREATE TABLE circlepost_schema_migrations (
  version TEXT PRIMARY KEY,
  schema_sha256 TEXT NOT NULL CHECK (length(schema_sha256)=64 AND schema_sha256 NOT GLOB '*[^0-9a-f]*'),
  catalog_sql TEXT NOT NULL
);

-- Sequence strings are not lexically sortable unless a separate order key is used;
-- implementation MUST use exact numeric comparison / an order-preserving key, not raw text order.

CREATE TABLE circle_meta (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  circle_state TEXT NOT NULL CHECK (circle_state IN ('pending', 'active', 'closed')),
  circle_id TEXT NOT NULL UNIQUE,
  formation_id TEXT NOT NULL,
  formation_profile TEXT NOT NULL CHECK (formation_profile = 'circlepost-formation-async-v1'),
  provider_origin TEXT NOT NULL,
  -- One immutable selected origin offer; no separate offer/authority table.
  retention_seconds INTEGER NOT NULL CHECK (typeof(retention_seconds)='integer' AND retention_seconds BETWEEN 86461 AND 7776000),
  max_retained_messages INTEGER NOT NULL CHECK (typeof(max_retained_messages)='integer' AND max_retained_messages BETWEEN 1 AND 9007199254740991),
  max_retained_payload_bytes INTEGER NOT NULL CHECK (typeof(max_retained_payload_bytes)='integer' AND max_retained_payload_bytes BETWEEN 65536 AND 9007199254740991),
  data_requests_per_member_per_minute INTEGER NOT NULL CHECK (typeof(data_requests_per_member_per_minute)='integer' AND data_requests_per_member_per_minute BETWEEN 1 AND 187649984473770),
  control_requests_per_member_per_minute INTEGER NOT NULL CHECK (typeof(control_requests_per_member_per_minute)='integer' AND control_requests_per_member_per_minute BETWEEN 1 AND 187649984473770),
  new_appends_per_member_per_day INTEGER NOT NULL CHECK (typeof(new_appends_per_member_per_day)='integer' AND new_appends_per_member_per_day BETWEEN 1 AND 1125899906842623),
  max_live_circles INTEGER NOT NULL CHECK (typeof(max_live_circles)='integer' AND max_live_circles BETWEEN 1 AND 9007199254740991),
  creator_member_id TEXT NOT NULL,
  formation_issued_at INTEGER NOT NULL CHECK (typeof(formation_issued_at)='integer' AND formation_issued_at BETWEEN 0 AND 253402213798),
  formation_expires_at INTEGER NOT NULL CHECK (typeof(formation_expires_at)='integer' AND formation_expires_at BETWEEN 86400 AND 253402300198 AND formation_expires_at - formation_issued_at = 86400),
  formation_outcome TEXT NOT NULL CHECK (formation_outcome IN ('pending','activated','aborted','expired')),
  formation_abort_member_id TEXT,
  formation_context_commitment TEXT NOT NULL,
  formation_descriptor_jcs BLOB NOT NULL,
  roster_commitment TEXT NOT NULL,
  head_sequence TEXT NOT NULL DEFAULT '0' CHECK (typeof(head_sequence)='text' AND length(head_sequence) BETWEEN 1 AND 20 AND head_sequence NOT GLOB '*[^0-9]*' AND (head_sequence='0' OR substr(head_sequence,1,1) BETWEEN '1' AND '9') AND (length(head_sequence)<20 OR head_sequence<='18446744073709551614')),
  retention_floor TEXT NOT NULL DEFAULT '1' CHECK (typeof(retention_floor)='text' AND length(retention_floor) BETWEEN 1 AND 20 AND retention_floor NOT GLOB '*[^0-9]*' AND (substr(retention_floor,1,1) BETWEEN '1' AND '9') AND (length(retention_floor)<20 OR retention_floor<='18446744073709551615')),
  created_at TEXT NOT NULL,
  closed_at INTEGER,
  final_head TEXT,
  retained_message_count INTEGER NOT NULL DEFAULT 0 CHECK (typeof(retained_message_count)='integer' AND retained_message_count BETWEEN 0 AND max_retained_messages),
  retained_payload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (typeof(retained_payload_bytes)='integer' AND retained_payload_bytes BETWEEN 0 AND max_retained_payload_bytes),
  last_retention_second INTEGER NOT NULL DEFAULT 0 CHECK (typeof(last_retention_second)='integer' AND last_retention_second BETWEEN 0 AND 253402300799),
  -- Divide the safe integer bound before multiplication. The operands and
  -- their sum are exactly representable; no SQLite REAL overflow fallback.
  CHECK (data_requests_per_member_per_minute <= 187649984473770 - control_requests_per_member_per_minute),
  CHECK (circle_id <> formation_id),
  CHECK (
    (circle_state='closed' AND formation_outcome='activated'
     AND typeof(closed_at)='integer' AND closed_at BETWEEN 0 AND 253402300799-retention_seconds
     AND final_head IS NOT NULL AND final_head=head_sequence
     AND (final_head='0' OR (substr(final_head,1,1) BETWEEN '1' AND '9' AND final_head NOT GLOB '*[^0-9]*')))
    OR
    (NOT (circle_state='closed' AND formation_outcome='activated') AND closed_at IS NULL AND final_head IS NULL)
  ),
  CHECK ((circle_state = 'pending' AND formation_outcome = 'pending') OR (circle_state = 'active' AND formation_outcome = 'activated') OR (circle_state = 'closed' AND formation_outcome IN ('activated','aborted','expired')))
);

CREATE TABLE members (
  member_id TEXT PRIMARY KEY,
  initial_key_id TEXT NOT NULL,
  member_state TEXT NOT NULL CHECK (member_state IN ('pending', 'active', 'departed'))
);

-- One or more Circle-local Ed25519 authorization public keys per Member.
-- The corresponding private key is never stored by the Provider.
-- Fixed UTC-window counters, scoped only to this Circle's Member.
-- Proof counters and nonce admission commit together; daily new-message count
-- and append commit together. Rollovers require trusted nonregressing time.
CREATE TABLE member_resource_windows (
  member_id TEXT PRIMARY KEY,
  minute_bucket INTEGER NOT NULL CHECK (typeof(minute_bucket)='integer' AND minute_bucket>=0),
  data_count INTEGER NOT NULL CHECK (typeof(data_count)='integer' AND data_count BETWEEN 0 AND 9007199254740991),
  control_count INTEGER NOT NULL CHECK (typeof(control_count)='integer' AND control_count BETWEEN 0 AND 9007199254740991),
  day_bucket INTEGER NOT NULL CHECK (typeof(day_bucket)='integer' AND day_bucket>=0),
  new_appends INTEGER NOT NULL CHECK (typeof(new_appends)='integer' AND new_appends BETWEEN 0 AND 9007199254740991),
  FOREIGN KEY (member_id) REFERENCES members(member_id)
);

CREATE TABLE member_authorization_keys (
  member_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  algorithm TEXT NOT NULL CHECK (algorithm = 'ed25519'),
  public_key BLOB NOT NULL CHECK (typeof(public_key)='blob' AND length(public_key) = 32),
  key_state TEXT NOT NULL CHECK (key_state IN ('pending', 'active', 'retired', 'revoked', 'expired')),
  registered_at TEXT NOT NULL,
  activated_at TEXT,
  retired_at TEXT,
  PRIMARY KEY (member_id, key_id),
  FOREIGN KEY (member_id) REFERENCES members(member_id)
);

CREATE UNIQUE INDEX one_active_authorization_key_per_member
  ON member_authorization_keys(member_id) WHERE key_state = 'active';

-- AC-03: one Circle database; uniqueness across every retained lifetime key,
-- not a global index. Strict Ed25519 point validation belongs to the provider.
CREATE UNIQUE INDEX unique_circle_authorization_public_key
  ON member_authorization_keys(public_key);
CREATE TRIGGER authorization_key_identity_immutable
BEFORE UPDATE ON member_authorization_keys
WHEN NEW.member_id IS NOT OLD.member_id OR NEW.key_id IS NOT OLD.key_id OR
     NEW.public_key IS NOT OLD.public_key OR NEW.algorithm IS NOT OLD.algorithm OR
     NEW.registered_at IS NOT OLD.registered_at
BEGIN
  SELECT RAISE(ABORT, 'authorization key identity/material immutable');
END;

-- Initial confirmation is distinct from mutable key lifecycle.
CREATE TABLE formation_confirmations (
  member_id TEXT PRIMARY KEY,
  initial_key_id TEXT NOT NULL,
  formation_id TEXT NOT NULL,
  roster_commitment TEXT NOT NULL,
  confirmed_at INTEGER NOT NULL,
  FOREIGN KEY (member_id, initial_key_id) REFERENCES member_authorization_keys(member_id, key_id)
);

-- Implementation MUST serialize final confirmation/activation, abort and expiry.
-- Keep immutable formation metadata and initial public keys for the terminal
-- receipt window. Logical retirement removes every Circle row; no tombstone.

CREATE TABLE authorization_key_rotations (
  member_id TEXT NOT NULL,
  new_key_id TEXT NOT NULL,
  old_key_id TEXT NOT NULL,
  rotation_state TEXT NOT NULL CHECK (rotation_state IN ('pending', 'confirmed', 'expired', 'cancelled')),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  confirmed_at TEXT,
  PRIMARY KEY (member_id, new_key_id),
  FOREIGN KEY (member_id, new_key_id) REFERENCES member_authorization_keys(member_id, key_id),
  FOREIGN KEY (member_id, old_key_id) REFERENCES member_authorization_keys(member_id, key_id)
);

CREATE UNIQUE INDEX one_pending_authorization_key_rotation_per_member
  ON authorization_key_rotations(member_id) WHERE rotation_state = 'pending';

-- Ordinary Leave receipt: one per departed Member, exact authorizing key.
-- Immutable Circle closure metadata plus this row reconstructs the exact receipt.
-- Verification metadata is retained through the strict window; receipt rows may
-- be pruned later, but never restore access; the Provider never reissues a CircleID.
CREATE TABLE leave_receipts (
  member_id TEXT PRIMARY KEY,
  authorizing_key_id TEXT NOT NULL,
  departed_at INTEGER NOT NULL CHECK (departed_at BETWEEN 0 AND 253402214399),
  receipt_expires_at INTEGER NOT NULL CHECK (receipt_expires_at=departed_at+86400),
  FOREIGN KEY (member_id, authorizing_key_id) REFERENCES member_authorization_keys(member_id, key_id)
);

CREATE TABLE request_nonces (
  member_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL CHECK (typeof(expires_at)='integer' AND expires_at BETWEEN 1 AND 253402300799),
  consumed_at INTEGER NOT NULL CHECK (typeof(consumed_at)='integer' AND consumed_at BETWEEN 0 AND 253402300799 AND expires_at > consumed_at AND expires_at-consumed_at <= 300),
  PRIMARY KEY (member_id, key_id, nonce),
  FOREIGN KEY (member_id, key_id) REFERENCES member_authorization_keys(member_id, key_id)
);

CREATE INDEX request_nonce_expiry ON request_nonces(expires_at);

CREATE TABLE messages (
  sequence TEXT PRIMARY KEY NOT NULL CHECK (typeof(sequence)='text' AND length(sequence) BETWEEN 1 AND 20 AND sequence NOT GLOB '*[^0-9]*' AND (substr(sequence,1,1) BETWEEN '1' AND '9') AND (length(sequence)<20 OR sequence<='18446744073709551614')),
  sender_member_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  payload BLOB NOT NULL CHECK (typeof(payload)='blob' AND length(payload) BETWEEN 1 AND 65536),
  payload_sha256 TEXT NOT NULL,
  -- Integer UTC acceptance second; wire uses canonical RFC 3339 UTC.
  stored_at INTEGER NOT NULL CHECK (typeof(stored_at)='integer' AND stored_at BETWEEN 0 AND 253402300799),
  UNIQUE (sender_member_id, message_id),
  FOREIGN KEY (sender_member_id) REFERENCES members(member_id)
);

CREATE INDEX message_retention_time ON messages(stored_at);
CREATE INDEX message_sequence_order ON messages(length(sequence), sequence);

-- CDA-D03 candidate: no bootstrap mailbox, Welcome storage or recipient cursor.

-- Only protected token envelopes. Root secrets and token-derived indexes
-- MUST NOT be stored here. Generation is replaced on every accepted PUT;
-- rewrap preserves generation and uses exact old envelope/version CAS.
CREATE TABLE push_subscriptions (
  subscription_id TEXT PRIMARY KEY CHECK (length(subscription_id)=22 AND subscription_id NOT GLOB '*[^A-Za-z0-9_-]*' AND substr(subscription_id,22,1) IN ('A','Q','g','w')),
  member_id TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('apns', 'fcm')),
  token_protected BLOB NOT NULL CHECK (typeof(token_protected)='blob' AND length(token_protected)=4159 AND substr(token_protected,1,1)=X'01'),
  notification_mode TEXT NOT NULL CHECK (notification_mode IN ('generic-alert','background-wakeup')),
  updated_at TEXT NOT NULL,
  generation TEXT NOT NULL CHECK (length(generation)=22 AND generation NOT GLOB '*[^A-Za-z0-9_-]*' AND substr(generation,22,1) IN ('A','Q','g','w')),
  key_version INTEGER NOT NULL CHECK (typeof(key_version)='integer' AND key_version BETWEEN 1 AND 9007199254740991),
  audience_id TEXT NOT NULL CHECK (length(audience_id)=22 AND audience_id NOT GLOB '*[^A-Za-z0-9_-]*' AND substr(audience_id,22,1) IN ('A','Q','g','w')),
  UNIQUE (member_id, subscription_id),
  FOREIGN KEY (member_id) REFERENCES members(member_id)
);

-- Structural backstops only; transactional policy and proof verification are
-- still required by CP-CL-001. Retention may delete messages/advance floor.
CREATE TRIGGER terminal_circle_immutable
BEFORE UPDATE ON circle_meta
WHEN OLD.circle_state='closed' AND (
  NEW.circle_state IS NOT OLD.circle_state OR
  NEW.formation_outcome IS NOT OLD.formation_outcome OR
  NEW.head_sequence IS NOT OLD.head_sequence OR
  NEW.closed_at IS NOT OLD.closed_at OR NEW.final_head IS NOT OLD.final_head OR
  NEW.circle_id IS NOT OLD.circle_id OR NEW.formation_id IS NOT OLD.formation_id OR
  NEW.roster_commitment IS NOT OLD.roster_commitment OR
  NEW.formation_context_commitment IS NOT OLD.formation_context_commitment OR
  NEW.formation_descriptor_jcs IS NOT OLD.formation_descriptor_jcs
)
BEGIN
  SELECT RAISE(ABORT, 'terminal Circle facts are immutable');
END;

CREATE TRIGGER append_requires_active_circle
BEFORE INSERT ON messages
WHEN (SELECT circle_state FROM circle_meta WHERE singleton=1) IS NOT 'active'
BEGIN
  SELECT RAISE(ABORT, 'append requires active Circle');
END;

CREATE TRIGGER leave_receipt_immutable
BEFORE UPDATE ON leave_receipts
BEGIN
  SELECT RAISE(ABORT, 'leave receipt is immutable');
END;

-- CP-RT-001 backstops. Atomic prefix planning, trusted time and safe retirement
-- remain transaction-policy obligations. These do not prove physical erasure.
CREATE TRIGGER retention_time_nonregression
BEFORE UPDATE OF last_retention_second ON circle_meta
WHEN NEW.last_retention_second < OLD.last_retention_second
BEGIN
  SELECT RAISE(ABORT, 'retention time must not regress');
END;
CREATE TRIGGER message_row_immutable
BEFORE UPDATE ON messages
BEGIN
  SELECT RAISE(ABORT, 'accepted message is immutable');
END;
CREATE TRIGGER retention_floor_nonregression
BEFORE UPDATE OF retention_floor ON circle_meta
WHEN length(NEW.retention_floor)<length(OLD.retention_floor)
  OR (length(NEW.retention_floor)=length(OLD.retention_floor) AND NEW.retention_floor<OLD.retention_floor)
BEGIN
  SELECT RAISE(ABORT, 'retention floor must not regress');
END;

-- CP-RL-001 logical quota backstops. Application policy MUST first purge
-- eligible rows, compute retry delay and verify authorization, namespace live slot and physical headroom.
-- No quota trigger deletes an existing message or key.
CREATE TRIGGER roster_capacity
BEFORE INSERT ON members
WHEN (SELECT count(*) FROM members)>=8
BEGIN
  SELECT RAISE(ABORT, 'roster capacity');
END;
CREATE TRIGGER key_lifetime_capacity
BEFORE INSERT ON member_authorization_keys
WHEN (SELECT count(*) FROM member_authorization_keys WHERE member_id=NEW.member_id)>=64
BEGIN
  SELECT RAISE(ABORT, 'key lifetime capacity');
END;
CREATE UNIQUE INDEX one_push_subscription_per_member ON push_subscriptions(member_id);
CREATE TRIGGER retained_message_accounting_insert
AFTER INSERT ON messages
BEGIN
  UPDATE circle_meta SET retained_message_count=retained_message_count+1,
    retained_payload_bytes=retained_payload_bytes+length(NEW.payload) WHERE singleton=1;
END;
CREATE TRIGGER retained_message_accounting_delete
AFTER DELETE ON messages
BEGIN
  UPDATE circle_meta SET retained_message_count=retained_message_count-1,
    retained_payload_bytes=retained_payload_bytes-length(OLD.payload) WHERE singleton=1;
END;
CREATE TRIGGER member_resource_windows_nonregression
BEFORE UPDATE ON member_resource_windows
WHEN NEW.minute_bucket<OLD.minute_bucket OR NEW.day_bucket<OLD.day_bucket
  OR (NEW.minute_bucket=OLD.minute_bucket AND (NEW.data_count<OLD.data_count OR NEW.control_count<OLD.control_count))
  OR (NEW.day_bucket=OLD.day_bucket AND NEW.new_appends<OLD.new_appends)
BEGIN
  SELECT RAISE(ABORT, 'resource windows must not regress');
END;

-- Structural backstops only; verify crypto, ownership, active state, current
-- write version, exact CAS and adapter admission in serialized policy.
CREATE TRIGGER push_requires_active_circle_insert
BEFORE INSERT ON push_subscriptions
WHEN (SELECT circle_state FROM circle_meta WHERE singleton=1) IS NOT 'active'
  OR (SELECT member_state FROM members WHERE member_id=NEW.member_id) IS NOT 'active'
BEGIN
  SELECT RAISE(ABORT, 'Push requires active Circle and Member');
END;
CREATE TRIGGER push_requires_active_circle_update
BEFORE UPDATE ON push_subscriptions
WHEN (SELECT circle_state FROM circle_meta WHERE singleton=1) IS NOT 'active'
  OR (SELECT member_state FROM members WHERE member_id=NEW.member_id) IS NOT 'active'
  OR NEW.member_id IS NOT OLD.member_id OR NEW.subscription_id IS NOT OLD.subscription_id
  OR NEW.key_version<OLD.key_version
  OR (NEW.generation=OLD.generation AND (
    NEW.platform IS NOT OLD.platform OR NEW.notification_mode IS NOT OLD.notification_mode
    OR NEW.audience_id IS NOT OLD.audience_id OR NEW.updated_at IS NOT OLD.updated_at
    OR NEW.key_version<=OLD.key_version
  ))
BEGIN
  SELECT RAISE(ABORT, 'invalid Push replacement or rewrap');
END;

-- Origin offer and configured storage backstops.
-- A trusted first-provision transaction inserts these facts with initial state
-- and proof; no default offer, upgrade, replacement or separate pin write.
CREATE TRIGGER circle_offer_initial_insert
BEFORE INSERT ON circle_meta
WHEN EXISTS(SELECT 1 FROM circle_meta)
BEGIN
  SELECT RAISE(ABORT, 'Circle state cannot be replaced');
END;

CREATE TRIGGER circle_offer_immutable
BEFORE UPDATE ON circle_meta
WHEN NEW.provider_origin IS NOT OLD.provider_origin OR
  NEW.retention_seconds IS NOT OLD.retention_seconds OR
  NEW.max_retained_messages IS NOT OLD.max_retained_messages OR
  NEW.max_retained_payload_bytes IS NOT OLD.max_retained_payload_bytes OR
  NEW.data_requests_per_member_per_minute IS NOT OLD.data_requests_per_member_per_minute OR
  NEW.control_requests_per_member_per_minute IS NOT OLD.control_requests_per_member_per_minute OR
  NEW.new_appends_per_member_per_day IS NOT OLD.new_appends_per_member_per_day OR
  NEW.max_live_circles IS NOT OLD.max_live_circles
BEGIN
  SELECT RAISE(ABORT, 'origin offer is immutable');
END;

-- Scope and fixed-size accounting already live in the existing Circle row.
-- Subtraction checks avoid an addition above the exact safe-integer range.
-- The operation transaction must independently enforce expiry, quota/error
-- precedence, exact retry, resource reconciliation and qualified time/state.
CREATE TRIGGER configured_message_admission
BEFORE INSERT ON messages
WHEN NOT EXISTS (
  SELECT 1 FROM circle_meta WHERE singleton=1
    AND NEW.stored_at <= 253402300799-retention_seconds
    AND retained_message_count < max_retained_messages
    AND length(NEW.payload) <= max_retained_payload_bytes-retained_payload_bytes
)
BEGIN
  SELECT RAISE(ABORT, 'configured message capacity or expiry horizon');
END;

CREATE TRIGGER configured_member_windows_insert
BEFORE INSERT ON member_resource_windows
WHEN NOT EXISTS (
  SELECT 1 FROM circle_meta WHERE singleton=1
    AND NEW.data_count <= data_requests_per_member_per_minute
    AND NEW.control_count <= control_requests_per_member_per_minute
    AND NEW.new_appends <= new_appends_per_member_per_day
)
BEGIN
  SELECT RAISE(ABORT, 'configured member resource window');
END;

CREATE TRIGGER configured_member_windows_update
BEFORE UPDATE ON member_resource_windows
WHEN NOT EXISTS (
  SELECT 1 FROM circle_meta WHERE singleton=1
    AND NEW.data_count <= data_requests_per_member_per_minute
    AND NEW.control_count <= control_requests_per_member_per_minute
    AND NEW.new_appends <= new_appends_per_member_per_day
)
BEGIN
  SELECT RAISE(ABORT, 'configured member resource window');
END;

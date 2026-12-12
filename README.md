# CirclePost-Cloudflare

**A CirclePost Delivery Service on Cloudflare Workers and SQLite-backed Durable Objects. A deployment example, not part of the specification.**

| Item | Value |
|---|---|
| Targets | [CirclePost-Spec](https://github.com/ThorFuchs/CirclePost-Spec) edition 0.1.0-draft.23 |
| State | fail-closed scaffold; the Worker answers every assigned `/v1` route with 501. Not conformant, not deployed |
| Other implementations | [CirclePost-Server](https://github.com/ThorFuchs/CirclePost-Server) (self-hosted) |
| Clients | [CirclePost-SDK](https://github.com/ThorFuchs/CirclePost-SDK) |

## Contents

| Path | What it is |
|---|---|
| `src/` | Worker, Durable Object shell and the Delivery Service components (HTTP authentication, delivery store, formation, admission, push protection, policies) |
| `schema.sql`, `schema-store.sql` | SQLite schemas; `src/schema-text.mjs` is generated from `schema-store.sql` |
| `local-provider/` | Local Delivery Service harness: the components in `src/` over real HTTP/1.1 on 127.0.0.1, for SDK interop runs |
| `backup-lab/` | Persistent SQLite backup lab (design witness) |
| `tests/` | Scaffold and storage tests |
| `vendor/circlepost-spec/` | Pinned test vectors from CirclePost-Spec |
| `docs/` | Cloudflare-specific deployment notes, such as Cloudflare Access in front of the Worker |

The specification also keeps executable reference models of the policies and the SQLite schema in its `conformance/` directory; those are the normative design witnesses. The copies here are this implementation.

## Test

Node 22.16 or later.

    npm test
    npm run local:selftest

Run the local harness for SDK interop:

    stage="$(local-provider/stage.sh)"
    node "$stage/local-provider/server.mjs" --origin https://delivery.example:8443 --port 0 --control-port 0

## Boundaries

No routes, zones, secrets or production environment are configured. Do not deploy this scaffold or use it for real Circle data. No conformance or qualification is claimed. Platform qualification (durability, restore controls, clock) is the operator's obligation under CP-BR-001.

## History

Up to edition 0.1.0-draft.22 this code lived in `providers/cloudflare/` of the specification repository (then Circle-Delivery-API), and this repository (then CircleCloudflare) held a deterministic export of it. Erratum CP-E01 moved the implementation here; the earlier export is in this repository's history.

# Local provider harness

**LOCAL TEST HARNESS ONLY — DO NOT DEPLOY.** This is the loopback-only local provider harness for client interop, not a provider deployment, public route, or a qualification of the candidate components. No conformance claim follows from any run. Every catalogue case stays NOT_RUN. `deployable-selftest.mjs` is the exception in what it runs: the deployable Worker itself.

## What it serves

`server.mjs` takes the candidate components unchanged from `src` and serves them over real HTTP/1.1 on `127.0.0.1`:

- `NamespaceAdmission` (`namespace-admission.mjs`): first provision and CircleID custody (reserved → committed).
- `DeliveryStore` (`delivery-store.mjs`): proof verification and admission (`http-auth.mjs`), activation and abort, head, append, fetch, leave and key rotation, one store per Circle.
- Discovery: the CirclePost-Spec fixture `capabilities-core.json`, vendored in `vendor/circlepost-spec/`. The service offer is derived from it and never defaulted.
- Push is not offered. Its two routes answer `501 circlepost.feature_unavailable`, after the proof, membership, lifecycle, nonce and rate checks (CP-0001 §7.8).

Routing is `src/dispatch.mjs`. Target, headers, body bounds and proof syntax are checked before any lookup. A request without proof gets `401 circlepost.authentication_required` whether or not the Circle exists; a proof for a Circle that was never committed gets `401 circlepost.authentication_failed`.

## Runtimes

| `CIRCLEPOST_LOCAL_RUNTIME` | Host |
|---|---|
| `node` (default) | `server.mjs` in one Node process, storage through `node-storage.mjs` |
| `workerd` | `src/delivery-objects.mjs` in workerd, Cloudflare's Workers runtime: a Worker, one namespace Durable Object and one Durable Object per Circle, with native SQLite storage and private RPC between them |

Both use the same dispatch, the same component ownership (`src/executions.mjs`), command line, log lines and control routes, so a client run can be compared line by line. Set the variable for `stage.sh` and for `server.mjs`.

In workerd:
- `workerd/launch.mjs` bundles `workerd/worker.mjs`, writes a workerd configuration and starts the process. A TCP relay in front of it passes bytes through unchanged and keeps client connections open across a restart.
- Namespace genesis is a separate operator step on a socket that is closed again before the public one opens.
- The Worker reads the request target as received and does not repair it. Repeated header lines arrive joined; `src/request-view.mjs` counts a comma in a proof field as a duplicate, as CP-AP-001 §13 requires.
- `POST /clock` and `POST /restart` both replace the process.

This shows that the components work under the Durable Object storage and concurrency rules. It says nothing about the Cloudflare network edge, replication, failover, eviction under load or a qualified clock.

## Deliberate substitutions

These keep the harness local. Each one is a stand-in, not evidence of the real thing.

| Real target | Harness |
|---|---|
| TLS edge with a verifier view of the configured origin (CDA-D14) | Plain HTTP on the loopback interface. The external origin is configured (default `https://delivery.example:8443`). A `Host` that names the loopback listener is replaced by that origin's authority, as the edge would present it. The adapter flags of `RawIngress` are asserted by this harness, not qualified. |
| SQLite-backed Durable Objects on Cloudflare | Local workerd, or Node's built-in SQLite through a minimal storage shim (`node-storage.mjs`: `sql.exec().toArray()`, `transactionSync`, `sync`). It does not model replication, output gates, failover or the observed silent-rollback limitation. |
| Qualified clock | This host's wall clock, trusted as is. With `--control-port`, the clock is the wall clock plus a test offset that only moves forward. |
| Object restart after a fault | After a fault, the next request gets a fresh store or namespace execution. The restart audit of stored rows is finished before a request is served, in cuts of 128 rows. With `--control-port`, `POST /restart` drops every execution and storage handle and reopens from the files. |

## Test control

`--control-port N` starts a second listener on `127.0.0.1`. It is never part of the CirclePost surface: it serves no CirclePost route, and the CirclePost listener serves no control route.

- `POST /clock` with `{"advanceSeconds": n}` (n ≥ 0) moves the harness clock forward. It answers with `{offset, now}`. Retention expiry, closure deadlines and rotation expiry are evaluated by the unchanged components against this clock.
- `POST /restart` drops every provider execution and reopens storage from disk, like a process restart.
- `GET /clock` reads the clock.

Callers quiesce their CirclePost requests before a control request. Clients must follow the same offset, because proofs and MessageIDs carry times. Each control request is logged as one `{"kind":"control"}` line.

## Client admission (CP-CA-001)

`--admission <config.json>` enables the optional profile CP-CA-001 in both runtimes, with the configuration format of CirclePost-Server (see its README): the `clientAdmission` capability, `POST /v1/admission/tokens` with the `enrollment-token` attester, and one token per first provision. The profile is `src/client-admission.mjs`.

| | Node | workerd |
|---|---|---|
| Blind signing and token verification | OpenSSL (`admission.mjs`) | WebCrypto with Cloudflare's `RSA-RAW` extension (`src/workers-rsa.mjs`) |
| Issuance state: replay digests, per-minute and per-credential-day counters | `admission.sqlite` | an admission Durable Object |
| Spent tokens and the `newCirclesPerHour` window | the namespace store | the namespace Durable Object |

A token is spent in the same transaction that reserves the Circle. Credentials and redeemed tokens are never in the same store.

**Tokens are redeemed when a Circle is created, not on activation.** This is the owner's decision of 2026-12-22. CP-CA-001 §5.2 requires the spent-token insertion and the activation in one transaction, and here they belong to different objects. The configuration refuses `required` with `activation`, so it is never advertised.

The App Attest and Android attesters are not implemented. In workerd the issuer's private key is part of the local configuration file, readable by its owner only. A deployment makes its keys at the setup and keeps them in an object of their own (`src/setup.mjs`).

## Run

Use Node 22.19 or later (built-in SQLite) and npm. `stage.sh` copies exactly this checkout's `src/*.mjs` and the harness into a new temporary directory, installs `@noble/curves@2.4.0` there, and prints the directory:

    stage="$(local-provider/stage.sh)"
    node "$stage/local-provider/selftest.mjs"
    node "$stage/local-provider/server.mjs" --origin https://delivery.example:8443 --port 0 --control-port 0

The server prints one JSON line with the loopback address (and the control address, if enabled), then one line per answered request: method, target, status and the problem code. There are no payloads, keys or signatures in the log.

`selftest.mjs` covers only the unsigned edges: discovery, unknown Circle, an unsigned provision that reserves nothing, malformed targets, unassigned receipt and Welcome paths, and Push. It also checks that custody state survives `restart()` and exercises the control listener (clock forward only, restart, no CirclePost route there). `admission-selftest.mjs` checks issuance with an independent BigInt RFC 9474 client, and redemption: missing, altered, reused and concurrent tokens, a restart and the hourly limit. `signed-selftest.mjs` runs the signed paths in both runtimes with its own signer (`signed-client.mjs`): formation, replay and duplicate rejection, concurrent appends, restart with a long log, isolation of Circles, Push denials and leave. `limits-selftest.mjs` reaches the daily Append budget, the message and byte capacity of a Circle and the lifetime key budget with smaller limits (`--capabilities`), and checks that a large backlog of expired rows causes no refusals. `boundaries-selftest.mjs` runs every case of the shared CirclePost-Spec fixture `wire-boundaries.json` (CP-E09) against the store, the parsers and the schema. It enters at the store instead of HTTP and sets the clock and stored values directly (`boundary-host.mjs`), because no client reaches sequence 2^64-2 or the year 9999. `request-cases-selftest.mjs` runs the 181 requests of `http-request-cases.json` (CP-E10 to CP-E12) the same way, with the field lines exactly as listed: 154 signed requests against the store and 27 token issuances against the issuer. `cleanup-selftest.mjs` (workerd) lets time pass without a request and looks at the files afterwards: an unfinished formation, expired messages and a closed Circle are gone. `deployable-selftest.mjs` (workerd) runs `src/worker.mjs` with the bindings of `wrangler.toml` over HTTPS: closed before the setup, the setup, access codes, a restart, and twice `trial/check.mjs`. The full protocol with MLS is exercised by CirclePost-SDK `scripts/circle-s04-interop.sh <path to this checkout>`.

## Probes and case adapters of the specification

`scripts/conformance-probes.sh <checkout of CirclePost-Spec>` starts the harness in workerd, ends TLS in front of it with `tls-front.mjs`, and runs the 19 portable probes and the case adapters of the specification against it. The second report lists each Core case with what was observed, or why nothing was. CI does the same with the commit in `scripts/conformance-spec.commit`. The outcomes are observations of this harness, not of a deployment, and every catalogue case stays NOT_RUN.

## Run records

Interop run records of earlier harness revisions are preserved under the Git tag `cda-history-draft21`; they are not evidence for this edition.

NOT_RUN:
- any real TLS edge or Cloudflare deployment;
- the provider conformance catalogue.

# CirclePost-Cloudflare

**A CirclePost Delivery Service on Cloudflare Workers and SQLite-backed Durable Objects. A deployment example, not part of the specification.**

| Item | Value |
|---|---|
| Targets | [CirclePost-Spec](https://github.com/ThorFuchs/CirclePost-Spec) edition 0.1.0-draft.23 |
| State | The deployable Worker (`src/index.ts`) is a fail-closed scaffold and answers every assigned `/v1` route with 501. The Delivery Service itself runs locally, on Node and in workerd with Durable Objects. Not conformant, not deployed |
| Other implementations | [CirclePost-Server](https://github.com/ThorFuchs/CirclePost-Server) (self-hosted) |
| Clients | [CirclePost-SDK](https://github.com/ThorFuchs/CirclePost-SDK) |

## Contents

| Path | What it is |
|---|---|
| `src/` | Worker, Durable Object shell and the Delivery Service components (HTTP authentication, delivery store, formation, admission, push protection, policies) |
| `src/delivery-objects.mjs` | The Delivery Service as Worker plus Durable Objects: one namespace object per origin, one object per Circle. Used by the local workerd run only |
| `schema.sql`, `schema-store.sql` | SQLite schemas; `src/schema-text.mjs` is generated from `schema-store.sql` |
| `local-provider/` | Local Delivery Service harness: the components in `src/` over real HTTP/1.1 on 127.0.0.1, on Node or in workerd, for SDK interop runs |
| `backup-lab/` | Persistent SQLite backup lab (design witness) |
| `trial/` | Worker entry, configuration and check for a short trial on Cloudflare's network with synthetic data |
| `tests/` | Scaffold and storage tests |
| `vendor/circlepost-spec/` | Pinned test vectors from CirclePost-Spec |
| `docs/` | Cloudflare-specific deployment notes, such as Cloudflare Access in front of the Worker |

The specification also keeps executable reference models of the policies and the SQLite schema in its `conformance/` directory; those are the normative design witnesses. The copies here are this implementation.

## Test

Node 22.16 or later.

    npm test
    npm run local:selftest
    npm run workerd:selftest

Run the local harness for SDK interop:

    stage="$(local-provider/stage.sh)"
    node "$stage/local-provider/server.mjs" --origin https://delivery.example:8443 --port 0 --control-port 0

With `CIRCLEPOST_LOCAL_RUNTIME=workerd` set for both commands, the same surface runs in workerd, Cloudflare's Workers runtime. See [local-provider/README.md](local-provider/README.md).

## Boundaries

No routes, zones, secrets or production environment are configured. Do not deploy this scaffold or use it for real Circle data. No conformance or qualification is claimed. Platform qualification (durability, restore controls, clock) is the operator's obligation under CP-BR-001.

## History

Up to edition 0.1.0-draft.22 this code lived in `providers/cloudflare/` of the specification repository (then Circle-Delivery-API), and this repository (then CircleCloudflare) held a deterministic export of it. Erratum CP-E01 moved the implementation here; the earlier export is in this repository's history.

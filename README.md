<!-- circlepost-banner:start -->
<h1 align="center" id="circlepost-cloudflare">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/identity/dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/identity/light.svg">
    <img alt="CirclePost Cloudflare" src="docs/identity/light.png" width="100%">
  </picture>
</h1>
<!-- circlepost-banner:end -->

[![CI](https://github.com/ThorFuchs/CirclePost-Cloudflare/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/ThorFuchs/CirclePost-Cloudflare/actions/workflows/test.yml)
[![Protocol edition 0.1.0-draft.23](https://img.shields.io/badge/protocol-0.1.0--draft.23-9E1B5B.svg)](https://github.com/ThorFuchs/CirclePost-Spec)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**A CirclePost Delivery Service on Cloudflare Workers and SQLite-backed Durable Objects. A deployment example, not part of the specification.**

## What CirclePost is

CirclePost lets a small group of two to eight people exchange messages privately. Such a group is called a Circle. There are no accounts, phone numbers or directories: members meet by scanning a QR code or typing a short code. Messages are end-to-end encrypted with MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)). The server in between, the Delivery Service, stores the encrypted messages for a limited time and keeps them in order. It cannot read them.

## How the repositories fit together

```text
app + CirclePost-SDK  --- HTTPS /v1 --->  Delivery Service
encrypts and signs                        stores and orders encrypted messages
                                          (CirclePost-Server or CirclePost-Cloudflare)

CirclePost-Spec defines what both sides must do.
```

| Repository | Role |
|---|---|
| [CirclePost-Spec](https://github.com/ThorFuchs/CirclePost-Spec) | The protocol: normative text, OpenAPI, test vectors and conformance catalogue |
| [CirclePost-SDK](https://github.com/ThorFuchs/CirclePost-SDK) | The client side: a Rust core with Swift and Kotlin SDKs, and a demo chat |
| [CirclePost-Server](https://github.com/ThorFuchs/CirclePost-Server) | A self-hosted Delivery Service in Swift, and the Circle Monitor app for macOS |
| **CirclePost-Cloudflare** (this repository) | A Delivery Service on Cloudflare Workers and Durable Objects, as a deployment example |
| [CirclePost](https://github.com/ThorFuchs/CirclePost) | The start page, and the [Playground](https://thorfuchs.github.io/CirclePost/playground/): a Mac app that runs the server and several people in one window |

The specification decides. A change to the protocol starts there as a numbered [erratum](https://github.com/ThorFuchs/CirclePost-Spec/blob/main/spec/errata/README.md), and the implementations follow.

## Status

| Item | Value |
|---|---|
| Targets | [CirclePost-Spec](https://github.com/ThorFuchs/CirclePost-Spec) edition 0.1.0-draft.23 |
| State | The deployable Worker (`src/index.ts`) is a fail-closed scaffold and answers every assigned `/v1` route with 501. The Delivery Service itself runs locally, on Node and in workerd with Durable Objects. Not conformant, not deployed |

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

## Documentation

[How it is built and how to run it on your computer](docs/overview.md) is the one page to read first. The [website](https://thorfuchs.github.io/CirclePost-Cloudflare/) shows it for the main branch. CI runs its commands, compares the output and builds the site. To build it yourself:

```bash
python3 -m venv /tmp/docs-venv
/tmp/docs-venv/bin/pip install --require-hashes --only-binary=:all: -r docs/frame/requirements.txt
/tmp/docs-venv/bin/python docs/frame/guides.py docs/site.json --out /tmp/docs/CirclePost-Cloudflare
python3 -m http.server 8000 --directory /tmp/docs
```

Then open `http://localhost:8000/CirclePost-Cloudflare/`. `docs/frame/` is a copy of the frame that all CirclePost sites share; `docs/frame/SOURCE` names the commit of the repository `CirclePost` it came from. Do not edit the copy.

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

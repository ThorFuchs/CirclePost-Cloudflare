<!-- description: How a CirclePost Delivery Service fits on Cloudflare Workers and Durable Objects, and how to run it on your computer. -->
# CirclePost on Cloudflare Workers

This is a CirclePost Delivery Service on Cloudflare Workers and Durable Objects. You can run it on your computer, or [deploy it to your own account](deploy.md).

> **A preview for developers.** This project deploys nothing, and the Worker has not run on Cloudflare's network yet. All 235 conformance cases are NOT_RUN. This project is not affiliated with Cloudflare.

If you only want a server for development, [CirclePost-Server](https://github.com/ThorFuchs/CirclePost-Server) is the simpler choice.

## How it is built

A Durable Object is a small program with its own SQLite database that runs in one place at a time. That suits a Circle, whose messages need one order.

```
client
  |  HTTPS /v1
Worker                 address, headers, signature format
  |-- namespace object   one per service: which Circles exist
  |-- Circle object      one per Circle: members, messages in order
  |-- admission object   only with client admission: tokens
  `-- setup object       the address, the signing keys, the hashes of the access codes
```

1. **The Worker** refuses malformed requests before it looks anything up.
2. **The namespace object** gives a new Circle its random ID and remembers which Circles exist.
3. **The Circle object** checks the signature, puts each message at the next position and gives messages out again. Its alarm removes what has expired, also if nobody uses the Circle.

The objects call each other directly. No outside address leads to them. The Worker is [`src/worker.mjs`](../src/worker.mjs), its objects are in [`src/delivery-objects.mjs`](../src/delivery-objects.mjs), and [`src/`](../src) holds the parts it uses.

## Run it on your computer

You need [Node](https://nodejs.org/) 22.19 or later, npm, curl and jq, and a checkout of this repository.

<!-- run: not here, the clone, because CI has the checkout already -->
```bash
git clone https://github.com/ThorFuchs/CirclePost-Cloudflare.git
cd CirclePost-Cloudflare
```

### In workerd

workerd is the runtime behind Cloudflare Workers. This run uses a test entry whose clock can be moved, and needs no setup. `stage.sh` copies the code into a temporary directory and installs what it needs there.

<!-- run: background until "listen" -->
```bash
export CIRCLEPOST_LOCAL_RUNTIME=workerd
stage="$(local-provider/stage.sh)"
node "$stage/local-provider/server.mjs" \
  --origin https://delivery.example:8443 --port 8080
```

```text
…{"kind":"circlepost-s04-local-provider","origin":"https://delivery.example:8443","runtime":"workerd","listen":"http://127.0.0.1:8080","dir":"…","conformance":"NOT_RUN","deployment":"NONE"}
```

In a second terminal, ask it what it offers:

```bash
curl -s http://127.0.0.1:8080/v1/capabilities | jq -r .version
```

```text
0.1.0-draft.23
```

The first terminal has one line for each answered request. Press Ctrl-C to stop.

<!-- run: stop -->
```text
{"kind":"request","method":"GET","target":"/v1/capabilities","status":200}
```

### In Node

The same code also runs in Node alone, with Node's own SQLite in place of the Durable Objects:

<!-- run: background until "listen" -->
```bash
stage="$(local-provider/stage.sh)"
node "$stage/local-provider/server.mjs" \
  --origin https://delivery.example:8443 --port 8080
```

```text
…{"kind":"circlepost-s04-local-provider","origin":"https://delivery.example:8443","runtime":"node",…}
```

<!-- run: stop -->

### With a client

A small test client starts the server itself, creates Circles, sends messages, tries to replay requests, restarts the server and leaves:

```bash
export CIRCLEPOST_LOCAL_RUNTIME=workerd
stage="$(local-provider/stage.sh)"
node "$stage/local-provider/signed-selftest.mjs"
```

```text
…{"kind":"LOCAL_PROVIDER_SIGNED_SELFTEST","runtime":"workerd","node":"…","requests":…,"conformance":"NOT_RUN","deployment":"NONE"}
```

It signs its requests but does not encrypt. The [SDK](https://github.com/ThorFuchs/CirclePost-SDK) tests the whole protocol with encryption against this server.

## What is only simulated

A local run says nothing about Cloudflare's network. These parts are stand-ins:

| On Cloudflare | On your computer |
|---|---|
| HTTPS at the edge of the network | Plain HTTP on this computer. The server acts as if the request had come to the configured address |
| Durable Objects with copies in several places | workerd on one disk, or Node's SQLite. No copies, no move to another machine, no eviction under load |
| A clock somebody has checked | The clock of your computer, which tests can move forward |
| A restart after a fault | A test command that drops everything in memory and opens the files again |

[`local-provider/README.md`](../local-provider/README.md) describes each of them exactly.

## A trial on Cloudflare

[`trial/`](../trial/README.md) checks a deployed service from outside, with made-up data. In this project a trial needs the approval of the owner each time, and the Worker is deleted afterwards. [Deploy to your Cloudflare account](deploy.md) describes your own service.

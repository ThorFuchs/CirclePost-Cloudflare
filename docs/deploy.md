<!-- description: Put a CirclePost Delivery Service into your own Cloudflare account, set it up once, and hand out access codes. -->
# Deploy to your Cloudflare account

> **A preview for developers.** Nobody has reviewed the security of CirclePost independently, all 235 conformance cases are NOT_RUN, and this Worker has not run on Cloudflare's network yet. Do not use it for conversations that have to stay private. This project is not affiliated with Cloudflare.

You need a Cloudflare account. SQLite-backed Durable Objects, which this service uses, are part of the free plan, with [daily limits](https://developers.cloudflare.com/durable-objects/platform/pricing/).

## 1. Choose an operator key

The key protects the setup page of your service. Make one and keep it in your password manager:

<!-- run: not here, the key, because it is a secret of the operator -->
```bash
openssl rand -hex 32
```

## 2. Deploy

### With the button

**[Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/ThorFuchs/CirclePost-Cloudflare)**

Cloudflare copies this repository into your GitHub or GitLab account and asks for the name of the Worker and for `OPERATOR_KEY`. Replace the example value with your key.

### Or with Wrangler

This needs Node 22.19 or later.

<!-- run: not here, the deployment, because it needs a Cloudflare account -->
```bash
git clone https://github.com/ThorFuchs/CirclePost-Cloudflare.git
cd CirclePost-Cloudflare
npm ci
npm run deploy
npx wrangler secret put OPERATOR_KEY
```

## 3. Set it up once

If you want your own domain, [connect it to the Worker](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) first. **The service keeps the address you set it up at.** Its clients sign that address, so it can't be changed later.

Open `https://<your address>/setup`, enter the operator key and choose **Set up**. The page shows the address and the first access code. Copy the code, because the service stores only its hash.

Before this step every CirclePost request gets the answer 503.

The page also works from a terminal:

<!-- run: not here, the deployment, because it needs a Cloudflare account -->
```bash
curl -H "Accept: application/json" --data-urlencode "key=$OPERATOR_KEY" \
  -d action=setup https://<your address>/setup
```

| `action` | What it does |
|---|---|
| `setup` | Fixes the address and opens the service, once |
| `show` | Lists the access codes by ID |
| `add` | Makes another access code |
| `block` | Blocks the code or ID in the field `code` |

## 4. Connect an app

An app needs the address and, to create a Circle, an access code. The SDK calls it an [enrollment token](https://github.com/ThorFuchs/CirclePost-SDK/blob/main/docs/guides/admission.md). Joining a Circle needs no code. With the [command line client](https://github.com/ThorFuchs/CirclePost-SDK/blob/main/docs/guides/command-line.md) and the code in the file `access-code`:

<!-- run: not here, the deployment, because it needs a Cloudflare account -->
```bash
circlepost-cli --profile anna profile create --label Anna \
  --server https://<your address> --enrollment-token-file access-code
```

One code allows 20 new Circles a day, and the whole service allows 100 an hour and 100 Circles at a time. To let anybody create a Circle, set `CLIENT_ADMISSION` to `none` before the setup.

## What it stores

| Object | Content |
|---|---|
| `SETUP` | The address, the keys that sign the tokens, and the SHA-256 of each access code |
| `NAMESPACE` | The random IDs of the Circles that exist, and the tokens that were spent |
| `CIRCLES` | For each Circle its members, their public keys and the encrypted messages |
| `ADMISSION` | How many tokens each access code got today |

- **Messages end after 90 days.** From that second on nobody gets them. Each Circle has an alarm that removes them at least every 12 hours, also if nobody uses the Circle. A closed Circle disappears 90 days after it was closed.
- **Cloudflare can restore a Durable Object to any point in the [past 30 days](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/).** Deleted messages, still encrypted, stay in those copies for that time. Never restore an object of this service: the Circle would accept old requests and use message numbers twice.
- **Request logs are off** in `wrangler.toml`, because they would show which Circle is used when. Cloudflare itself sees the IP addresses and the times of all requests.
- The keys that sign the tokens are replaced every year, without your help.

## Update or remove it

- **Update:** deploy again. A version with another protocol edition or other limits needs a new service: the old one answers 503 with it and changes nothing.
- **Change the operator key:** `npx wrangler secret put OPERATOR_KEY`. Access codes stay valid.
- **Remove:** `npx wrangler delete`. This also deletes the Circles and their messages.

## Before you rely on it

The protocol leaves some checks to whoever runs a service ([CP-BR-001 §6](https://github.com/ThorFuchs/CirclePost-Spec/blob/main/spec/profiles/CP-BR-001-backup-and-recovery.md#6-qualification)), such as a clock that somebody has checked and storage that keeps every confirmed write. This Worker trusts Cloudflare's clock and Durable Objects for both. [`trial/`](../trial/README.md) checks a deployment from outside, and [Cloudflare Access](cloudflare-access.md) can stand in front of it.

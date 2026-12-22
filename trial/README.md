# Trial on Cloudflare's network

**For a short trial with synthetic data only.** This is not the deployable Worker: `src/index.ts` stays fail-closed. A trial needs the owner's explicit approval each time, and the Worker is deleted afterwards. A passing run is not a conformance or qualification claim.

- `worker.mjs` runs the Delivery Service (`src/delivery-objects.mjs`) without client admission. It answers only 503 after `NOT_AFTER`. Its clock is the platform's wall clock, asserted and not qualified.
- `POST /trial/genesis` creates the namespace once. It needs the operator key, of which the Worker only knows the SHA-256 digest.
- `check.mjs` talks to the public address: request targets and header fields as the edge delivers them, the ordered log, 64 KiB payloads, parallel Circles and response times. With `--state`, a second run after a new deployment checks that a Circle and its spent nonces survived.

Give the Worker a name that cannot be guessed. The API token stays outside the repository; it needs only `Workers Scripts: Edit`.

    cd trial
    name="circlepost-trial-$(openssl rand -hex 6)"; origin="https://$name.<subdomain>.workers.dev"
    key="$(openssl rand -hex 32)"
    deploy() { npx wrangler deploy --name "$name" --var "ORIGIN:$origin" "NOT_AFTER:$end" \
      "OPERATOR_KEY_SHA256:$(printf %s "$key" | sha256sum | cut -d' ' -f1)"; }
    end=$(( $(date +%s) + 7200 )); deploy
    curl -X POST -H "X-Trial-Operator: $key" "$origin/trial/genesis"
    node check.mjs --origin "$origin" --state /tmp/trial.json   # first run
    deploy
    node check.mjs --origin "$origin" --state /tmp/trial.json   # after a new deployment
    npx wrangler delete --name "$name"                          # removes the objects and their data too
    rm /tmp/trial.json                                          # keys of the synthetic members

`wrangler dev` does not work here: it adds a table of its own to every object, and the store refuses an unknown schema.

A client behind an HTTP proxy sees what the proxy sends, so its results for unusual targets and repeated header lines also depend on that proxy.

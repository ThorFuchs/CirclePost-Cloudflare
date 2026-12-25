# Trial on Cloudflare's network

`check.mjs` talks to a deployed service over its public address, with made-up members and payloads: request targets and header fields as the edge delivers them, the ordered log, 64 KiB payloads, parallel Circles and response times. With `--state`, a second run after a new deployment checks that a Circle and its spent nonces survived. A passing run is not a conformance or qualification claim.

It creates Circles without an access code, so it needs a deployment of its own with `CLIENT_ADMISSION=none`. In this project a trial needs the owner's explicit approval each time, and the Worker is deleted afterwards.

Give the Worker a name that cannot be guessed. The API token stays outside the repository; it needs only `Workers Scripts: Edit`.

    npm ci
    name="circlepost-trial-$(openssl rand -hex 6)"; origin="https://$name.<subdomain>.workers.dev"
    key="$(openssl rand -hex 32)"
    npx wrangler deploy --name "$name" --var CLIENT_ADMISSION:none
    printf %s "$key" | npx wrangler secret put OPERATOR_KEY --name "$name"
    curl --data-urlencode "key=$key" -d action=setup -H "Accept: application/json" "$origin/setup"
    node trial/check.mjs --origin "$origin" --state /tmp/trial.json   # first run
    npx wrangler deploy --name "$name" --var CLIENT_ADMISSION:none
    node trial/check.mjs --origin "$origin" --state /tmp/trial.json   # after a new deployment
    npx wrangler delete --name "$name"                                # removes the objects and their data too
    rm /tmp/trial.json                                                # keys of the synthetic members

A client behind an HTTP proxy sees what the proxy sends, so its results for unusual targets and repeated header lines also depend on that proxy. `npm run workerd:selftest` runs the same check against the same Worker in workerd on your computer.

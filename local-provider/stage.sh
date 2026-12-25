#!/usr/bin/env bash
# Stages the local Delivery Service harness with exactly the candidate sources
# of this checkout and @noble/curves 2.4.0 (the only runtime dependency) in a
# new temporary directory, and prints that directory. Nothing is deployed.
# CIRCLEPOST_LOCAL_RUNTIME=workerd adds workerd and esbuild for that runtime.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
stage="$(mktemp -d "${TMPDIR:-/tmp}/circlepost-local-stage.XXXXXX")"
mkdir -p "$stage/trial" "$stage/src" "$stage/local-provider/workerd" "$stage/vendor/circlepost-spec"
cp "$repo"/src/*.mjs "$stage/src/"
cp "$repo/wrangler.toml" "$stage/"
cp "$repo/trial/check.mjs" "$stage/trial/"
cp "$here"/*.mjs "$stage/local-provider/"
cp "$here"/workerd/*.mjs "$stage/local-provider/workerd/"
cp "$repo/vendor/circlepost-spec/"{capabilities-core,wire-boundaries,http-request-cases}.json "$stage/vendor/circlepost-spec/"
printf '{"private":true,"type":"module"}\n' > "$stage/package.json"
packages=(@noble/curves@2.4.0)
if [ "${CIRCLEPOST_LOCAL_RUNTIME:-node}" = "workerd" ]; then packages+=(workerd@1.20261217.1 esbuild@0.28.2); fi
npm install --prefix "$stage" --save-exact --no-audit --no-fund --ignore-scripts --loglevel=error "${packages[@]}" >&2
for f in "$repo"/src/*.mjs; do cmp "$f" "$stage/src/$(basename "$f")"; done
echo "$stage"

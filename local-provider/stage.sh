#!/usr/bin/env bash
# Stages the local Delivery Service harness with exactly the candidate sources
# of this checkout and @noble/curves 2.4.0 (the only runtime dependency) in a
# new temporary directory, and prints that directory. Nothing is deployed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
stage="$(mktemp -d "${TMPDIR:-/tmp}/circlepost-local-stage.XXXXXX")"
mkdir -p "$stage/src" "$stage/local-provider" "$stage/vendor/circlepost-spec"
cp "$repo"/src/*.mjs "$stage/src/"
cp "$here"/*.mjs "$stage/local-provider/"
cp "$repo/vendor/circlepost-spec/capabilities-core.json" "$stage/vendor/circlepost-spec/"
printf '{"private":true,"type":"module"}\n' > "$stage/package.json"
npm install --prefix "$stage" --save-exact --no-audit --no-fund --loglevel=error @noble/curves@2.4.0 >&2
for f in "$repo"/src/*.mjs; do cmp "$f" "$stage/src/$(basename "$f")"; done
echo "$stage"

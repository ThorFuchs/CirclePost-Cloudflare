#!/usr/bin/env bash
# Runs the portable probes of CirclePost-Spec against the local harness over
# real HTTPS on the loopback interface, by default in workerd. Nothing is
# deployed. The outcomes are observations; every conformance case stays NOT_RUN.
#
#   scripts/conformance-probes.sh <checkout of CirclePost-Spec> [report.json]
#
# CIRCLEPOST_LOCAL_RUNTIME=node uses the Node harness. Needs Node 22, Python 3
# and OpenSSL. scripts/conformance-spec.commit names the commit of
# CirclePost-Spec that CI uses.
set -euo pipefail
usage="usage: scripts/conformance-probes.sh <checkout of CirclePost-Spec> [report.json]"
spec="$(cd "${1:?$usage}" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"
export CIRCLEPOST_LOCAL_RUNTIME="${CIRCLEPOST_LOCAL_RUNTIME:-workerd}"
stage="$("$root/local-provider/stage.sh")"
work="$(mktemp -d)"
report="${2:-$work/report.json}"
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait || true; rm -rf "$work" "$stage"' EXIT

wait_for() { # file, text, process
  for _ in $(seq 300); do
    ! grep -q "$2" "$1" || return 0
    kill -0 "$3" 2>/dev/null || break
    sleep 0.1
  done
  cat "$1" >&2
  return 1
}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
# The origin holds the port, so the port is chosen before anything starts.
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
origin="https://localhost:$port"
node --no-warnings "$stage/local-provider/server.mjs" --origin "$origin" --dir "$work/data" > "$work/server.log" 2>&1 &
pids+=($!)
wait_for "$work/server.log" '"listen"' "$!"
harness="$(sed -n 's/.*"listen":"http:\/\/127\.0\.0\.1:\([0-9]*\)".*/\1/p' "$work/server.log")"
node "$stage/local-provider/tls-front.mjs" "$work/cert.pem" "$work/key.pem" "$port" "$harness" > "$work/front.log" 2>&1 &
pids+=($!)
wait_for "$work/front.log" listening "$!"

# 2 = no probe failed. The runner never answers 0 for a server, because its
# probes alone don't qualify one.
status=0
NODE_EXTRA_CA_CERTS="$work/cert.pem" node "$spec/tools/run-conformance.mjs" --mode provider \
  --origin "$origin" --build "$(git -C "$root" rev-parse HEAD)" --environment isolated-sandbox \
  --allow-sandbox-writes --out "$report" || status=$?
[ "$status" = 2 ] || { cat "$work/server.log" >&2; exit 1; }
echo "no probe failed ($CIRCLEPOST_LOCAL_RUNTIME)"

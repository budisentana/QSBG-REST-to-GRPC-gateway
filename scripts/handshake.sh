#!/usr/bin/env bash
# Cost of one new internal mTLS connection (full TLS 1.3 handshake, no resumption),
# classical vs hybrid key exchange. hsbench runs on the gateway core, the backend
# on its usual core. Usage: scripts/handshake.sh OUTDIR [REPS] [N]
set -euo pipefail
OUT=${1:?outdir}; REPS=${2:-6}; N=${3:-2000}
BIN=${BIN:-./bin}; CERTS=${CERTS:-./certs}
mkdir -p "$OUT"
for rep in $(seq "$REPS"); do
  for kex in $(shuf -e classical hybrid); do
    f="$OUT/hs_${kex}_r${rep}.json"; [[ -s $f ]] && continue
    taskset -c "${BE_CPUS:-1}" "$BIN/backend" -certs "$CERTS" -kex "$kex" -auth none >/dev/null 2>&1 &
    BE=$!
    for _ in $(seq 100); do curl -sf http://127.0.0.1:9901/stats >/dev/null 2>&1 && break; sleep 0.1; done
    GOMAXPROCS=1 taskset -c "${GW_CPUS:-0}" "$BIN/hsbench" -certs "$CERTS" -kex "$kex" -n "$N" -rep "$rep" -out "$f"
    kill $BE; wait $BE 2>/dev/null || true
    sleep 0.5
    python3 -c "import json;r=json.load(open('$f'));print('$kex',$rep,round(r['latency']['p50_us']),round(r['client_cpu_us_per_handshake']),round(r['server_cpu_us_per_handshake']),round(r['bytes_client_to_server']),round(r['bytes_server_to_client']))"
  done
done

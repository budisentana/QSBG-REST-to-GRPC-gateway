#!/usr/bin/env bash
# Full measurement campaign used in the revised paper, in one randomised order.
#   main closed-loop matrix   C0 C1 C2 C3 C3a x payload 128/1024/4096 x 10/50/100 clients
#   open-loop sweep           C0 C1 C3 C3a up to 10,000 req/s; C2 up to 2,000 req/s (128 B)
#   C3 batch grid             all 9 (T, B) combinations at 50 clients
#   C3a idle-gap sensitivity  50 us and 500 us at 10/50/100 clients (200 us is in the main matrix)
#   connection churn          C0 and C1 with a new internal mTLS connection per request
# Existing result files are skipped, so the script can be resumed.
# Usage: scripts/run_revision.sh OUTDIR
set -euo pipefail
OUT=${1:?outdir}; HERE=$(cd "$(dirname "$0")" && pwd)
REPS=${REPS:-6}; OREPS=${OREPS:-3}; L=rev
export GW_CPUS=${GW_CPUS:-0} GW_PROCS=${GW_PROCS:-1} BE_CPUS=${BE_CPUS:-1} LG_CPUS=${LG_CPUS:-1}
mkdir -p "$OUT/closed" "$OUT/open" "$OUT/grid" "$OUT/churn" "$OUT/idle"
J=$(mktemp)
CL="-warmup 5s -duration 20s -label $L"; OL="-warmup 5s -duration 15s -label $L"
for rep in $(seq "$REPS"); do
  for cfg in C0 C1 C2 C3 C3a; do for pl in 128 1024 4096; do for c in 10 50 100; do
    echo "closed/${cfg}_c${c}_p${pl}_r${rep}|CONFIG=$cfg|-mode closed -c $c -payload $pl -rep $rep $CL" >>"$J"
  done; done; done
  for T in 1ms 5ms 10ms; do for B in 16 64 256; do
    echo "grid/C3_T${T}_B${B}_c50_r${rep}|CONFIG=C3 BATCH_WINDOW=$T BATCH_MAX=$B|-mode closed -c 50 -payload 128 -rep $rep $CL" >>"$J"
  done; done
  for g in 50us 500us; do for c in 10 50 100; do
    echo "idle/C3a_g${g}_c${c}_r${rep}|CONFIG=C3a BATCH_IDLE=$g|-mode closed -c $c -payload 128 -rep $rep $CL" >>"$J"
  done; done
  for cfg in C0 C1; do for c in 10 50 100; do
    echo "churn/${cfg}_churn_c${c}_r${rep}|CONFIG=$cfg CHURN=1|-mode closed -c $c -payload 128 -rep $rep $CL" >>"$J"
  done; done
done
for rep in $(seq "$OREPS"); do
  for cfg in C0 C1 C3 C3a; do for rt in 250 500 1000 1500 2000 3000 4000 5000 6000 7000 8000 10000; do
    echo "open/${cfg}_r${rt}_rep${rep}|CONFIG=$cfg|-mode open -rate $rt -payload 128 -rep $rep $OL" >>"$J"
  done; done
  for rt in 250 500 1000 1500 2000; do
    echo "open/C2_r${rt}_rep${rep}|CONFIG=C2|-mode open -rate $rt -payload 128 -rep $rep $OL" >>"$J"
  done
done
TOTAL=$(wc -l <"$J"); N=0
echo "$TOTAL runs planned -> $OUT"
shuf "$J" | while IFS='|' read -r id envs args; do
  N=$((N+1)); out="$OUT/$id.json"
  if [[ -s $out ]]; then continue; fi
  if [[ -n ${DEADLINE:-} && $(date +%s) -ge $DEADLINE ]]; then echo "deadline reached"; break; fi
  echo "[$N/$TOTAL] $id $(date +%H:%M:%S)"
  # shellcheck disable=SC2086
  env $envs bash -c '"$0" "$CONFIG" "$@"' "$HERE/run_one.sh" "$out" $args >/dev/null 2>>"$OUT/errors.log" \
    || echo "  run failed: $id" | tee -a "$OUT/failures.log"
done
rm -f "$J"
echo "campaign done"

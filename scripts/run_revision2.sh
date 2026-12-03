#!/usr/bin/env bash
# Second-revision experiments, resumable (existing files are skipped).
#   validation/  original (bin_v1) vs hardened backend: C2, C3, C3a x 10/50/100 clients, 128 B, 6 reps
#   stall/       C0 open loop at 2,000/3,000/5,000 req/s, default vs load generator at nice 19, 3 reps,
#                with kernel TCP counters recorded around each run
# Usage: scripts/run_revision2.sh OUTDIR   (DEADLINE=<unix time> stops before starting a new run)
set -euo pipefail
OUT=${1:?outdir}; HERE=$(cd "$(dirname "$0")" && pwd)
export GW_CPUS=${GW_CPUS:-0} GW_PROCS=${GW_PROCS:-1} BE_CPUS=${BE_CPUS:-1} LG_CPUS=${LG_CPUS:-1}
J=$(mktemp)
for rep in 1 2 3 4 5 6; do
  for v in v1 v2; do for cfg in C2 C3 C3a; do for c in 10 50 100; do
    echo "validation/${v}/${cfg}_c${c}_r${rep}|$v|$cfg|-mode closed -c $c -payload 128 -rep $rep -warmup 5s -duration 20s -label val-$v" >>"$J"
  done; done; done
done
for rep in 1 2 3; do for cond in default nice; do for rt in 2000 3000 5000; do
  echo "stall/${cond}/C0_r${rt}_rep${rep}|$cond|C0|-mode open -rate $rt -payload 128 -rep $rep -warmup 5s -duration 15s -label stall-$cond" >>"$J"
done; done; done
snap() { python3 - <<'PY'
import json
def tab(p):
    L=open(p).read().splitlines(); o={}
    for i in range(0,len(L),2):
        k=L[i].split(); v=L[i+1].split()
        for a,b in zip(k[1:],v[1:]): o[k[0]+a]=b
    return o
d=tab('/proc/net/netstat'); d.update(tab('/proc/net/snmp'))
keys=['Tcp:RetransSegs','TcpExt:TCPTimeouts','TcpExt:TCPLossProbes','TcpExt:TCPDelivered']
drops=sum(int(l.split()[1],16) for l in open('/proc/net/softnet_stat'))
print(json.dumps({**{k:int(d.get(k,0)) for k in keys},'softnet_dropped':drops}))
PY
}
TOTAL=$(wc -l <"$J"); N=0
shuf "$J" | while IFS='|' read -r id ver cfg args; do
  N=$((N+1)); out="$OUT/$id.json"; [[ -s $out ]] && continue
  if [[ -n ${DEADLINE:-} && $(date +%s) -ge $DEADLINE ]]; then echo "deadline reached"; break; fi
  mkdir -p "$(dirname "$out")"; echo "[$N/$TOTAL] $id $(date +%H:%M:%S)"
  bin=./bin; lgp=""
  [[ $ver == v1 ]] && bin=./bin_v1
  [[ $ver == nice ]] && lgp="nice -n 19"
  s0=$(snap)
  # shellcheck disable=SC2086
  BIN=$bin LG_PREFIX="$lgp" "$HERE/run_one.sh" "$cfg" "$out" $args >/dev/null 2>>"$OUT/errors.log" || echo "  failed: $id"
  s1=$(snap)
  [[ $id == stall/* ]] && echo "{\"before\": $s0, \"after\": $s1}" > "${out%.json}.tcp.json"
done
rm -f "$J"; echo "done"

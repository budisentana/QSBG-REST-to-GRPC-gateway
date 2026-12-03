#!/usr/bin/env bash
# Everything for the revised paper, resumable. Usage: scripts/revision_all.sh OUTDIR
set -uo pipefail
OUT=${1:?outdir}; cd "$(dirname "$0")/.."
pkill -x gateway 2>/dev/null; pkill -x backend 2>/dev/null; pkill -x loadgen 2>/dev/null; sleep 1
echo 1024 65000 > /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || true
mkdir -p "$OUT"
export GW_CPUS=0 GW_PROCS=1 BE_CPUS=1 LG_CPUS=1
grep -m1 "model name" /proc/cpuinfo > "$OUT/cpu.txt"; nproc >> "$OUT/cpu.txt"; uname -r >> "$OUT/cpu.txt"
[[ -s $OUT/crosscheck.txt ]] || python3 analysis/crosscheck_mldsa.py ./bin/mldsatool 200 > "$OUT/crosscheck.txt" 2>&1
[[ -s $OUT/microbench_go.json ]] || GOMAXPROCS=1 taskset -c 0 ./bin/microbench -out "$OUT/microbench_go.json"
[[ -s $OUT/microbench_openssl.json ]] || taskset -c 0 python3 analysis/microbench_openssl.py 2000 > "$OUT/microbench_openssl.json"
scripts/handshake.sh "$OUT/handshake" 6 2000
scripts/run_revision.sh "$OUT"
scripts/headroom.sh "$OUT/headroom"
echo ALL DONE

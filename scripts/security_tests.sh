#!/usr/bin/env bash
# Runs the backend's functional security tests and writes them as a CSV table.
# Usage: scripts/security_tests.sh OUT.csv
set -euo pipefail
OUT=${1:-security_tests.csv}
cd "$(dirname "$0")/.."
LOG=$(mktemp)
go test ./cmd/backend -run 'TestMessageAuthentication|TestBatchAuthentication|TestReplayCacheMemory' -count=1 -v >"$LOG" 2>&1 || { cat "$LOG"; exit 1; }
{
  echo "config,case,expected,observed,result"
  grep -o 'CASE|.*' "$LOG" | while IFS='|' read -r _ cfg name want got; do
    res=$([[ "$want" == "$got" ]] && echo pass || echo FAIL)
    printf '%s,"%s",%s,%s,%s\n' "$cfg" "$name" "$want" "$got" "$res"
  done
} >"$OUT"
grep -o 'MEM|.*' "$LOG" | sed 's/^MEM|//' > "${OUT%.csv}_memory.txt"
grep -o 'lost carrier: .*' "$LOG" >> "${OUT%.csv}_memory.txt" || true
echo "$(($(wc -l <"$OUT") - 1)) cases written to $OUT"
rm -f "$LOG"

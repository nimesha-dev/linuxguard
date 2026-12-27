#!/usr/bin/env bash
# Phase 8 functional runner: run one scenario N times (default 10).
# Usage: run-S1.sh [runs]   (similar for run-S2..run-S5)
# The collector must already be running; alerts are counted via the API
# by the caller before/after this script.
set -euo pipefail

RUNS="${1:-10}"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$(basename "$0")" in
  run-S1.sh)  ACTION=("$HERE/s1_tmp_exec.sh") ;;
  run-S2.sh)  ACTION=(python3 "$HERE/s2_shell_from_service.py") ;;
  run-S3a.sh) ACTION=("$HERE/s3_decoy.sh") ;;
  run-S3b.sh) ACTION=("$HERE/s3_real_denied.sh") ;;
  run-S4.sh)  ACTION=("$HERE/s4_unusual_connect.sh") ;;
  run-S5.sh)
    # R5 correlation state lives 60 s per process tree: wait >60 s
    # between runs so every run gets a fresh burst and its own R5.
    ACTION=("$HERE/s5_chain.sh")
    GAP=65
    ;;
  *) echo "unknown runner: $(basename "$0")" >&2; exit 1 ;;
esac

GAP="${GAP:-1}"
for i in $(seq 1 "$RUNS"); do
  echo "=== run $i/$RUNS $(date -u +%H:%M:%S) ==="
  "${ACTION[@]}"
  if [ "$i" -lt "$RUNS" ]; then
    sleep "$GAP"
  fi
done
echo "=== done: $RUNS runs ==="

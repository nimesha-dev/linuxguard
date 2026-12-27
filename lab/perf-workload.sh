#!/usr/bin/env bash
# Phase 8 fixed performance workload: a deterministic mix of
# execs, file operations and local connections.
# Usage: perf-workload.sh [iterations]   (default 125 -> ~625 events)
#
# Per iteration:
#   1 write  (bash echo >> file, openat)
#   1 read   (cat process: exec + openat)
#   1 exec   (/bin/true)
#   1 connect(curl 127.0.0.1:80 — refused, but sys_enter_connect fires;
#             port 80 is allowlisted so the workload itself raises no R4)
set -euo pipefail

ITERS="${1:-125}"
LAB="$HOME/linuxguard-lab/perf"
mkdir -p "$LAB"
FILE="$LAB/data.txt"
rm -f "$FILE"

START=$(date +%s.%N)
for i in $(seq 1 "$ITERS"); do
  echo "line $i" >> "$FILE"          # write
  cat "$FILE" >/dev/null             # read (cat exec)
  /bin/true                          # exec
  curl -s -m 2 "http://127.0.0.1:80/" 2>/dev/null || true   # local connect
done
END=$(date +%s.%N)

rm -f "$FILE"
python3 - "$START" "$END" "$ITERS" <<'PY'
import sys
start, end, iters = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
dur = end - start
events = iters * 4  # write + read + exec + connect
print(f"perf-workload: iters={iters} duration={dur:.2f}s "
      f"events~={events} rate~={events/dur:.1f} events/s")
PY

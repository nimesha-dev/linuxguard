#!/usr/bin/env bash
# N6: read a normal file in the lab folder -> no R3.
# (NOT fake_shadow / /etc/shadow: those are R3's monitored paths.)
set -euo pipefail
FILE="$HOME/linuxguard-lab/n6-normal.txt"
echo "normal lab data" > "$FILE"
cat "$FILE"
rm -f "$FILE"
echo "N6 done"

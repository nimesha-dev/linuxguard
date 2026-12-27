#!/usr/bin/env bash
# Phase 8 baseline: a reproducible routine of normal VM use.
# Usage: baseline-workload.sh [minutes]   (default 10; test plan's full run is 30)
#
# One cycle = the routine from docs/test-plan.md section 7:
#   common commands, a Python script, a small C build, git activity,
#   one apt update (first cycle only), HTTPS fetches.
# Runs entirely from the home/lab folders — nothing executes from /tmp,
# so any R1 alert during the baseline is a true false positive.
set -uo pipefail

MINUTES="${1:-10}"
LAB="$HOME/linuxguard-lab/baseline"
mkdir -p "$LAB"
DEADLINE=$(( $(date +%s) + MINUTES * 60 ))
CYCLE=0

# Sample text for grep
printf 'alpha\nbeta\ngamma\n' > "$LAB/sample.txt"
printf '#include <stdio.h>\nint main(void){puts("baseline-ok");return 0;}\n' > "$LAB/hello.c"
printf 'print("python-baseline-ok")\n' > "$LAB/script.py"

# git activity in a scratch repo (never touches the LinuxGuard repo)
GITDIR="$LAB/gitplay"
rm -rf "$GITDIR" && mkdir -p "$GITDIR"
git -C "$GITDIR" init -q
git -C "$GITDIR" -c user.email=baseline@linuxguard.local -c user.name=baseline \
  commit -q --allow-empty -m "baseline commit 0"

echo "baseline start: ${MINUTES} min, deadline $(date -u -d "@$DEADLINE" +%H:%M:%S)Z"

while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  CYCLE=$((CYCLE + 1))
  echo "--- cycle $CYCLE $(date -u +%H:%M:%S)Z ---"

  # 1. common commands
  ls -la "$LAB" >/dev/null
  cd "$LAB" || exit 1
  grep -c gamma sample.txt
  cat sample.txt >/dev/null

  # 2. python script
  python3 script.py

  # 3. small C build
  gcc hello.c -o hello && ./hello

  # 4. git status / add / commit (scratch repo)
  git -C "$GITDIR" status --short >/dev/null
  echo "cycle $CYCLE" >> "$GITDIR/log.txt"
  git -C "$GITDIR" add log.txt
  git -C "$GITDIR" -c user.email=baseline@linuxguard.local -c user.name=baseline \
    commit -q -m "cycle $CYCLE" || true

  # 5. apt update once (first cycle), like a normal admin action
  if [ "$CYCLE" -eq 1 ]; then
    sudo apt-get update -qq || echo "apt update failed (recorded)"
  fi

  # 6. HTTPS fetches (port 443)
  curl -sS -m 10 -o /dev/null -w "curl example.com -> %{http_code}\n" https://example.com || true
  curl -sS -m 10 -o /dev/null -w "curl github.com -> %{http_code}\n" https://github.com || true
done

rm -f "$LAB/hello"
echo "baseline done: $CYCLE cycles, $(date -u +%H:%M:%S)Z"

#!/usr/bin/env bash
# S4: connection outside the port allowlist (22/53/80/443) -> expect
# R4 (Medium). Harmless: local HTTP server on 127.0.0.1:4444 only.
set -euo pipefail

python3 -m http.server 4444 --bind 127.0.0.1 >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1

curl -s http://127.0.0.1:4444/ -o /dev/null || true

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
echo "S4 done: curl 127.0.0.1:4444 (outside allowlist)"

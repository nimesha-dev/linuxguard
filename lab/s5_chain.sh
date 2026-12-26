#!/usr/bin/env bash
# S5: correlated suspicious activity -> expect R1, R3 and R4 alerts
# from one process tree, then one R5 (Critical) within 60 seconds.
# Harmless: same safe actions as S1/S3a/S4, all inside this script.
set -euo pipefail

LAB_DIR="$HOME/linuxguard-lab"
mkdir -p "$LAB_DIR"
if [ ! -f "$LAB_DIR/fake_shadow" ]; then
    echo 'fake root hash line (decoy, not a real hash)' > "$LAB_DIR/fake_shadow"
fi

# R1: run a copied binary from /tmp
cp /bin/true /tmp/lg_s5
/tmp/lg_s5
rm -f /tmp/lg_s5

# R3: read the decoy sensitive file
cat "$LAB_DIR/fake_shadow" > /dev/null

# R4: connect outside the port allowlist (loopback only)
python3 -m http.server 4444 --bind 127.0.0.1 >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1
curl -s http://127.0.0.1:4444/ -o /dev/null || true
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true

echo "S5 done: R1 (/tmp exec) + R3 (decoy read) + R4 (port 4444) in one tree"

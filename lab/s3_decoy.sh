#!/usr/bin/env bash
# S3a: read the decoy sensitive file -> expect R3 (High).
# Harmless: touches only ~/linuxguard-lab/fake_shadow (created if missing).
set -euo pipefail

LAB_DIR="$HOME/linuxguard-lab"
mkdir -p "$LAB_DIR"
if [ ! -f "$LAB_DIR/fake_shadow" ]; then
    echo 'fake root hash line (decoy, not a real hash)' > "$LAB_DIR/fake_shadow"
fi

cat "$LAB_DIR/fake_shadow" > /dev/null
echo "S3a done: read decoy $LAB_DIR/fake_shadow"

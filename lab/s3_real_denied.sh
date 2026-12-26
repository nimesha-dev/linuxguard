#!/usr/bin/env bash
# S3b: attempt to read the REAL /etc/shadow from the normal non-root
# account -> expect R3 (High) on the *attempt*; "Permission denied" is
# the expected result and proves syscall-entry detection sees denials.
# Read-only attempt as a normal user; never runs as root.
set -uo pipefail

echo "whoami: $(whoami)  id: $(id -u)"
if [ "$(id -u)" -eq 0 ]; then
    echo "REFUSING to run as root: run this as the normal user (see docs/test-plan.md S3)." >&2
    exit 1
fi

cat /etc/shadow
rc=$?
echo "S3b done: cat /etc/shadow exited with $rc (1 = Permission denied, expected)"
exit 0

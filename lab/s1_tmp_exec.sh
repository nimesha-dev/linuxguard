#!/usr/bin/env bash
# S1: program executed from a temporary directory -> expect R1 (Medium).
# Harmless: copies /bin/true, runs it, removes it.
set -euo pipefail

cp /bin/true /tmp/lg_test
/tmp/lg_test
rm -f /tmp/lg_test

echo "S1 done: ran /tmp/lg_test (copied from /bin/true)"

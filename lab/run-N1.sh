#!/usr/bin/env bash
# N1: common terminal commands -> expect no alert.
set -euo pipefail
ls >/dev/null
pwd >/dev/null
whoami >/dev/null
date >/dev/null
echo "N1 done: ls, pwd, whoami, date"

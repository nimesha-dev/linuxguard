#!/usr/bin/env bash
# N4: compile and run a program from the home folder -> no R1.
set -euo pipefail
WORK="$HOME/linuxguard-lab/n4"
mkdir -p "$WORK"
printf '#include <stdio.h>\nint main(void){puts("n4-ok");return 0;}\n' > "$WORK/hello.c"
gcc "$WORK/hello.c" -o "$WORK/hello"
"$WORK/hello"
rm -rf "$WORK"
echo "N4 done"

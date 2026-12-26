#!/usr/bin/env python3
"""S2: an unexpected parent (python3, standing in for a service) starts a
shell -> expect R2 (High).

Harmless: the shell only runs `true`.
"""

import subprocess

subprocess.run(["/bin/sh", "-c", "true"], check=True)
print("S2 done: python3 started /bin/sh (sh -c true)")

#!/usr/bin/env bash
# N5: HTTPS to a normal site (port 443) -> no R4.
set -euo pipefail
curl -sS -m 15 -o /dev/null -w "N5: HTTP %{http_code} via port 443\n" https://example.com \
  || echo "N5: curl failed (network?) — recorded honestly in notes"

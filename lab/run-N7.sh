#!/usr/bin/env bash
# N7: package-list update (installers may use /tmp) -> record any alerts.
set -uo pipefail
sudo apt-get update -qq && echo "N7: apt update ok" || echo "N7: apt update failed (recorded honestly)"

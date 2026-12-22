#!/usr/bin/env bash
# Convenience wrapper: merges PR #N only when every CI check has concluded SUCCESS.
# Canonical script: scripts/merge_when_green.sh
set -euo pipefail
exec bash "$(cd "$(dirname "$0")" && pwd)/scripts/merge_when_green.sh" "$@"

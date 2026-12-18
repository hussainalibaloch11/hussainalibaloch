#!/usr/bin/env bash
# Hussain Tool V133 - installer entry point. Logic lives in .engine/install.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/.engine/install.sh" "$@"


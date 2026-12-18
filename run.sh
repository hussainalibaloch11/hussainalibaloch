#!/usr/bin/env bash
# Hussain Tool V133 - launcher entry point. Logic lives in .engine/run.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/.engine/run.sh" "$@"


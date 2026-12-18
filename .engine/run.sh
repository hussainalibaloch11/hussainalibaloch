#!/usr/bin/env bash
# HussainTool launcher (runs from inside .engine; Drop/Result are its siblings)
#
# The core is CPython 3.14 bytecode and the magic is version-exact, so every
# candidate below is version-checked before use. A 3.15 on PATH is a valid
# python and an invalid core host; silently picking it produced the
# "cannot load the core" wall on launch.

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
TOOL_DIR="$(dirname "$ENGINE_DIR")"
cd "$ENGINE_DIR" || exit 1
export PYTHONDONTWRITEBYTECODE=1
export HUSSAIN_TOOL_DIR="$TOOL_DIR"
if [ -z "${HUSSAIN_SAFE_TERM:-}" ] && { [ -n "${ANDROID_ROOT:-}" ] || [ -n "${TERMUX_VERSION:-}" ] || [ -f /system/build.prop ] || [ "${TERM:-}" = dumb ]; }; then
    export HUSSAIN_SAFE_TERM=1
fi

py_ok() {
    [ -n "${1:-}" ] || return 1
    "$1" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3,14) else 1)' \
        >/dev/null 2>&1
}

PY=""
# 1. interpreter shipped inside the tree (windows embeddable is inert here,
#    but a linux build dropped into python314/ is not)
for cand in python314/bin/python3.14 python314/bin/python3 \
            python314/python3.14 python314/python3 \
            python314/python.exe python314/python; do
    if [ -x "$cand" ] && py_ok "$cand"; then PY="$PWD/$cand"; break; fi
done

# 2. the installer's cached source build - previously missing from this list,
#    so a successful 15-minute Termux build still left run.sh dead
if [ -z "$PY" ]; then
    for cand in "${HUSSAIN_PYROOT:-$HOME/.hussain/py314}/bin/python3.14" \
                "${HUSSAIN_PYROOT:-$HOME/.hussain/py314}/bin/python3"; do
        if [ -x "$cand" ] && py_ok "$cand"; then PY="$cand"; break; fi
    done
fi

# 3. system interpreters, version-checked in preference order
if [ -z "$PY" ]; then
    for cand in python3.14 python3 python; do
        q="$(command -v "$cand" 2>/dev/null)" || continue
        if py_ok "$q"; then PY="$q"; break; fi
    done
fi

if [ -z "$PY" ]; then
    echo "CPython 3.14 not found; run bash install.sh." >&2
    exit 1
fi

exec "$PY" -X utf8 hussain_patch.py "$@"

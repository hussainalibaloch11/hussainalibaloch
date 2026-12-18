#!/usr/bin/env bash
# Hussain Tool V133 - quiet installer (Termux / Linux / WSL / macOS).
# Success output is one line: Run hussain
# Everything else is written to the install log.
set -euo pipefail

SCRIPT_VERSION="V133"
NEED_MAJOR=3
NEED_MINOR=14

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_BASE="$(basename "$SRC")"

if [ "$SRC_BASE" = ".engine" ]; then
    SRC_ROOT="$(cd "$SRC/.." && pwd)"
    SRC_ENGINE="$SRC"
else
    SRC_ROOT="$SRC"
    if [ -f "$SRC/.engine/hussain_patch.py" ]; then
        SRC_ENGINE="$SRC/.engine"
    else
        SRC_ENGINE="$SRC"
    fi
fi

TARGET="${HUSSAIN_HOME:-$SRC_ROOT}"
ENGINE="$TARGET/.engine"
PYROOT="${HUSSAIN_PYROOT:-$HOME/.hussain/py314}"
LOG_FILE="${HUSSAIN_INSTALL_LOG:-$HOME/.hussain/install.log}"

FORCE=0
NO_DEPS=0
NO_TOOLS=0
HELP=0
PY_OVERRIDE=""
BIN_DIR_OVERRIDE=""
PLAT="unix"
PKG=""
BIN_DIR=""
PY=""
PY_VERSION=""
OS=""

WRAPPER_INSTALL='#!/usr/bin/env bash
# Hussain Tool V133 - installer entry point. Logic lives in .engine/install.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/.engine/install.sh" "$@"
'
WRAPPER_RUN='#!/usr/bin/env bash
# Hussain Tool V133 - launcher entry point. Logic lives in .engine/run.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT/.engine/run.sh" "$@"
'

note() {
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    printf '%s\n' "$*" >> "$LOG_FILE" 2>/dev/null || true
}
fail() {
    note "FAIL: $*"
    printf 'install failed: %s\n' "$*" >&2
    exit 1
}

detect_os() {
    case "$(uname -s 2>/dev/null || printf 'unknown')" in
        MINGW*|CYGWIN*|MSYS*) printf 'windows' ;;
        Darwin*) printf 'macos' ;;
        Linux*)
            if [ -n "${TERMUX_VERSION:-}" ] \
               || [ -d /data/data/com.termux/files/usr/bin ]; then
                printf 'termux'
            else
                printf 'linux'
            fi
            ;;
        *) printf 'unknown' ;;
    esac
}
OS="$(detect_os)"

make_exec() {
    # Windows filesystems do not carry POSIX exec bits. Git Bash accepts chmod
    # but skips it cleanly so no install step depends on it.
    [ "$OS" != "windows" ] || return 0
    chmod "$@" >> "$LOG_FILE" 2>&1
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -f|--force) FORCE=1 ;;
            --no-deps) NO_DEPS=1 ;;
            --no-tools) NO_TOOLS=1 ;;
            --no-anim) : ;;
            --python)
                shift
                PY_OVERRIDE="${1:-}"
                [ -n "$PY_OVERRIDE" ] || fail "--python needs a path"
                ;;
            --python=*) PY_OVERRIDE="${1#*=}" ;;
            --bin-dir)
                shift
                BIN_DIR_OVERRIDE="${1:-}"
                [ -n "$BIN_DIR_OVERRIDE" ] || fail "--bin-dir needs a path"
                ;;
            --bin-dir=*) BIN_DIR_OVERRIDE="${1#*=}" ;;
            -h|--help)
                HELP=1
                return 0
                ;;
            *) fail "unknown option: $1" ;;
        esac
        shift
    done
}

detect_platform() {
    if [ "$OS" = "termux" ]; then
        PLAT="termux"; PKG="pkg"
        BIN_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"
    elif [ "$OS" = "windows" ]; then
        PLAT="windows"; PKG=""
        BIN_DIR="$HOME/bin"
    elif [ "$OS" = "macos" ]; then
        PLAT="macos"; PKG="brew"; BIN_DIR="$HOME/.local/bin"
    elif command -v apt-get >/dev/null 2>&1; then
        PLAT="debian"; PKG="apt"; BIN_DIR="$HOME/.local/bin"
    elif command -v dnf >/dev/null 2>&1; then
        PLAT="fedora"; PKG="dnf"; BIN_DIR="$HOME/.local/bin"
    elif command -v pacman >/dev/null 2>&1; then
        PLAT="arch"; PKG="pacman"; BIN_DIR="$HOME/.local/bin"
    elif command -v zypper >/dev/null 2>&1; then
        PLAT="suse"; PKG="zypper"; BIN_DIR="$HOME/.local/bin"
    else
        PLAT="linux"; PKG=""; BIN_DIR="$HOME/.local/bin"
    fi
    if [ -n "$BIN_DIR_OVERRIDE" ]; then
        BIN_DIR="$BIN_DIR_OVERRIDE"
    elif [ -n "${HUSSAIN_BIN_DIR:-}" ]; then
        BIN_DIR="$HUSSAIN_BIN_DIR"
    fi
    mkdir -p "$BIN_DIR" 2>>"$LOG_FILE" || fail "cannot create launcher dir: $BIN_DIR"
    [ -w "$BIN_DIR" ] || fail "launcher dir is not writable: $BIN_DIR"
    note "platform=$PLAT target=$TARGET bin=$BIN_DIR"
}

ensure_path() {
    case ":$PATH:" in
        *":$BIN_DIR:"*) return 0 ;;
    esac
    export PATH="$BIN_DIR:$PATH"
    local rc="$HOME/.profile"
    case "${SHELL:-}" in
        */zsh) rc="$HOME/.zshrc" ;;
        */bash) rc="$HOME/.bashrc" ;;
    esac
    [ -f "$rc" ] || : > "$rc" 2>/dev/null || true
    if [ -w "$rc" ]; then
        grep -Fq "# HUSSAIN_BIN_PATH:$BIN_DIR" "$rc" 2>/dev/null \
            || printf '\n# HUSSAIN_BIN_PATH:%s\nexport PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR" >> "$rc"
    fi
}

py_ok() {
    [ -n "${1:-}" ] || return 1
    "$1" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3,14) else 1)' \
        >/dev/null 2>>"$LOG_FILE"
}
py_version_of() {
    "$1" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || printf '?'
}

find_python() {
    local c
    if [ -n "$PY_OVERRIDE" ]; then
        if [ -x "$PY_OVERRIDE" ]; then
            :
        elif command -v "$PY_OVERRIDE" >/dev/null 2>&1; then
            PY_OVERRIDE="$(command -v "$PY_OVERRIDE")"
        else
            fail "--python not executable: $PY_OVERRIDE"
        fi
        py_ok "$PY_OVERRIDE" || fail "--python $(py_version_of "$PY_OVERRIDE") is not CPython 3.14"
        PY="$PY_OVERRIDE"
    elif [ -x "$ENGINE/python314/bin/python3" ] && py_ok "$ENGINE/python314/bin/python3"; then
        PY="$ENGINE/python314/bin/python3"
    elif [ -x "$SRC_ENGINE/python314/bin/python3" ] && py_ok "$SRC_ENGINE/python314/bin/python3"; then
        PY="$SRC_ENGINE/python314/bin/python3"
    elif [ -x "$PYROOT/bin/python3" ] && py_ok "$PYROOT/bin/python3"; then
        PY="$PYROOT/bin/python3"
    else
        for c in python3.14 python3 python; do
            if command -v "$c" >/dev/null 2>&1 && py_ok "$(command -v "$c")"; then
                PY="$(command -v "$c")"
                break
            fi
        done
    fi
    [ -n "$PY" ] || return 1
    PY_VERSION="$(py_version_of "$PY")"
    note "python=$PY ($PY_VERSION)"
    return 0
}

pkg_install() {
    [ -n "$PKG" ] || return 1
    local -a cmd
    case "$PKG" in
        pkg)  cmd=(pkg install -y "$@") ;;
        apt)
            if command -v sudo >/dev/null 2>&1; then cmd=(sudo apt-get install -y "$@")
            else cmd=(apt-get install -y "$@"); fi ;;
        dnf)
            if command -v sudo >/dev/null 2>&1; then cmd=(sudo dnf install -y "$@")
            else cmd=(dnf install -y "$@"); fi ;;
        pacman)
            if command -v sudo >/dev/null 2>&1; then cmd=(sudo pacman -S --noconfirm --needed "$@")
            else cmd=(pacman -S --noconfirm --needed "$@"); fi ;;
        zypper)
            if command -v sudo >/dev/null 2>&1; then cmd=(sudo zypper -n install "$@")
            else cmd=(zypper -n install "$@"); fi ;;
        brew) cmd=(brew install "$@") ;;
        *) return 1 ;;
    esac
    "${cmd[@]}" >> "$LOG_FILE" 2>&1
}

install_pkg_python() {
    [ -n "$PKG" ] || return 1
    case "$PLAT" in
        termux)
            pkg update -y >> "$LOG_FILE" 2>&1 || return 1
            pkg_install python python3.14 || return 1 ;;
        debian) pkg_install "python3.14" "python3.14-venv" || return 1 ;;
        fedora) pkg_install python3.14 || return 1 ;;
        arch) pkg_install python || return 1 ;;
        suse) pkg_install python314 || return 1 ;;
        macos) pkg_install python@3.14 || return 1 ;;
        *) return 1 ;;
    esac
    find_python
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 --connect-timeout 20 -o "$2" "$1" >> "$LOG_FILE" 2>&1 && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q --tries=3 --timeout=20 -O "$2" "$1" >> "$LOG_FILE" 2>&1 && return 0
    fi
    return 1
}

build_tools() {
    case "$PLAT" in
        termux)
            pkg_install clang make binutils pkg-config openssl libffi zlib \
                bzip2 xz-utils sqlite readline ncurses libandroid-support \
                ca-certificates || return 1 ;;
        debian)
            pkg_install build-essential pkg-config libssl-dev libffi-dev \
                zlib1g-dev libbz2-dev liblzma-dev libsqlite3-dev \
                libreadline-dev libncursesw5-dev curl || return 1 ;;
        fedora)
            pkg_install gcc make pkgconf-pkg-config openssl-devel libffi-devel \
                zlib-devel bzip2-devel xz-devel sqlite-devel readline-devel \
                ncurses-devel curl || return 1 ;;
        arch)
            pkg_install base-devel openssl libffi zlib bzip2 xz sqlite \
                readline ncurses curl || return 1 ;;
        suse)
            pkg_install gcc make pkg-config libopenssl-devel libffi-devel \
                zlib-devel libbz2-devel libsqlite3-devel readline-devel \
                ncurses-devel curl || return 1 ;;
        macos)
            pkg_install openssl readline sqlite3 xz zlib || return 1 ;;
    esac
    return 0
}

build_python() {
    local work="$HOME/.hussain/build" ver tarball url have="" src jobs
    build_tools || fail "build tools unavailable"
    command -v cc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1 \
        || command -v gcc >/dev/null 2>&1 || fail "no C compiler for Python 3.14"
    mkdir -p "$work" "$PYROOT" >> "$LOG_FILE" 2>&1 || fail "cannot create build dirs"
    ver="${HUSSAIN_PY_VER:-3.14.10}"
    local versions="3.14.10 3.14.9 3.14.8 3.14.7 3.14.6 3.14.5 3.14.4 3.14.3 3.14.2 3.14.1 3.14.0"
    while [ -n "$ver" ]; do
        tarball="$work/Python-$ver.tar.xz"
        if [ -s "$tarball" ] && tar -tf "$tarball" >/dev/null 2>&1; then
            have="$ver"; break
        fi
        rm -f "$tarball" 2>/dev/null || true
        url="https://www.python.org/ftp/python/$ver/Python-$ver.tar.xz"
        if fetch "$url" "$tarball" && tar -tf "$tarball" >/dev/null 2>&1; then
            have="$ver"; break
        fi
        rm -f "$tarball" 2>/dev/null || true
        if [ -n "${HUSSAIN_PY_VER:-}" ]; then break; fi
        ver="${versions#*$ver }"
        [ "$ver" != "$versions" ] || ver=""
    done
    [ -n "$have" ] || fail "could not download CPython 3.14"
    tar -C "$work" -xf "$work/Python-$have.tar.xz" >> "$LOG_FILE" 2>&1 || fail "Python extract failed"
    src="$work/Python-$have"
    jobs="$( (command -v nproc >/dev/null 2>&1 && nproc) || printf '2' )"
    case "$jobs" in ''|*[!0-9]*) jobs=2 ;; esac
    [ "$jobs" -gt 4 ] && jobs=4
    ( cd "$src" && ./configure --prefix="$PYROOT" --with-ensurepip=install \
        --disable-test-modules --without-static-libpython ) >> "$LOG_FILE" 2>&1 \
        || fail "Python configure failed"
    ( cd "$src" && make -j"$jobs" ) >> "$LOG_FILE" 2>&1 || fail "Python build failed"
    ( cd "$src" && make install ) >> "$LOG_FILE" 2>&1 || fail "Python install failed"
    [ -x "$PYROOT/bin/python3" ] || fail "built python3 missing"
    py_ok "$PYROOT/bin/python3" || fail "built python is not 3.14"
    PY="$PYROOT/bin/python3"
    PY_VERSION="$(py_version_of "$PY")"
}

ensure_python() {
    if find_python; then return 0; fi
    if install_pkg_python; then return 0; fi
    note "packaged python unavailable; building from source"
    build_python
}

copy_tree() {
    local src="$1" dst="$2" x
    mkdir -p "$dst" >> "$LOG_FILE" 2>&1 || return 1
    if command -v rsync >/dev/null 2>&1; then
        local -a ex=()
        for x in __pycache__ .hussain_tool .git backups rollback error.log luac.out \
                 '*.log'; do
            ex+=(--exclude "$x")
        done
        rsync -a "${ex[@]}" "$src"/ "$dst"/ >> "$LOG_FILE" 2>&1 && return 0
    fi
    local -a tx=()
    for x in __pycache__ .hussain_tool .git backups rollback error.log luac.out \
             '*.log'; do
        tx+=(--exclude="$x")
    done
    tar -C "$src" "${tx[@]}" -cf - . | tar -C "$dst" -xf - >> "$LOG_FILE" 2>&1
}

copy_flat_root() {
    local src="$1" dst="$2"
    mkdir -p "$dst" >> "$LOG_FILE" 2>&1 || return 1
    tar -C "$src" \
        --exclude='./Drop' --exclude='./Result' --exclude='./DROP' \
        --exclude='./RESULT' --exclude='./.engine' \
        --exclude='./install.sh' --exclude='./run.sh' \
        --exclude='./install.bat' --exclude='./run.bat' \
        --exclude='./__pycache__' --exclude='./.hussain_tool' \
        --exclude='./error.log' --exclude='./*.log' \
        --exclude='./backups' --exclude='./rollback' --exclude='./luac.out' \
        -cf - . | tar -C "$dst" -xf - >> "$LOG_FILE" 2>&1
}

is_wrapper() {
    [ -f "$1" ] || return 1
    grep -Fq 'exec bash "$ROOT/.engine/' "$1" 2>/dev/null || return 1
    if grep -Fq 'SCRIPT_VERSION=' "$1" 2>/dev/null \
       || grep -Fq 'py_ok()' "$1" 2>/dev/null; then
        return 1
    fi
    return 0
}

install_wrappers() {
    local name src tmp
    for name in install.sh run.sh; do
        src="$SRC/$name"
        tmp="$TARGET/${name}.tmp.$$"
        if [ "$SRC" != "$TARGET" ] && [ "$SRC" != "$ENGINE" ] \
           && [ -f "$src" ] && is_wrapper "$src"; then
            cp -f "$src" "$tmp" >> "$LOG_FILE" 2>&1 || fail "cannot copy wrapper $name"
        elif [ "$name" = "install.sh" ]; then
            printf '%s\n' "$WRAPPER_INSTALL" > "$tmp" || fail "cannot write $name"
        else
            printf '%s\n' "$WRAPPER_RUN" > "$tmp" || fail "cannot write $name"
        fi
        make_exec 755 "$tmp" || fail "cannot chmod $name"
        mv -f "$tmp" "$TARGET/$name" >> "$LOG_FILE" 2>&1 || fail "cannot install $name"
    done
}

move_dir_contents() {
    local old="$1" new="$2" entry base dest
    [ -d "$old" ] || return 0
    # A symlinked legacy folder points somewhere the tool does not own.
    # Migrating through it would move files out of that target, so leave it.
    [ -L "$old" ] && return 0
    mkdir -p "$new" >> "$LOG_FILE" 2>&1 || return 1
    for entry in "$old"/* "$old"/.[!.]* "$old"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        base="$(basename "$entry")"
        dest="$new/$base"
        if [ -e "$dest" ] || [ -L "$dest" ]; then
            dest="$new/${base}.legacy-$(date +%Y%m%d%H%M%S)"
        fi
        mv -- "$entry" "$dest" >> "$LOG_FILE" 2>&1 || return 1
    done
    rmdir "$old" 2>/dev/null || true
    return 0
}

rename_dir() {
    local old="$1" new="$2"
    [ -d "$old" ] || return 0
    [ -d "$new" ] && return 0
    mv "$old" "$new" >> "$LOG_FILE" 2>&1 || return 1
    return 0
}

same_dir() {
    [ "$1" = "$2" ] && return 0
    [ -d "$1" ] && [ -d "$2" ] || return 1
    [ "$(cd "$1" 2>/dev/null && pwd -P)" = "$(cd "$2" 2>/dev/null && pwd -P)" ]
}

# Unpack type mode exposes Lua only. Full unpack still uses FULL UNPACK.
ONLY_TYPES=(lua)

EXACT_DATA_DIRS=(
    "$TARGET/DROP"
    "$TARGET/DROP/PAK"
    "$TARGET/DROP/INJECT"
    "$TARGET/DROP/REPACK"
    "$TARGET/DROP/LUA"
    "$TARGET/DROP/SAVEGAMES"
    "$TARGET/RESULT"
    "$TARGET/RESULT/CUSTOMPAK"
    "$TARGET/RESULT/INJECTED"
    "$TARGET/RESULT/REPACKED"
    "$TARGET/RESULT/EXTRACTED"
    "$TARGET/RESULT/EXTRACTED/FULL UNPACK"
    "$TARGET/RESULT/SAVEGAMES"
    "$TARGET/RESULT/LUA"
)
for _only_type in "${ONLY_TYPES[@]}"; do
    _only_upper=$(printf '%s' "$_only_type" | tr '[:lower:]' '[:upper:]')
    EXACT_DATA_DIRS+=("$TARGET/RESULT/EXTRACTED/ONLY $_only_upper")
done
unset _only_type _only_upper

normalize_data_dirs() {
    local d old new
    for d in "${EXACT_DATA_DIRS[@]}"; do
        mkdir -p "$d" >> "$LOG_FILE" 2>&1 || fail "cannot create data dir: $d"
    done

    migrate_pair() {
        local src="$1" dst="$2"
        if [ -d "$src" ] && ! same_dir "$src" "$dst"; then
            move_dir_contents "$src" "$dst" || fail "cannot migrate $src"
        fi
    }
    migrate_pair "$TARGET/Drop" "$TARGET/DROP"
    migrate_pair "$TARGET/Result" "$TARGET/RESULT"
    migrate_pair "$TARGET/DROP/pak" "$TARGET/DROP/PAK"
    migrate_pair "$TARGET/DROP/Pak" "$TARGET/DROP/PAK"
    migrate_pair "$TARGET/DROP/inject" "$TARGET/DROP/INJECT"
    migrate_pair "$TARGET/DROP/Inject" "$TARGET/DROP/INJECT"
    migrate_pair "$TARGET/DROP/repack" "$TARGET/DROP/REPACK"
    migrate_pair "$TARGET/DROP/Repack" "$TARGET/DROP/REPACK"
    migrate_pair "$TARGET/DROP/lua" "$TARGET/DROP/LUA"
    migrate_pair "$TARGET/DROP/Lua" "$TARGET/DROP/LUA"
    migrate_pair "$TARGET/DROP/Savegames" "$TARGET/DROP/SAVEGAMES"
    migrate_pair "$TARGET/DROP/SaveGames" "$TARGET/DROP/SAVEGAMES"
    migrate_pair "$TARGET/RESULT/extracted" "$TARGET/RESULT/EXTRACTED"
    migrate_pair "$TARGET/RESULT/injected" "$TARGET/RESULT/INJECTED"
    migrate_pair "$TARGET/RESULT/CostomPak" "$TARGET/RESULT/CUSTOMPAK"
    migrate_pair "$TARGET/RESULT/CustomPak" "$TARGET/RESULT/CUSTOMPAK"
    migrate_pair "$TARGET/RESULT/repacked" "$TARGET/RESULT/REPACKED"
    migrate_pair "$TARGET/RESULT/Repacked" "$TARGET/RESULT/REPACKED"
    migrate_pair "$TARGET/RESULT/savegames" "$TARGET/RESULT/SAVEGAMES"
    migrate_pair "$TARGET/RESULT/SaveGames" "$TARGET/RESULT/SAVEGAMES"
    migrate_pair "$TARGET/RESULT/lua" "$TARGET/RESULT/LUA"
    migrate_pair "$TARGET/RESULT/Lua" "$TARGET/RESULT/LUA"

    find "$TARGET/DROP" "$TARGET/RESULT" -mindepth 1 -maxdepth 1 -type d \
        ! -name PAK ! -name INJECT ! -name REPACK ! -name LUA ! -name SAVEGAMES \
        ! -name CUSTOMPAK ! -name INJECTED ! -name REPACKED \
        ! -name EXTRACTED -exec rmdir {} + >> "$LOG_FILE" 2>&1 || true

    for old in "$TARGET/Drop" "$TARGET/Result" "$ENGINE/DROP" "$ENGINE/RESULT"; do
        if [ -d "$old" ] && ! same_dir "$old" "$TARGET/DROP" \
           && ! same_dir "$old" "$TARGET/RESULT"; then
            rmdir "$old" 2>/dev/null || true
        fi
    done
    find "$TARGET" -mindepth 1 -maxdepth 1 -type d -empty \
        ! -name '.engine' ! -name 'DROP' ! -name 'RESULT' \
        -exec rmdir {} + >> "$LOG_FILE" 2>&1 || true
    note "data dirs normalized"
}

prune_installed_root() {
    local entry
    [ -d "$TARGET" ] || return 0
    # Never prune a home directory or filesystem root: an HUSSAIN_HOME pointing
    # there would otherwise delete every unrelated file at the top level.
    case "$TARGET" in
        /|"$HOME"|"$HOME"/|"$HOME/.engine")
            note "skip root prune for unsafe target: $TARGET"
            return 0 ;;
    esac
    if [ -d "$HOME" ] && [ "$(cd "$TARGET" 2>/dev/null && pwd -P)" = "$(cd "$HOME" 2>/dev/null && pwd -P)" ]; then
        note "skip root prune for home target: $TARGET"
        return 0
    fi
    for entry in "$TARGET"/* "$TARGET"/.[!.]* "$TARGET"/..?*; do
        [ -e "$entry" ] || continue
        case "$(basename "$entry")" in
            .engine|DROP|RESULT|.git|.gitignore|install.sh|run.sh|hussain|README*|LICENSE*) continue ;;
        esac
        if [ -f "$entry" ] || [ -L "$entry" ]; then
            rm -f "$entry" >> "$LOG_FILE" 2>&1 || true
        elif [ -d "$entry" ]; then
            rm -rf -- "$entry" >> "$LOG_FILE" 2>&1 || true
        fi
    done
    note "installed root contains only .engine, DROP, RESULT"
}

stage_files() {
    if [ "$FORCE" -eq 1 ] && [ -d "$TARGET" ] && [ "$SRC_ENGINE" != "$ENGINE" ]; then
        case "$TARGET" in
            /|"$HOME"|"$HOME"/*/.engine) fail "refusing unsafe --force target: $TARGET" ;;
        esac
        local backup="${TARGET}.bak.$(date +%Y%m%d%H%M%S)"
        mv "$TARGET" "$backup" >> "$LOG_FILE" 2>&1 || fail "backup failed"
    fi

    mkdir -p "$TARGET" "$ENGINE" >> "$LOG_FILE" 2>&1 || fail "cannot create install dirs"
    if [ "$SRC_ENGINE" != "$ENGINE" ]; then
        if [ -f "$SRC_ENGINE/hussain_patch.py" ]; then
            copy_tree "$SRC_ENGINE" "$ENGINE" || fail "runtime copy failed"
        elif [ -f "$SRC/hussain_patch.py" ]; then
            copy_tree "$SRC" "$ENGINE" || fail "runtime copy failed"
        else
            copy_flat_root "$SRC" "$ENGINE" || fail "runtime copy failed"
            if [ -f "$SRC/install.sh" ] && ! is_wrapper "$SRC/install.sh"; then
                cp -f "$SRC/install.sh" "$ENGINE/install.sh" >> "$LOG_FILE" 2>&1 \
                    || fail "cannot stage install.sh"
            fi
            if [ -f "$SRC/run.sh" ] && ! is_wrapper "$SRC/run.sh"; then
                cp -f "$SRC/run.sh" "$ENGINE/run.sh" >> "$LOG_FILE" 2>&1 \
                    || fail "cannot stage run.sh"
            fi
        fi
    fi

    [ -f "$ENGINE/hussain_patch.py" ] || fail "staging missing hussain_patch.py"
    [ -f "$ENGINE/hussain.pyc" ] || fail "staging missing hussain.pyc"
    [ -f "$ENGINE/hussain_key.json" ] || fail "staging missing hussain_key.json"
    [ -f "$ENGINE/install.sh" ] || fail "staging missing install.sh"
    [ -f "$ENGINE/run.sh" ] || fail "staging missing run.sh"
    is_wrapper "$ENGINE/install.sh" && fail "engine install.sh is a wrapper"
    grep -Fq 'py_ok()' "$ENGINE/run.sh" 2>/dev/null || fail "engine run.sh invalid"

    mkdir -p "$ENGINE/csv/pubg" "$ENGINE/csv/bgmi" >> "$LOG_FILE" 2>&1 || fail "cannot create CSV dirs"
    if [ -f "$ENGINE/PUBG.csv" ] && [ ! -f "$ENGINE/csv/pubg/PUBG.csv" ]; then
        mv "$ENGINE/PUBG.csv" "$ENGINE/csv/pubg/PUBG.csv" >> "$LOG_FILE" 2>&1 || fail "cannot move PUBG.csv"
    fi
    if [ -f "$ENGINE/BGMI.csv" ] && [ ! -f "$ENGINE/csv/bgmi/BGMI.csv" ]; then
        mv "$ENGINE/BGMI.csv" "$ENGINE/csv/bgmi/BGMI.csv" >> "$LOG_FILE" 2>&1 || fail "cannot move BGMI.csv"
    fi
    [ -f "$ENGINE/csv/pubg/PUBG.csv" ] || fail "missing .engine/csv/pubg/PUBG.csv"
    [ -f "$ENGINE/csv/bgmi/BGMI.csv" ] || fail "missing .engine/csv/bgmi/BGMI.csv"

    mkdir -p "$ENGINE/.hussain_tool/source_manifests" >> "$LOG_FILE" 2>&1 || fail "cannot create engine state dir"
    printf '%s\n' "$SCRIPT_VERSION" > "$ENGINE/VERSION" || fail "cannot write VERSION"
    install_wrappers
    note "runtime staged"
}

validate_key() {
    [ -f "$ENGINE/license_setup.py" ] || fail "license_setup.py missing"
    "$PY" -X utf8 "$ENGINE/license_setup.py" >> "$LOG_FILE" 2>&1 || fail "tool key file invalid"
}

fix_perms() {
    local f
    for f in luac_patched luac_deep lua_patched luadec.fresh repak unluac_rs \
             PakTool.py paktool run.sh install.sh preflight.py; do
        [ -f "$ENGINE/$f" ] || fail "required engine missing: $f"
        make_exec +x "$ENGINE/$f" || fail "cannot chmod $f"
    done
    if [ "$OS" = "windows" ]; then
        return 0
    fi
    if [ -d "$ENGINE/scripts" ]; then
        find "$ENGINE/scripts" -type f \( -name '*.sh' -o -name '*.py' \) \
            -exec chmod +x {} + >> "$LOG_FILE" 2>&1 || true
    fi
    if [ -d "$ENGINE/skuy_engine" ]; then
        find "$ENGINE/skuy_engine" -maxdepth 1 -type f \
            ! -name '*.py' ! -name '*.so' ! -name '*.jar' \
            -exec chmod +x {} + >> "$LOG_FILE" 2>&1 || true
    fi
    if [ -d "$ENGINE/lua_bin" ]; then
        find "$ENGINE/lua_bin" -type f \( -name '*.exe' -o -name '*.dll' \) \
            -exec chmod +x {} + >> "$LOG_FILE" 2>&1 || true
    fi
    if [ -d "$ENGINE/python314/bin" ]; then
        find "$ENGINE/python314/bin" -maxdepth 1 -type f \
            -exec chmod +x {} + >> "$LOG_FILE" 2>&1 || true
    fi
}

have_java() { command -v java >/dev/null 2>&1; }
have_luajit() { command -v luajit >/dev/null 2>&1; }
have_luac() {
    case "$1" in
        51) command -v luac5.1 >/dev/null 2>&1 ;;
        52) command -v luac5.2 >/dev/null 2>&1 ;;
        53)
            command -v luac5.3 >/dev/null 2>&1 && return 0
            command -v luac >/dev/null 2>&1 || return 1
            luac -v 2>&1 | grep -q '5\.3'
            ;;
        54) command -v luac5.4 >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

host_tools() {
    [ "$NO_TOOLS" -eq 1 ] && return 0
    [ -n "$PKG" ] || return 0
    local pkgs=""
    case "$PLAT" in
        termux)
            have_java || pkgs="$pkgs openjdk-17"
            have_luac 51 || pkgs="$pkgs lua51"
            have_luac 52 || pkgs="$pkgs lua52"
            have_luac 53 || pkgs="$pkgs lua53"
            have_luac 54 || pkgs="$pkgs lua54"
            have_luajit || pkgs="$pkgs luajit" ;;
        debian)
            have_java || pkgs="$pkgs default-jre-headless"
            have_luac 51 || pkgs="$pkgs lua5.1"
            have_luac 52 || pkgs="$pkgs lua5.2"
            have_luac 53 || pkgs="$pkgs lua5.3"
            have_luac 54 || pkgs="$pkgs lua5.4"
            have_luajit || pkgs="$pkgs luajit" ;;
        fedora)
            have_java || pkgs="$pkgs java-17-openjdk"
            have_luac 53 || pkgs="$pkgs lua"
            have_luajit || pkgs="$pkgs luajit" ;;
        arch)
            have_java || pkgs="$pkgs jre-openjdk"
            have_luac 51 || pkgs="$pkgs lua51"
            have_luac 52 || pkgs="$pkgs lua52"
            have_luac 53 || pkgs="$pkgs lua53"
            have_luac 54 || pkgs="$pkgs lua54"
            have_luajit || pkgs="$pkgs luajit" ;;
        suse)
            have_java || pkgs="$pkgs java-17-openjdk"
            have_luac 51 || pkgs="$pkgs lua51"
            have_luac 52 || pkgs="$pkgs lua52"
            have_luac 53 || pkgs="$pkgs lua53"
            have_luac 54 || pkgs="$pkgs lua54"
            have_luajit || pkgs="$pkgs luajit" ;;
        macos)
            have_java || pkgs="$pkgs openjdk"
            if ! have_luac 51 || ! have_luac 52 || ! have_luac 53 || ! have_luac 54; then
                pkgs="$pkgs lua"
            fi
            have_luajit || pkgs="$pkgs luajit" ;;
    esac
    [ -z "$pkgs" ] && return 0
    pkg_install $pkgs || note "optional host tools unavailable"
}

install_deps() {
    [ "$NO_DEPS" -eq 1 ] && return 0
    "$PY" -m ensurepip --upgrade >> "$LOG_FILE" 2>&1 || true
    "$PY" -m pip --version >> "$LOG_FILE" 2>&1 \
        || "$PY" -m ensurepip --default-pip >> "$LOG_FILE" 2>&1 || true
    "$PY" -m pip --version >> "$LOG_FILE" 2>&1 || fail "pip unavailable"
    local flags="--upgrade --quiet --disable-pip-version-check"
    [ "$FORCE" -eq 1 ] && flags="--upgrade --force-reinstall --quiet --disable-pip-version-check"
    "$PY" -m pip install $flags rich pycryptodome lz4 zstandard gmalg \
        >> "$LOG_FILE" 2>&1 || fail "python package install failed"
}

run_preflight() {
    [ "$NO_DEPS" -eq 1 ] && return 0
    local report rc
    set +e
    report="$(cd "$ENGINE" && "$PY" -X utf8 preflight.py --json 2>> "$LOG_FILE")"
    rc=$?
    set -e
    [ "$rc" -le 1 ] || fail "preflight crashed (rc=$rc)"
    printf '%s\n' "$report" | "$PY" -c '
import json, sys
rc = int(sys.argv[1])
try:
    d = json.load(sys.stdin)
    bad = [i for i in d.get("items", []) if not i.get("ok", False) and i.get("kind") != "tool"]
    c = d.get("counts", {})
    if not c.get("total", 0) or bad or rc == 1:
        raise SystemExit(1)
except Exception:
    raise SystemExit(1)
' "$rc" >> "$LOG_FILE" 2>&1 || fail "preflight gate failed"
}

setup_launcher() {
    local launcher="$BIN_DIR/hussain" sh
    rm -f "$BIN_DIR/hussain-paktool" >> "$LOG_FILE" 2>&1 || true
    sh="$(command -v bash 2>/dev/null || printf '')"
    [ -n "$sh" ] || fail "bash is required for the hussain launcher"
    {
        printf '#!%s\n' "$sh"
        printf '# Hussain Tool V133 launcher (generated by install.sh)\n'
        printf 'TARGET=%q\n' "$TARGET"
        printf 'PYROOT=%q\n' "$PYROOT"
        printf 'PY=%q\n' "$PY"
        printf 'TARGET_PY=%q\n' "$TARGET/.engine/python314/bin/python3"
        printf 'PYTHONDONTWRITEBYTECODE=1\n'
        printf 'export PYTHONDONTWRITEBYTECODE HUSSAIN_TOOL_DIR\n'
        printf 'HUSSAIN_TOOL_DIR=%q\n' "$TARGET"
        printf 'py_ok() { "$1" -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,14) else 1)" >/dev/null 2>&1; }\n'
        printf 'if [ -x "$TARGET_PY" ] && py_ok "$TARGET_PY"; then PY="$TARGET_PY"; fi\n'
        printf 'if ! py_ok "$PY"; then\n'
        printf '  for c in "$PYROOT/bin/python3.14" "$PYROOT/bin/python3" python3.14 python3 python; do\n'
        printf '    q="$c"; [ -x "$q" ] || q="$(command -v "$c" 2>/dev/null)"; [ -n "$q" ] || continue\n'
        printf '    if py_ok "$q"; then PY="$q"; break; fi\n'
        printf '  done\nfi\n'
        printf 'if ! py_ok "$PY"; then printf "%s\\n" "hussain: CPython 3.14 required" >&2; exit 1; fi\n'
        printf '[ -f "$TARGET/.engine/hussain_patch.py" ] || { printf "%s\\n" "hussain: installation incomplete" >&2; exit 1; }\n'
        printf 'cd "$TARGET/.engine" || exit 1\n'
        printf 'exec "$PY" -X utf8 "$TARGET/.engine/hussain_patch.py" "$@"\n'
    } > "$launcher" || fail "cannot write launcher"
    make_exec +x "$launcher" || fail "cannot chmod launcher"
    grep -Fq 'exec "$PY" -X utf8 "$TARGET/.engine/hussain_patch.py" "$@"' "$launcher" \
        || fail "launcher verification failed"
    grep -Fq '# Hussain Tool V133 launcher' "$launcher" || fail "launcher header missing"
    ensure_path
}

main() {
    parse_args "$@"
    if [ "$HELP" -eq 1 ]; then
        printf '%s\n' 'usage: install.sh [--force] [--no-deps] [--no-tools] [--python PATH] [--bin-dir PATH]'
        exit 0
    fi
    note "=== install V133 ==="
    detect_platform
    ensure_python
    stage_files
    normalize_data_dirs
    validate_key
    fix_perms
    host_tools
    install_deps
    run_preflight
    setup_launcher
    prune_installed_root
    printf 'Run hussain\n'
}

main "$@"

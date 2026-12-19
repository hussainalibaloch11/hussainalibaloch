import hashlib
import importlib.util
import inspect
import json
import ntpath
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

_TOOL_DIR = Path(__file__).resolve().parent
if str(_TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOL_DIR))

# The compiled core still imports `key` for its old plaintext gate. Ship no
# key.pyc: the source launcher supplies a fail-closed stand-in before import,
# then rebinds the two globals the core exposed. The interactive gate lives
# only in keygate.py and never stores a plaintext key.
import key_compat as _key_compat
sys.modules["key"] = _key_compat.KEYMOD

# Distinct non-user answers used by the boxed prompt layer. Strings such as
# "0" already mean cancel; EOF needs its own value so it cannot silently become
# "auto first" and write a pak without consent.
_EOF_CHOICE = object()
_ALL_PAKS = object()
_ALL_FULL = object()
_INJECT_SKIP = object()
_INJECT_BACK = object()
_INJECT_ABORT = object()

from theme_engine import glyph, safe_text
from friendly_errors import friendly as friendly_error_text

frien = friendly_error_text


def _enable_windows_vt():
    """Turn on ANSI escape processing in the Windows console.

    Modern Windows 10/11 ships the VT processor but cmd.exe/PowerShell hosts
    start with it off, so every box-drawing glyph and colour code the UI emits
    comes out as literal "←[36m" garbage. ENABLE_VIRTUAL_TERMINAL_PROCESSING
    (0x0004) fixes stdout and stderr. Best effort only: a redirected console,
    an old build, or a restricted token makes this raise, and the UI already
    degrades to plain text when colour is unsupported.
    """
    try:
        import ctypes

        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _k32.GetStdHandle.restype = ctypes.c_void_p
        _k32.GetConsoleMode.argtypes = [ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_uint32)]
        _k32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        for _hid in (-11, -12):          # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            _h = _k32.GetStdHandle(_hid)
            _mode = ctypes.c_uint32(0)
            if _h in (None, 0) or _h == ctypes.c_void_p(-1).value:
                continue
            if not _k32.GetConsoleMode(_h, ctypes.byref(_mode)):
                continue
            if not (_mode.value & 0x0004):
                _k32.SetConsoleMode(_h, _mode.value | 0x0004)
    except Exception:
        pass


if sys.platform == "win32":
    _enable_windows_vt()

# The core ships as 3.14 bytecode (hussain.pyc). On a Python whose bytecode
# magic differs (e.g. a 3.13 distro python), exec_module raises a bare
# "bad magic number" ImportError. Load it directly when possible, fall back to
# hussain.py source if present, and otherwise stop with an actionable message
# instead of a traceback. Only this is version-locked; the rest of the tool is
# plain .py and runs on any 3.x.
_CORE_PY = (3, 14)


def _core_load_error(detail):
    cur = "%d.%d.%d" % sys.version_info[:3]
    line = "=" * 60
    sys.stderr.write(
        "\n%s\n"
        "  Hussain Ali: cannot load the core (hussain.pyc)\n"
        "%s\n"
        "  required python : %d.%d  (core is shipped as %d.%d bytecode)\n"
        "  running python  : %s   (%s)\n"
        "\n"
        "  fix:\n"
        "    - windows : use the bundled interpreter\n"
        "                .engine\\python314\\python.exe .engine\\hussain_patch.py\n"
        "    - termux  : pkg install python   (needs 3.%d)\n"
        "    - linux   : run with python3.%d\n"
        "\n"
        "  this message is only about the interpreter version or a corrupt\n"
        "  hussain.pyc. A missing third-party module is reported separately.\n"
        "%s\n\n"
        % (line, line, _CORE_PY[0], _CORE_PY[1], _CORE_PY[0], _CORE_PY[1],
           cur, sys.executable or "?", _CORE_PY[1], _CORE_PY[1], line)
    )
    if detail:
        sys.stderr.write("  detail: %s\n\n" % frien(detail))
    raise SystemExit(1)


# import name -> pip distribution. `sm4_custom` and the bundled engines are
# part of the payload, so a missing one means the install is incomplete, not
# that pip is needed.
_DIST_NAME = {
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodome",
    "zstandard": "zstandard",
    "lz4": "lz4",
    "gmalg": "gmalg",
    "rich": "rich",
    "univ": None,
    "mega_lua": None,
    "sm4_custom": None,
}


def _missing_dep_error(mod_name, detail):
    """Report a missing import by name instead of blaming the python version.

    The old single failure path printed "cannot load the core / required python
    3.14" for every ImportError, so an install missing `rich` sent the user off
    to change interpreters when one `pip install` was the whole fix.
    """
    dist = _DIST_NAME.get(mod_name, mod_name)
    line = "=" * 60
    sys.stderr.write(
        "\n%s\n"
        "  Hussain Ali: missing python module %r\n"
        "%s\n"
        "  the core is present and the interpreter version is fine - one\n"
        "  dependency is absent from this python environment.\n"
        "\n"
        "  fix:\n"
        % (line, mod_name, line)
    )
    if dist:
        sys.stderr.write(
            "    - windows : .engine\\python314\\python.exe -m pip install %s\n"
            "    - termux  : python -m pip install %s\n"
            "    - linux   : python3 -m pip install %s\n"
            % (dist, dist, dist)
        )
    else:
        sys.stderr.write(
            "    %r ships with the tool, so this is an incomplete install.\n"
            "    re-extract the tool archive (or reinstall) so .engine/ is whole.\n"
            % mod_name
        )
    sys.stderr.write("%s\n\n" % line)
    if detail:
        sys.stderr.write("  detail: %s\n\n" % frien(detail))
    raise SystemExit(1)


def _load_core():
    errors = []
    missing_dep = None
    version_locked = False
    for name in ("hussain.pyc", "hussain.py"):
        path = _TOOL_DIR / name
        if not path.exists():
            continue
        try:
            spec = importlib.util.spec_from_file_location("hussain", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        except ImportError as exc:
            txt = str(exc)
            if "bad magic number" in txt or "invalid pyc" in txt:
                version_locked = True
            else:
                nm = getattr(exc, "name", None)
                if nm and nm != "hussain":
                    missing_dep = nm
            errors.append("%s: %s" % (name, frien(exc)))
        except Exception as exc:  # noqa: BLE001 - surface any core import failure
            errors.append("%s: %s" % (name, frien(exc)))
    detail = "; ".join(errors)
    if missing_dep and not version_locked:
        _missing_dep_error(missing_dep, detail)
    _core_load_error(detail)



hussain = _load_core()

# The compiled core kept two entry points into the retired key.pyc path.
# Rebind both before any caller can reach a menu, --setkey, or update check.
hussain.keymod = _key_compat.KEYMOD
hussain.key_lock = _key_compat.fail_closed


def _canonical_path_text(value):
    if isinstance(value, str):
        return (value.replace("DROP/lua", "DROP/LUA")
                     .replace("RESULT/lua", "RESULT/LUA"))
    return value


def _install_console_safety():
    """Downgrade unsafe glyphs before any Rich panel parses the text.

    The compiled core still stores Unicode check marks in a few panel titles.
    Sanitizing at the boundary keeps cp936/GBK sessions from dying with
    UnicodeEncodeError without changing the shipped byte contracts.
    """
    print_fn = getattr(getattr(hussain, "console", None), "print", None)
    if callable(print_fn):
        def _clean_renderable(obj):
            if isinstance(obj, str):
                return safe_text(obj)
            for attr in ("renderable", "title", "subtitle"):
                value = getattr(obj, attr, None)
                if isinstance(value, str):
                    try:
                        setattr(obj, attr, safe_text(value))
                    except Exception:
                        pass
            return obj

        def _safe_print(*args, **kwargs):
            clean = tuple(_clean_renderable(a) for a in args)
            clean_kw = {
                k: safe_text(v) if isinstance(v, str) else v
                for k, v in kwargs.items()
            }
            return print_fn(*clean, **clean_kw)
        hussain.console.print = _safe_print

    panel_fn = getattr(hussain, "panel", None)
    if callable(panel_fn):
        def _safe_panel(*args, **kwargs):
            clean_args = tuple(safe_text(a) if isinstance(a, str) else a
                               for a in args)
            clean_kwargs = {
                k: safe_text(v) if isinstance(v, str) else v
                for k, v in kwargs.items()
            }
            return panel_fn(*clean_args, **clean_kwargs)
        hussain.panel = _safe_panel

    for name in ("show_success", "show_error", "show_info"):
        fn = getattr(hussain, name, None)
        if not callable(fn):
            continue

        def _make_safe(fn, role):
            def _safe_show(msg, *args, **kwargs):
                text = safe_text(msg) if isinstance(msg, str) else msg
                text = _canonical_path_text(text)
                if role == "show_error" and isinstance(text, str):
                    text = friendly_error_text(text)
                return fn(text, *args, **kwargs)
            return _safe_show

        setattr(hussain, name, _make_safe(fn, name))


_install_console_safety()

import engines as _engines
import assetprocs as _assets
import inject_csv as _inject_csv_mod
import inject_diagnosis as _inject_diag

# The compiled PAK Inject wizard writes through `hussain.pakmod.PakWriter`, a
# SEPARATE pak.pyc module object from the one engines.pakmod() patches. Left
# alone, wizard writes use the old writer and emit cm=1/cbs=65536 on added
# files instead of the corpus convention (cm=6/cbs=payload_size). Bind the
# byte-correct writer onto the wizard's module too.
_engines._install_unk2_fix(hussain.pakmod)

# ---- Phase-1 decrypt fix: the shipped pakcrypto froze SM4_SECRET_NEW at 19
# of the game's 25 entries. derive_sm4_key indexes (method-31) % len, so
# methods 50..55 wrapped onto the wrong secret and read_entry silently
# returned garbage instead of failing (method 55 -> index 5 instead of 24).
# Extend to the full 25-entry table; the list mutation reaches every alias
# (pak.pyc holds one as `pc`) and the derive cache is cleared so no
# pre-patch key can survive.
import pakcrypto as _pakcrypto
_REF_TAIL = (
    "wD2rP3lP9xF4mE1eC5jS",
    "rG0lR2rZ5vM6mW5lM1rR",
    "fO3kW1fE6eD0pU1kY7xK",
    "nE1jQ6qK5tW7rM8iD5vV",
    "cR0hW3gJ7cA1fJ9uR0kV",
    "iK3bV6wA7jP8aN8iI9nP",
)
_missing = 25 - len(_pakcrypto.SM4_SECRET_NEW)
if _missing > 0:
    _pakcrypto.SM4_SECRET_NEW.extend(_REF_TAIL[-_missing:])
    for _fn_name in ("_derive_sm4_key_cached", "derive_sm4_key"):
        _fn = getattr(_pakcrypto, _fn_name, None)
        if hasattr(_fn, "cache_clear"):
            _fn.cache_clear()
    del _fn, _fn_name
    del _pakcrypto

# ---- SM4 crypto lib-poison + flag fix (V5 em=50 blocker):
# sm4_custom's bootstrap compiles a tiny native .so via subprocess (no compiler
# on this host) -> raises -> caches _lib=False -> later crypto calls hit
# `lib.sm4_ecb` on a bool -> "'bool' object has no attribute 'sm4_ecb'".
# The pure-python fallback then re-reads the module-level `encrypt` flag, which
# is absent -> NameError -> poisons _lib=False -> crypto calls die.
# Fix lives in OUR layer (hussain_patch): rebind sm4_custom.encrypt_ecb /
# decrypt_ecb to wrappers that pin the flag (_lib=None first) and delegate.
import sm4_custom as _sm4c
import pakcrypto as _pakcrypto2

_sm4_enc0 = _sm4c.encrypt_ecb
_sm4_dec0 = _sm4c.decrypt_ecb

# Bind the module and the original callables as default arguments so the
# wrappers keep working after the names below are deleted from the module
# namespace (a bare closure over a deleted global raised NameError and made
# every SM4 decrypt fail).
def _hussain_sm4_encrypt(*_a, _mod=_sm4c, _orig=_sm4_enc0, **_k):
    try:
        setattr(_mod, "encrypt", True)
        setattr(_mod, "_lib", None)
    except Exception:
        pass
    return _orig(*_a, **_k)

def _hussain_sm4_decrypt(*_a, _mod=_sm4c, _orig=_sm4_dec0, **_k):
    try:
        setattr(_mod, "encrypt", False)
        setattr(_mod, "_lib", None)
    except Exception:
        pass
    return _orig(*_a, **_k)

_sm4c.encrypt_ecb = _hussain_sm4_encrypt
_sm4c.decrypt_ecb = _hussain_sm4_decrypt
_pakcrypto2.encrypt_ecb = _hussain_sm4_encrypt
_pakcrypto2.decrypt_ecb = _hussain_sm4_decrypt
del _sm4c, _pakcrypto2, _sm4_enc0, _sm4_dec0

# ---- real DROP/RESULT override (installed layout: engine files live directly
# in ~/Hussain_Tool, so DROP/RESULT are its uppercase sibling folders. The
# compiled module points at its own __file__ dir, which must NEVER hold data.
# Legacy .engine installs are migrated by install.sh before this runs.)
import paths as _paths

# Public alias: the UI must name layout constants exactly as shipped.
paths = _paths

# Error log. Hard import on purpose: hussain_logger ships in this directory
# and its own entry points are non-raising by construction, so a missing
# logger is a broken install that must fail loudly at import -- not a
# silent no-op that would swallow every record of what went wrong.
import hussain_logger
for _name, _val in (
    ("DROP", _paths.DROP_DIR),
    ("DROP_PAK", _paths.DROP_PAK),
    ("DROP_LUA", _paths.DROP_LUA),
    ("DROP_INJ", _paths.DROP_INJ),
    ("DROP_REPACK", _paths.DROP_REPACK),
    ("ENGINE_CSV_PUBG", _paths.ENGINE_CSV_PUBG),
    ("ENGINE_CSV_BGMI", _paths.ENGINE_CSV_BGMI),
    ("DROP_SAVEGAMES", _paths.DROP_SAVEGAMES),
    ("RESULT", _paths.RESULT_DIR),
    ("RESULT_EXTRACTED", _paths.RESULT_EXTRACTED),
    ("RESULT_INJECTED", _paths.RESULT_INJECTED),
    ("RESULT_REPACKED", _paths.RESULT_REPACKED),
    ("RESULT_CUSTOMPAK", _paths.RESULT_CUSTOMPAK),
    ("RESULT_LUA", _paths.RESULT_LUA),
    ("RESULT_SAVEGAMES", _paths.RESULT_SAVEGAMES),
    ("RESULT_SKINS", _paths.RESULT_SKINS),
):
    setattr(hussain, _name, _val)

for _d in (
    hussain.DROP,
    hussain.DROP_INJ,
    hussain.DROP_LUA,
    hussain.DROP_PAK,
    hussain.DROP_REPACK,
    hussain.DROP_SAVEGAMES,
    hussain.RESULT,
    hussain.RESULT_EXTRACTED,
    Path(hussain.RESULT_EXTRACTED) / "FULL UNPACK",
    hussain.RESULT_INJECTED,
    hussain.RESULT_REPACKED,
    hussain.RESULT_CUSTOMPAK,
    hussain.RESULT_LUA,
    hussain.RESULT_SAVEGAMES,
    hussain.RESULT_SKINS,
):
    _d.mkdir(parents=True, exist_ok=True)

for _ext in _paths.ONLY_TYPES:
    try:
        (Path(hussain.RESULT_EXTRACTED) / ("ONLY " + _ext.upper())).mkdir(
            parents=True, exist_ok=True)
    except Exception:
        pass


def _silence_owner_handoff():
    """Stop every error path from telling the user to send the file to an owner.

    contact_owner() is compiled into hussain.pyc and reached by six different
    error paths -- _unsupported_pak, report_error, report_unluac_error,
    pak_inject, lua_compile_path and lua_decompile_path. Each of those called it
    to print an external-contact line, so a failed Lua compile or any raised
    exception still ended with the user being told to hand the file over.

    It cannot be edited at the source level: there is no source for it, only
    Python 3.14 bytecode, and the decompilers that exist do not read 3.14. Every
    one of those call sites loads the name with LOAD_GLOBAL, which is a plain
    namespace lookup performed when the call happens. Rebinding the attribute on
    the module therefore intercepts all six at once, with no bytecode surgery
    and no risk to the menus, the key gate or the update-free startup path.

    The user still gets the real error: every caller prints its own message
    first, and hussain_logger already writes the full traceback to the local
    error log. This removes only the hand-off instruction.
    """
    hussain.contact_owner = lambda *args, **kwargs: None


_silence_owner_handoff()


def _purge_stray_engine_data_folders():
    """hussain.pyc's own module-level code builds DROP/RESULT from its own
    __file__ dir, so the exec_module() above creates Hussain_Tool/.engine/DROP
    and .engine/RESULT *before* the override above can redirect them. Those two
    folders stay empty forever once the override is in place - every real read
    and write goes to the install root - but leaving them behind ships the
    tool with five folders instead of the three it promises.

    Only runs in the .engine layout: in the dev tree the tool dir IS the data
    dir, so these paths are the real ones and must never be touched. Anything
    still holding a file is left alone as well - that is user data, and
    install.sh is what migrates it.
    """
    if _TOOL_DIR.name != ".engine":
        return
    for name in ("DROP", "RESULT"):
        stray = _TOOL_DIR / name
        if stray.is_symlink() or not stray.is_dir():
            continue
        if any(p.is_file() or p.is_symlink() for p in stray.rglob("*")):
            hussain_logger.log_warn("[!] %s still holds files - left in place." % stray)
            continue
        shutil.rmtree(stray, ignore_errors=True)


_purge_stray_engine_data_folders()



def _legacy_repacked_dir():
    """The lowercase RESULT/REPACKED/ twin - but only when it is genuinely a
    DIFFERENT directory from RESULT/Repacked/.

    Windows and macOS are case-insensitive: 'repacked' and 'Repacked' are the
    same folder there. Treating lowercase 'repacked' as a legacy leftover on
    those platforms deleted the repack that had just been written, and because
    the purge also runs at import time, every launch wiped RESULT/Repacked
    before the user could open it. Measured on Windows 11: Repack reported
    "5 files repacked", printed the output path, and RESULT/ was left with no
    Repacked folder at all.

    Returns None when the two names collapse onto one directory.
    """
    good = _paths.RESULT_REPACKED
    legacy = hussain.RESULT / "repacked"
    try:
        if not legacy.is_dir():
            return None
        # Path.__eq__ is case-insensitive on WindowsPath and case-sensitive on
        # PosixPath, so this is exactly the platform question being asked.
        # resolve() also folds symlinks and case-variant spellings.
        if legacy.resolve() == good.resolve():
            return None
    except OSError as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._legacy_repacked_dir:96", _hussain_exc)
        return None
    return legacy


def _purge_legacy_repacked_folders():
    """Merge the lowercase legacy twin into RESULT/REPACKED/ without data loss.

    Older releases + the stale one-liner install.sh created RESULT/repacked
    (the compiled engine era wrote RESULT+'repacked'). Android's case-sensitive
    FS keeps BOTH 'REPACKED' and 'repacked' forever -> "RESULT/ me 2 folders".
    Moving every child across removes the duplicate; a name that already
    exists gets a "(n)" suffix instead of replacing the user's file, and the
    legacy folder is removed only after it is empty. Nothing is deleted.

    Never runs on a case-insensitive filesystem - see _legacy_repacked_dir()."""
    legacy = _legacy_repacked_dir()
    if legacy is None:
        return
    good = _paths.RESULT_REPACKED
    try:
        good.mkdir(parents=True, exist_ok=True)
        children = sorted(legacy.iterdir(), key=lambda p: p.name.lower())
    except OSError as _hussain_exc:
        hussain_logger.log_exc(
            "hussain_patch._purge_legacy_repacked_folders:list", _hussain_exc)
        return
    moved = failed = 0
    for src in children:
        target = good / src.name
        if target.exists() or target.is_symlink():
            if src.is_file():
                stem, suffix = src.stem, src.suffix
            else:
                stem, suffix = src.name, ""
            i = 1
            while True:
                target = good / "{} ({}){}".format(stem, i, suffix)
                if not target.exists() and not target.is_symlink():
                    break
                i += 1
        try:
            shutil.move(str(src), str(target))
            moved += 1
        except OSError as _hussain_exc:
            failed += 1
            hussain_logger.log_exc(
                "hussain_patch._purge_legacy_repacked_folders:move", _hussain_exc)
    if failed:
        hussain_logger.log_warn(
            "[!] legacy RESULT/repacked left in place: {} item(s) could not "
            "be moved.".format(failed))
        return
    try:
        legacy.rmdir()
    except OSError:
        return
    if moved:
        hussain_logger.log_info(
            "legacy RESULT/repacked merged into RESULT/REPACKED ({} item(s))."
            .format(moved))


_purge_legacy_repacked_folders()

# ENTER (nothing typed) in Custom Pak -> full skeleton (all folders + all
# file names, zero-byte bodies). Sentinel returned by _pick_folders.
_SKELETON = "\x00_CUSTOM_SKELETON_"

# CustomPak plan bounds. The full original path list is painted in one box;
# these only bound how many paths/files the operator may choose.
_MAX_CUSTOM_PATHS = 500
_MAX_CUSTOM_FILES = 5000
# A 42k-entry pak declares 5704 folder paths. Painting every one of them made
# the PATH prompt a 440 KB box that took seconds to draw on a phone. Numbers
# past this window stay valid (and any path can be typed), only the preview is
# capped.
_CUSTOM_PATH_ROWS = 40

# ---- default Unreal Engine AES key for UE4 paks ---------------------------
# The user's real UE4 AES key. Auto-applied to UE4-standard paks across
# UNPACK / REPACK / INJECT (Ue4Pak.aes_key drives BOTH extract and repack).
# A blank AES key input now means "use this default" instead of "no key".
# Publg/tencent paks are NOT affected (their own SM4/SIMPLE crypto needs no
# key and runs through the `pak` module, not Ue4Pak). If you get a *different*
# pak set with its own key, just change this hex to that key.
DEFAULT_UE4_AES_KEY_HEX = (
    "8A75AFDF1C74AB55B79DC1DD4ABE4B01360A059D77F243EF4EFADA41A59D71A0"
)


def _ue4_key_bytes(hex_str=None):
    """Hex string (optionally 0x/- prefixed) -> AES-128/192/256 key bytes."""
    h = (hex_str or DEFAULT_UE4_AES_KEY_HEX).strip()
    h = h.replace("0x", "").replace("0X", "").replace("-", "").replace(" ", "")
    try:
        b = bytes.fromhex(h)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._ue4_key_bytes:125", _hussain_exc)
        return None
    return b if len(b) in (16, 24, 32) else None


def _patch_ue4_default_key():
    """Make Ue4Pak use DEFAULT_UE4_AES_KEY when no aes_key is passed.

    Covers UNPACK, REPACK and INJECT at a single point because all three build
    Ue4Pak and Ue4Pak.aes_key drives both extract (read_encoded_entry) and
    repack (write_entry). The key is only ever applied to *encrypted* entries
    / encrypted index, so an edited or un-encrypted ue4 pak is untouched and
    the tencent (PUBG) path is untouched -> nothing breaks.
    """
    base = hussain.ue4mod.Ue4Pak
    if getattr(base, "_hussain_default_key_wrapped", False):
        return

    class _DefaultKeyUe4Pak(base):
        def __init__(self, file_path, aes_key=None):
            if not aes_key:
                aes_key = _ue4_key_bytes(DEFAULT_UE4_AES_KEY_HEX)
            super().__init__(file_path, aes_key)

    _DefaultKeyUe4Pak._hussain_default_key_wrapped = True
    hussain.ue4mod.Ue4Pak = _DefaultKeyUe4Pak
    # also expose the wrapper under the same module name for any direct use
    hussain.ue4mod.Ue4Pak._hussain_original = base


_patch_ue4_default_key()


# Set when _pak_problem_box() has already told the user, in plain words, that a
# specific file is not a supported pak. The batch summary checks it so one bad
# file does not produce three separate complaints: the box, a per-file info
# line, and a closing "no files were extracted" error that restates the same
# thing. The box alone is enough.
_PAK_BOX_SHOWN = False

# Set by the one-box result emitter. The next pause waits for Enter without
# painting a second, unboxed "ENTER -> Continue" copy of the same row.
_SILENT_NEXT_PAUSE = False

# Repeated at the top of every live file box. Long runs scroll the original
# pick menu off screen, so each continuation box must restate what was chosen.
_LIVE_CONTEXT = []


def _boxed_progress(title, collect_files=False, unpack=None):
    """Use the shell's fixed-height progress box when a shell is attached.
    Fall back to the compiled progress UI for bare CLI runs. The compiled
    `_ProgressUI.log` writes raw per-file lines outside every box, which is
    exactly what the shell adapter replaces.

    UNPACK uses the same box as every other mode. The file counter and byte
    bar come through separate callbacks; engine chatter cannot become a list.
    """
    vip = getattr(hussain, "_vip_ref", None)
    if vip is not None:
        try:
            import vip_ui
            return vip_ui.make_progress_callback(
                vip, title=title, collect_files=collect_files, unpack=unpack)
        except Exception as _exc:
            hussain_logger.log_exc("hussain_patch._boxed_progress", _exc)
    return hussain._ProgressUI(title=title)


def _vip_ref():
    return getattr(hussain, "_vip_ref", None)


def _vip_num(digit):
    """Rich markup for a displayed menu digit from the active theme."""
    fn = getattr(hussain, "_vip_num", None)
    if callable(fn):
        return fn(digit)
    vip = _vip_ref()
    theme = getattr(vip, "theme", None)
    try:
        from theme_engine import Theme, DEFAULT_THEME
        cyc = Theme(getattr(theme, "name", DEFAULT_THEME)).number_cycle()
    except Exception:
        cyc = {"5": 228}
    return "bold color(%d)" % cyc.get(str(digit), cyc.get("5", 228))


def _stdin_can_wait():
    """A manual continue is only legal when a human terminal can answer."""
    try:
        return bool(sys.stdin is not None and sys.stdin.isatty())
    except Exception:
        return False


def _write_pause_prompt():
    global _SILENT_NEXT_PAUSE
    if _SILENT_NEXT_PAUSE:
        _SILENT_NEXT_PAUSE = False
        return
    vip = _vip_ref()
    if vip is not None:
        try:
            vip.write(vip.theme.apply("  Press ENTER to continue", "dim") + "\n")
            return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._write_pause_prompt:vip", _hussain_exc)
    try:
        sys.stdout.write("  Press ENTER to continue\n")
        sys.stdout.flush()
    except Exception:
        pass


def pause(sec=None):
    """Manual continue on PC and Termux; piped or scripted runs never hang."""
    _write_pause_prompt()
    if not _stdin_can_wait():
        return
    vip = _vip_ref()
    if vip is not None:
        try:
            vip.wait_enter(label="")
            return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch.pause:vip", _hussain_exc)
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass


hussain.pause = pause


def _show_context(main, files=(), title="WORKING FILE", **kwargs):
    """One context box for every operation that works on named files."""
    vip = _vip_ref()
    if vip is None:
        return
    fn = getattr(vip, "show_file_context", None)
    if not callable(fn):
        return
    try:
        fn(main, files, title=title, **kwargs)
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch._show_context", _exc)


def _write_line(text=""):
    """One plain output line through the active VIP shell when possible."""
    vip = _vip_ref()
    line = str(text) + "\n"
    if vip is not None:
        try:
            vip.write(line)
            return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._write_line:vip", _hussain_exc)
    try:
        sys.stdout.write(line)
        sys.stdout.flush()
    except Exception:
        pass


def _write_panel(title, lines, role="info", reset=True):
    """One box-drawn panel through the VIP shell (plain lines without it).

    Fallback screens used to call ``hussain.console.print`` directly, which
    bypassed the shell's frame/repaint contract. Everything now goes through
    ``vip.box`` when a shell is attached and through ``_write_line`` otherwise.
    """
    from vip_ui import _boxed_box

    body = [safe_text(line) for line in (lines or ())]
    vip = _vip_ref()
    if vip is not None:
        try:
            box = vip.box.draw_box(body, "heavy", title=safe_text(title),
                                   color_role=role)
            paint = getattr(vip, "_paint_frame", None)
            if callable(paint):
                paint(box, reset=reset)
            else:
                vip.write(box + "\n")
            return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._write_panel:vip", _hussain_exc)
    _write_line(_boxed_box("\n".join(body), title=title, role=role))


def _plain_line(text):
    """Strip Rich markup from a fallback-only line before writing it."""
    return re.sub(r"\[(?:[/!])?[A-Za-z][^\]]*\]", "", str(text))


def _render_path_prompt(title, question, rows=(), main=None, token=None,
                        marker=None):
    """Paint one selection box with the typed-input marker inside the box.

    The question text stays in the compiled fallback. In the boxed UI the
    title and the numbered rows already carry the meaning; using the question
    as the marker made answers read as "Choose pak to unpack: 5" and put the
    cursor after a sentence instead of after SELECT. Callers with a named
    input row (for example "1st File: > ") pass ``marker`` explicitly.
    """
    vip = _vip_ref()
    if vip is None:
        return False
    fn = getattr(vip, "path_prompt_box", None)
    if not callable(fn):
        return False
    try:
        kwargs = {}
        if token:
            kwargs["token"] = token
        marker = str(marker or (glyph("arrow") + " SELECT:"))
        box = fn(marker, rows, title=title, main=main, **kwargs)
        writer = getattr(vip, "write_prompt_box", None)
        if callable(writer):
            writer(box, marker, fallback=title)
        else:
            vip.write(box + "\n")
        return True
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch._render_path_prompt", _exc)
        return False


def _ask_boxed(title, question, rows=(), main=None, fallback=None, token=None,
               marker=None):
    """Read one answer. Boxed when the shell is attached, compiled otherwise."""
    if _render_path_prompt(title, question, rows, main, token, marker=marker):
        vip = _vip_ref()
        return vip._ask("")
    if fallback is not None:
        return str(fallback or "")
    if rows:
        _write_line(title)
        _write_line(question)
        for row in rows:
            if isinstance(row, (tuple, list)):
                _write_line("{}  {}".format(row[0], row[1]))
            else:
                _write_line(str(row))
    prompt = str(marker or "-> SELECT:")
    return str(hussain.safe_input(prompt) or "")


def _consume_eof():
    """Report and clear EOF once, so a later prompt cannot act on stale EOF."""
    try:
        eof = bool(hussain.eof_exit())
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._consume_eof", _hussain_exc)
        return False
    if not eof:
        return False
    try:
        hussain._EOF = False
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._consume_eof:clear", _hussain_exc)
    return True


def _inject_abort(message="Cancelled — nothing injected."):
    """One cancel/failure panel and one continue for every Inject early exit."""
    hussain.show_error(message)
    hussain.pause()
    return None


def _canonical_inject_target(value, paths=()):
    """Return a safe pak-relative target, or None for an unsafe path.

    The pak index is a virtual game path. A drive letter, leading slash or an
    unresolved ``..`` can never name a game file: the shipped unpacker silently
    quarantines those entries instead, so the user sees success while the game
    never loads the edit. Reject them before dedup and before the writer.
    """
    text = str(value or "").strip().strip("'\"`").replace("\\", "/")
    if not text:
        return None
    drive, tail = ntpath.splitdrive(text)
    if drive or tail.startswith("/"):
        return None
    parts = []
    for seg in tail.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(seg)
    if not parts:
        return None
    normalized = "/".join(parts)
    if not _safe_inject_target(normalized):
        return None
    return _canonical_pak_path(paths, normalized)


def _declared_entry_body(reader, entry):
    """Return exactly the payload declared by the pak index.

    em17 SM4 bodies decode with a block pad past uncompressed_size. Unpack,
    verify, inject and CustomPak copies all work on the declared prefix.
    """
    body = bytes(reader.read_entry(entry) or b"")
    declared = int(getattr(entry, "uncompressed_size", 0) or 0)
    if declared > 0 and len(body) > declared:
        return body[:declared]
    return body


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


_LEGACY_SOURCE_NAME = ".hussain_source.json"


def _source_manifest_path(edit_dir):
    """Store the source guard outside the extracted tree.

    The old manifest sat at the root of RESULT/EXTRACTED/<pak>. Repack walked
    that tree and packed it into the game archive, and Unpack showed it as an
    extra file that did not come from the pak. The guard still needs to follow
    one exact extracted directory, so key the file by that directory's resolved
    path inside .engine/.hussain_tool/source_manifests/.
    """
    key = hashlib.sha256(
        str(Path(edit_dir).resolve()).encode("utf-8", "replace")
    ).hexdigest()[:32]
    return Path(_paths.SOURCE_STORE) / ("source_{}.json".format(key))


def _remove_legacy_source_manifest(edit_dir):
    """Remove an old in-tree manifest without touching any pak file."""
    legacy = Path(edit_dir) / _LEGACY_SOURCE_NAME
    try:
        if legacy.is_file():
            legacy.unlink()
    except OSError as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._remove_legacy_source_manifest", _hussain_exc)


def _write_source_manifest(pakf, edit_dir):
    """Record the exact pak bytes an extracted tree was produced from."""
    try:
        src = Path(pakf)
        manifest = {
            "version": 1,
            "name": src.name,
            "size": src.stat().st_size,
            "sha256": _sha256_file(src),
            "edit_dir": str(Path(edit_dir).resolve()),
        }
        target = _source_manifest_path(edit_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                          encoding="utf-8")
    except Exception as _hussain_exc:
        # A manifest is a guard, not the operation. Never turn a good unpack
        # into a failure because a read-only/odd filesystem refused metadata.
        hussain_logger.log_exc("hussain_patch._write_source_manifest", _hussain_exc)
    _remove_legacy_source_manifest(edit_dir)


def _stale_source_message(pakf, edit_dir):
    """Refuse repack unless this exact tree has a valid guard for this pak.

    A missing or unreadable guard is not freshness. It means an unpack failed
    to record metadata, the tree was copied, or the guard was edited. Every
    one of those must fail closed before a writer is touched.
    """
    _remove_legacy_source_manifest(edit_dir)
    manifest_file = _source_manifest_path(edit_dir)
    if not manifest_file.is_file():
        return (
            "This extracted tree has no source guard.\n\n"
            "Re-unpack the current pak, apply the same edits again, then "
            "repack. The original pak was not modified."
        )
    try:
        old = json.loads(manifest_file.read_text(encoding="utf-8"))
        src = Path(pakf)
        size = src.stat().st_size
        digest = _sha256_file(src)
        bound = str(old.get("edit_dir", ""))
        want_dir = str(Path(edit_dir).resolve())
        if (not isinstance(old, dict) or bound != want_dir
                or int(old.get("size", -1)) < 0
                or not str(old.get("sha256", ""))):
            raise ValueError("source guard is incomplete")
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._stale_source_message", _hussain_exc)
        return (
            "This extracted tree's source guard could not be read.\n\n"
            "Re-unpack the current pak, apply the same edits again, then "
            "repack. The original pak was not modified."
        )
    if int(old.get("size", -1)) == size and str(old.get("sha256", "")).lower() == digest:
        return None
    return (
        "This pak changed after it was unpacked.\n"
        "The extracted tree belongs to the earlier {}\n"
        "file ({} bytes, SHA-256 {}).\n\n"
        "Re-unpack the current pak, apply the same edits again, then repack. "
        "The original pak was not modified.".format(
            str(old.get("name") or src.name), old.get("size", "?"),
            str(old.get("sha256", "?"))[:16]
        )
    )


def _migrate_legacy_source_manifests():
    """Move manifests from old unpacked trees into the hidden guard store."""
    extracted = Path(_paths.RESULT_EXTRACTED)
    if not extracted.is_dir():
        return
    try:
        children = sorted(extracted.iterdir(), key=lambda p: p.name)
    except OSError as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._migrate_legacy_source_manifests:list", _hussain_exc)
        return
    for child in children:
        if not child.is_dir():
            continue
        legacy = child / _LEGACY_SOURCE_NAME
        if not legacy.is_file():
            continue
        try:
            raw = legacy.read_bytes()
            json.loads(raw.decode("utf-8"))
            target = _source_manifest_path(child)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            legacy.unlink()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._migrate_legacy_source_manifests:move", _hussain_exc)


_migrate_legacy_source_manifests()


def _tint(text, role):
    """Colour one choice row by role; stays plain in the compiled fallback."""
    vip = _vip_ref()
    theme = getattr(vip, "theme", None) if vip is not None else None
    if theme is None:
        return str(text)
    try:
        return theme.apply(str(text), role)
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch._tint", _exc)
        return str(text)


# Old numbered file view: bold gold number, one colour per file from the
# original 20-colour cycle, white size. No line is emitted outside the box.
_OLD_FILE_COLOURS = (
    45, 51, 39, 118, 119, 155, 82, 208, 214, 220,
    228, 198, 204, 213, 218, 147, 141, 105, 177, 183,
)


def _empty_unpack_stats():
    return {"file_rows": [], "elapsed": 0.0, "output": ""}


def _numbered_file_rows(vip, messages):
    from vip_ui import _match_file_log, format_file_lines

    try:
        width = vip.box._resolve_width(None) - 4
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch._numbered_file_rows:width", _exc)
        width = 72
    rows = []
    number = 0
    for message in messages or ():
        parsed = _match_file_log(message)
        if parsed is None:
            name, size = safe_text(message).strip(), ""
        else:
            name, size = parsed[0], parsed[1]
        name = safe_text(name).strip()
        if not name:
            continue
        number += 1
        rows.extend(format_file_lines(number, name, size, width=width))
    return rows


def _display_path(value):
    """Keep destinations readable without losing the tool-relative path."""
    from paths import TOOL_DIR

    parts = []
    for raw in str(value or "").split("; "):
        text = raw.strip()
        if not text:
            continue
        try:
            candidate = Path(text)
            if candidate.is_absolute():
                text = candidate.resolve().relative_to(Path(TOOL_DIR).resolve()).as_posix()
        except Exception:
            pass
        parts.append(text)
    return "; ".join(parts) or "-"


def _live_progress(title, root=None, context=None):
    """Live append-only file boxes. Falls back to the old frame only when no
    VIP shell exists; compiled CLI runs keep their original behaviour."""
    vip = _vip_ref()
    if vip is None:
        return None
    try:
        import vip_ui

        return vip_ui.make_live_file_callback(
            vip, title=title, root=root,
            context=_LIVE_CONTEXT if context is None else context)
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch._live_progress", _exc)
        return None


def _rows_from_tree(root):
    """Real file rows from disk. Used when a worker reports a count but no
    per-file log — the detail box must never invent a row."""
    rootp = Path(root)
    rows = []
    try:
        if rootp.is_file():
            return ["{}  ({} bytes)".format(rootp.name, rootp.stat().st_size)]
        items = list(sorted(rootp.rglob("*")))
    except OSError as _exc:
        hussain_logger.log_exc("hussain_patch._rows_from_tree:walk", _exc)
        return rows
    for path in items:
        try:
            if not path.is_file() or _paths.is_internal_rel(path.relative_to(rootp)):
                continue
            rows.append("{}  ({} bytes)".format(
                path.relative_to(rootp).as_posix(), path.stat().st_size))
        except (OSError, ValueError) as _exc:
            hussain_logger.log_exc("hussain_patch._rows_from_tree:stat", _exc)
    return rows


_OPERATION_LABELS = {
    "UNPACKED": "Unpack",
    "INJECTED": "Inject",
    "REPACKED": "Repack",
    "CUSTOMPAK": "CustomPak",
    "CUSTOM PAK": "CustomPak",
    "COMPILED": "Compile",
    "DECOMPILED": "Decompile",
    "ENCRYPTED": "Encrypt",
    "DECRYPTED": "Decrypt",
    "CLEANED": "Clean",
}


def _operation_label(title):
    text = safe_text(title).strip().upper()
    return _OPERATION_LABELS.get(text, text.title() or "Operation")


def _result_rows(title, count, output, elapsed, extra=(), notes=()):
    """The one success/error row contract used by every result box."""
    from vip_ui import _fmt_dur

    file_value = "-"
    for label, value in (extra or ()):
        if safe_text(label).strip().upper() in ("PAK", "PAK FILE", "FILE"):
            text = safe_text(value).strip()
            if text:
                file_value = text
                break
    rows = [
        "DONE  {} file(s)".format(int(count or 0)),
        "Where : {}".format(safe_text(output)),
        "Elapsed: {}".format(_fmt_dur(elapsed)),
    ]
    if file_value != "-":
        rows.insert(1, "File  : {}".format(safe_text(file_value)))
    notes = [friendly_error_text(x) for x in (notes or ()) if str(x).strip()]
    if notes:
        rows.append("WARN: {}".format(notes[0]))
        if len(notes) > 1:
            rows.append("... +{} more (see error.log)".format(len(notes) - 1))
    rows.extend(["", "Press ENTER to continue"])
    return rows


def _paint_result_lines(rows, paint):
    """Old result-box colours: DONE success, warnings warn, footer dim."""
    body = []
    for line in rows:
        text = safe_text(line)
        if text == "Press ENTER to continue":
            body.append(paint(text, "dim"))
        elif text.startswith("DONE"):
            body.append(paint("DONE", "success") + paint(text[4:], "text"))
        elif text.startswith("WARN:") or text.startswith("... +"):
            body.append(paint(text, "warn"))
        else:
            body.append(paint(text, "text"))
    return body


def _emit_unpacked_complete(targets, count, elapsed, outputs=(), notes=None):
    """One fixed UNPACKED result box; no file list or path list."""
    from vip_ui import clear_unpack_state

    try:
        output = str(list(outputs or ())[0]) if outputs else "-"
    except Exception:
        output = "-"
    try:
        items = list(targets or ())
        if len(items) > 1:
            name = "{} paks".format(len(items))
        else:
            name = Path(items[0]).name if items else "-"
    except Exception:
        name = "-"
    _emit_operation_complete(
        "UNPACKED", "Files", count, output, elapsed,
        extra=(("PAK", name),), notes=notes or (), ok=True)
    clear_unpack_state()


def _emit_operation_complete(title, count_label, count, output, elapsed,
                             extra=(), notes=(), ok=True):
    """One fixed result box: title, five rows, then Press ENTER to continue."""
    global _SILENT_NEXT_PAUSE
    vip = _vip_ref()
    row_title = safe_text(title)
    rows = _result_rows(row_title, count, output, elapsed, extra, notes)
    if not ok:
        rows[0] = "Operation: {}".format(_operation_label(row_title))
        rows.insert(1, "The operation could not finish. No partial output was kept.")
    if vip is None:
        message = "\n".join(rows)
        (hussain.show_success if ok else hussain.show_error)(message)
        return
    paint = getattr(vip.theme, "apply", lambda s, role="text": safe_text(s))
    body = _paint_result_lines(rows, paint)
    box = vip.box.draw_box(body, "rounded",
                           title=safe_text(row_title if ok else "ERROR"),
                           color_role="success" if ok else "error")
    try:
        vip._last_outcome = "SUCCESS" if ok and not notes else (
            "WARN" if ok else "ERROR")
    except Exception:
        pass
    vip._paint_frame(box, reset=True)
    _SILENT_NEXT_PAUSE = True


def _emit_success_box(vip, title, count, out, elapsed, messages, notes=None):
    """One fixed result box. File rows stay capped; the footer never changes."""
    rows = _result_rows(title, count, out, elapsed, (), notes)
    extra_rows = _numbered_file_rows(vip, messages)
    if extra_rows:
        rows[-2:-2] = extra_rows[:4]
    paint = getattr(getattr(vip, "theme", None), "apply",
                    lambda s, role="text": safe_text(s))
    body = _paint_result_lines(rows, paint)
    box = vip.box.draw_box(body, "rounded", title=safe_text(title),
                           color_role="success")
    try:
        vip._last_outcome = "WARN" if notes else "SUCCESS"
    except Exception:
        pass
    vip._paint_frame(box, reset=True)


def _pak_problem_box(pakf, kind, heading, box=True, problems=None, note=None):
    """Plain, self-contained failure box for a pak the tool cannot open.

    The compiled core's own handler for this case also printed an "owner"
    line telling the user to hand the file to somebody, which is noise: the
    user only needs to know the file is not a pak this tool supports, or that
    the folder is empty. Kept local so the wording is fully under our control.
    Batch callers pass ``box=False`` and collect the same wording in
    ``problems`` for one summary panel.
    """
    global _PAK_BOX_SHOWN
    name = _PakName(pakf)
    if kind == "zip":
        detail = '"{}" is a ZIP archive, not a PAK file.'.format(name)
    else:
        detail = '"{}" is not a supported PAK format.'.format(name)
    if note:
        detail += "\n" + friendly_error_text(note)[:160]
    if not box:
        if problems is not None:
            problems.append("{} {}".format(heading.rstrip("."), detail))
        return
    _PAK_BOX_SHOWN = True
    hussain.show_error(
        "{}\n{}\n\nCheck that you are using the original .pak file.".format(
            heading, detail
        )
    )


def _show_handler_error(exc):
    """One visible error panel in UI mode; compiled logging alone is silent."""
    raw = str(exc) or "Operation failed."
    low = raw.lower()
    if ("stored sha1 mismatch" in low or "payload readback mismatch" in low
            or "repacked entry missing" in low):
        msg = (
            "The repack failed verification: the source pak or the extracted "
            "files changed after unpack.\n"
            "Re-unpack this pak, apply the edits again, then repack.\n"
            "The unverified output is kept for inspection in "
            "RESULT/REPACKED/_UNVERIFIED/."
        )
    else:
        msg = friendly_error_text(exc)
    vip = _vip_ref()
    if vip is not None:
        fn = getattr(vip, "error_box", None)
        if callable(fn):
            try:
                fn([msg])
                return
            except Exception as _hussain_exc:
                hussain_logger.log_exc("hussain_patch._show_handler_error:box", _hussain_exc)
    if hasattr(hussain, "show_error"):
        hussain.show_error(msg)


def _set_unpack_total(progress, pakf, kind=None, ext_filter=None):
    """Give the unpack progress box the archive's real file total.

    The unpacker streams bytes, so the progress callback only sees byte
    totals. The visible Files counter needs the entry count up front. With a
    type filter, only the entries that can actually be written are counted.
    """
    tell = getattr(progress, "on_total", None)
    if not callable(tell):
        return
    wanted = _engines._norm_ext_set(ext_filter)
    reader = None
    try:
        mod = _engines.ue4mod() if kind == "ue4" else _engines.pakmod()
        reader = mod.PakReader(str(pakf))
        if kind == "ue4":
            files = list(getattr(reader, "files", None) or ())
            if wanted is not None:
                files = [f for f in files
                         if _engines._entry_ext(f) in wanted]
            total = len(files)
        else:
            dirs = getattr(reader, "dirs", None) or {}
            total = 0
            if isinstance(dirs, dict):
                for dirpath, files in dirs.items():
                    if wanted is None:
                        total += len(files)
                        continue
                    for name in files:
                        if _engines._entry_ext(
                                "{}{}".format(dirpath, name)) in wanted:
                            total += 1
        if total > 0:
            tell(files=total, bytes_total=None)
    except Exception:
        return
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass


def _unpack_one(pakf, out, log=None, progress=None, box=True, problems=None,
                show_context=True, stats=None, ext_filter=None):
    """Unpack a single pak -> out. Returns (n, kind). IETA: engines layer.

    `stats` is an optional out-parameter: harness callers keep the historic
    two-value return while UI callers receive the file rows and elapsed time
    needed by the result box.

    `ext_filter` limits extraction to the given extensions (tencent engine).
    """
    if stats is not None:
        stats.clear()
        stats.update(_empty_unpack_stats())
    kind = hussain.detect_pak_type(pakf)
    if kind not in ("tencent", "ue4"):
        _pak_problem_box(pakf, kind, "This pak is not supported.",
                         box=box, problems=problems)
        return 0, kind
    if show_context:
        _show_context(_PakName(pakf), (), title="PAK FILE", mode=kind)
    n = 0
    ui = None
    t0 = time.monotonic()
    rows = []
    elapsed = 0.0
    # V112: engines layer auto-tries saved/shipped AES keys now; passing
    # None (instead of the default) lets a user's working key win first.
    aes_key = None
    try:
        if log is None or progress is None:
            # UI runs get append-only live boxes. The compiled CLI path keeps
            # its own progress object, which has no VIP shell to write to.
            ui = _live_progress("UNPACKING", root=out)
            if ui is None:
                ui = _boxed_progress("PAK | {}".format(_PakName(pakf)),
                                     collect_files=True)
            _set_unpack_total(ui, pakf, kind, ext_filter)
            with ui:
                kwargs = {"kind": kind, "aes_key": aes_key, "log": ui.log}
                try:
                    params = inspect.signature(_engines.unpack_pak).parameters
                    if "progress" in params:
                        kwargs["progress"] = (
                            getattr(progress, "progress", progress)
                            if progress is not None
                            else getattr(ui, "progress", ui))
                    if "on_file" in params and hasattr(ui, "on_file"):
                        kwargs["on_file"] = ui.on_file
                    if "ext_filter" in params and ext_filter:
                        kwargs["ext_filter"] = ext_filter
                except Exception:
                    pass
                n = _engines.unpack_pak(pakf, out, **kwargs)
        else:
            _set_unpack_total(progress, pakf, kind, ext_filter)
            kwargs = {"kind": kind, "aes_key": aes_key, "log": log}
            if progress is not None:
                kwargs["progress"] = getattr(progress, "progress", progress)
                on_file = getattr(progress, "on_file", None)
                if callable(on_file):
                    kwargs["on_file"] = on_file
                if ext_filter:
                    kwargs["ext_filter"] = ext_filter
            n = _engines.unpack_pak(pakf, out, **kwargs)
    except Exception as e:
        hussain_logger.log_exc("hussain_patch._unpack_one", e)
        _pak_problem_box(pakf, kind, "Could not unpack this pak.",
                         box=box, problems=problems,
                         note=friendly_error_text(e))
        if ui is not None and hasattr(ui, "clear"):
            ui.clear()
        if stats is not None:
            stats["elapsed"] = max(0.0, time.monotonic() - t0)
        return 0, kind
    try:
        elapsed = float(ui.elapsed()) if (ui is not None and hasattr(ui, "elapsed")) \
            else max(0.0, time.monotonic() - t0)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._unpack_one:elapsed", _hussain_exc)
        elapsed = max(0.0, time.monotonic() - t0)
    if ui is not None:
        rows = [safe_text(x) for x in (getattr(ui, "files", None) or ())]
        if hasattr(ui, "clear"):
            ui.clear()
    if n > 0 and not rows:
        # A worker that only reported a count is not an excuse to show an empty
        # detail box. Read the files it actually wrote instead of inventing any.
        rows = _rows_from_tree(out)
    if stats is not None:
        stats.update({
            "file_rows": rows,
            "elapsed": elapsed,
            "output": str(out),
        })
        caller_rows = [
            safe_text(x) for x in (getattr(progress, "files", None) or ())
        ] if progress is not None else []
        if caller_rows:
            stats["file_rows"] = caller_rows
    if n > 0:
        _write_source_manifest(pakf, out)
    if kind == "tencent":
        _warn_undecrypted(pakf, box=box, problems=problems)
    return n, kind


def _warn_undecrypted(pakf, box=True, problems=None):
    """Re-print the tencent quarantine warning after the progress UI closed."""
    global _PAK_BOX_SHOWN
    good, bad, undec = getattr(_engines, "_LAST_TENCENT_VERIFY", (None, None, None))
    if not bad:
        return
    methods = "/".join(str(u) for u in (undec or [])) or "unknown"
    if not box:
        if problems is not None:
            problems.append(
                "{}: {}/{} entries could NOT be decrypted (method {}); "
                "raw payloads were quarantined.".format(
                    _PakName(pakf), len(bad), len(good) + len(bad), methods))
        return
    _PAK_BOX_SHOWN = True
    hussain.show_error(
        "{}/{} entries could NOT be decrypted (encryption method {}).\n\n"
        "The pak is NOT damaged and its SHA1 index is clean - this build "
        "just cannot decrypt method {}.\nThose files were MOVED to:\n"
        "  {}\n\nThey are the raw encrypted payload, not the real files. Do "
        "not edit them.".format(
            len(bad), len(good) + len(bad), methods, methods,
            _extracted_root_display(pakf)))


def _extracted_root_display(pakf):
    try:
        return str(Path(paths.RESULT_EXTRACTED) / "FULL UNPACK"
                   / Path(pakf).stem / "_quarantine")
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._extracted_root_display", _hussain_exc)
        return "RESULT/EXTRACTED/_quarantine/"

def _PakName(pakf):
    try:
        return Path(pakf).name
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._PakName:188", _hussain_exc)
        return str(pakf)


def _normalized_pak_path(value):
    return str(value or "").strip("/").replace("\\", "/")


def _canonical_path_map(paths):
    """lower-case pak path -> exact stored path from the pak index."""
    out = {}
    for p in paths or ():
        got = _normalized_pak_path(p)
        out.setdefault(got.lower(), got)
    return out


def _pak_name_map(paths):
    """lower-case basename -> all exact stored paths with that basename."""
    out = {}
    for p in paths or ():
        got = _normalized_pak_path(p)
        out.setdefault(got.rsplit("/", 1)[-1].lower(), []).append(got)
    return out


def _canonical_pak_path(paths, target):
    """Return the pak's exact stored case for a case-insensitive match."""
    want = _normalized_pak_path(target)
    return _canonical_path_map(paths).get(want.lower(), want)


def _unique_out_dir(base):
    """base, base (1), base (2) ... — existing files are never overwritten."""
    out = Path(base)
    # A dangling symlink is not "free": mkdir/open would follow it and write
    # somewhere the tool does not own. Treat any link as an occupied name.
    if not out.exists() and not out.is_symlink():
        return out
    i = 1
    while True:
        cand = out.parent / "{} ({})".format(out.name, i)
        if not cand.exists() and not cand.is_symlink():
            return cand
        i += 1


def _unique_out_file(path):
    """Same as _unique_out_dir but for a single file — keep original name,
    suffix (1), (2) ... — existing files are never overwritten."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return path
    i = 1
    while True:
        cand = path.with_name("{} ({}){}".format(path.stem, i, path.suffix))
        if not cand.exists() and not cand.is_symlink():
            return cand
        i += 1


def _rel_ext(rel):
    """Lower-case extension without the dot, or "" when there is none."""
    name = str(rel or "").replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    ext = name.rsplit(".", 1)[-1].strip().lower()
    # A real type is short and plain (uasset, uexp, ushaderbytecode). Dotted
    # UE object names like "Foo.M_Plate_show_32" are not extensions.
    return ext if re.match(r"^[0-9a-z]{1,16}$", ext) else ""


def _ext_label(ext):
    text = re.sub(r"[^0-9a-z]+", "_", str(ext or "").lower()).strip("_")
    return text.upper()


def _only_dir(ext):
    """Flat output folder for one type: RESULT/EXTRACTED/ONLY <EXT>."""
    return Path(paths.RESULT_EXTRACTED) / ("ONLY " + _ext_label(ext))


def _choose_unpack_type():
    """UNPACK TYPE MODE: Lua or full unpack.

    One numbered type keeps the list short. ENTER still performs a full
    unpack for the selected pak(s).
    """
    try:
        _only_dir("lua").mkdir(parents=True, exist_ok=True)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._choose_unpack_type:mkdir", _hussain_exc)

    rows = [
        _numbered_row(1, "ONLY LUA", role="secondary",
                      mark=".lua files, flat"),
        _tint("ENTER = FULL UNPACK", "success"),
        _tint("0 = cancel", "error"),
    ]
    bad = ""
    while True:
        shown = list(rows) + ([bad] if bad else [])
        c = _ask_boxed("UNPACK TYPE MODE", "Choose what to unpack:", shown,
                       main="UNPACK TYPE MODE")
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            return "full"
        c = str(c).strip()
        if c == "0":
            return None
        if c == "1":
            return "lua"
        bad = _tint("Invalid. Pick 1 or 0.", "error")


def _show_pak_list(paks):
    rows = []
    for i, p in enumerate(paks, 1):
        try:
            size = p.stat().st_size
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._show_pak_list:265", _hussain_exc)
            size = 0
        hsize = (
            "{:.1f} MB".format(size / 1048576)
            if size >= 1048576
            else "{:.0f} KB".format(size / 1024)
        )
        rows.append("{} = {}  {}".format(i, p.name, hsize))
    _write_panel("FILES IN DROP/PAK/ ({})".format(len(rows)), rows,
                 role="success")


def _numbered_row(number, text, role="text", mark=""):
    """One row: blue number, white/default name, role-coloured trailing mark."""
    head = "{} = ".format(_tint(str(number), "number"))
    tail = _tint(str(text), role)
    if mark:
        tail += "  " + _tint(str(mark), role)
    return head + tail


def _choose_pak_index(n, paks, label, question="Choose a pak:",
                      main="CHOOSE PAK", auto=False):
    """Choose one numbered pak. No ENTER/auto-first shortcut by default."""
    boxed = _vip_ref() is not None
    if not boxed:
        _show_pak_list(paks)
        _write_line(_tint("0 = cancel", "error"))
    rows = [_numbered_row(i, _PakName(p))
            for i, p in enumerate(paks[:n], 1)]
    rows.append(_tint("0 = cancel", "error"))
    if auto:
        rows.append(_tint("ENTER = auto first", "success"))
    bad = ""
    while True:
        shown = list(rows)
        if bad:
            shown.append(bad)
        c = _ask_boxed(label, question, shown, main=main)
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            return 0 if auto else None
        if c.strip() == "0":
            return None
        try:
            i = int(c.strip()) - 1
            if 0 <= i < n:
                return i
        except ValueError as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._choose_pak_index:296", _hussain_exc)
        bad = _tint("Invalid number. Pick 1 to {}.".format(n), "error")


def _drop_paks():
    """Only PAKs from DROP/PAK/, in stable order."""
    return [p for p in _drop_items() if _is_pak(p)]


def _choose_unpack_index(paks):
    """Pick one pak, ALL PAKS + type menu, or ENTER = all paks full unpack."""
    n = len(paks)
    rows = [_numbered_row(i, _PakName(p))
            for i, p in enumerate(paks, 1)]
    rows.append(_tint("ENTER = FULL UNPACK ALL PAKS", "success"))
    rows.append(_tint("A = UNPACK ALL PAKS (TYPE MODE)", "success"))
    rows.append(_tint("0 = cancel", "error"))
    bad = ""
    while True:
        shown = list(rows) + ([bad] if bad else [])
        c = _ask_boxed("UNPACK MODE", "Choose a pak:", shown,
                       main="UNPACK MODE")
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            return _ALL_FULL
        c = str(c).strip()
        if c == "0":
            return None
        if c.upper() == "A":
            return _ALL_PAKS
        if c.isascii() and c.isdigit():
            try:
                i = int(c) - 1
            except (TypeError, ValueError):
                i = -1
            if 0 <= i < n:
                return i
        bad = _tint("Invalid number. Pick 1 to {}, A, or 0.".format(n),
                    "error")


def _choose_file_index(items, title, main="CHOOSE FILE", allow_all=False,
                       allow_skip=False):
    """One numbered file list. ENTER = ALL and S = Skip are opt-in.

    Long lists paginate instead of growing past the terminal. Numbers stay
    global, so a user can still type the exact file from any page.
    """
    n = len(items)
    page_size = 15
    pages = max(1, (n + page_size - 1) // page_size)
    page = 0
    bad = ""
    while True:
        start = page * page_size
        end = min(n, start + page_size)
        rows = [_numbered_row(i, _PakName(p))
                for i, p in enumerate(items[start:end], start + 1)]
        if allow_all:
            rows.append(_tint("ENTER = ALL files", "success"))
        if allow_skip:
            rows.append(_tint("S = Skip", "secondary"))
        if pages > 1:
            rows.append(_tint("N = next page    P = previous page", "success"))
            rows.append(_tint("Page {}/{}".format(page + 1, pages), "secondary"))
        rows.append(_tint("0 = cancel", "error"))
        shown = list(rows) + ([bad] if bad else [])
        c = _ask_boxed(title, "Choose a file:", shown, main=main)
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            return [] if allow_all else None
        c = str(c).strip()
        if c == "0":
            return None
        if allow_skip and c.upper() == "S":
            return _INJECT_SKIP
        if pages > 1 and c.upper() == "N":
            page = min(page + 1, pages - 1)
            bad = ""
            continue
        if pages > 1 and c.upper() == "P":
            page = max(page - 1, 0)
            bad = ""
            continue
        if c.isascii() and c.isdigit():
            try:
                i = int(c) - 1
            except (TypeError, ValueError):
                i = -1
            if 0 <= i < n:
                return i
        hint = ", N/P for page" if pages > 1 else ""
        bad = _tint("Invalid number. Pick 1 to {}{}.".format(n, hint),
                    "error")


def _choose_csv_files(items):
    """CSV-mode FILE MODE. ENTER selects every DROP/INJECT/ file."""
    return _choose_file_index(items, "FILE MODE", main="CSV INJECT",
                              allow_all=True)


def _detect_sku(pakf):
    """Best-effort PUBG/BGMI hint from the chosen pak's own name/path."""
    text = str(pakf).lower()
    if "bgmi" in text or "battlegrounds india" in text:
        return "BGMI"
    if ("pubg" in text or "krmobile" in text or "tencent.ig" in text
            or "gameforpeace" in text or "game_patch" in text):
        return "PUBG"
    return None


def _numbered_extract_dir(root, stem):
    """Exact ``stem`` folder under root, or its newest ``stem (n)`` sibling."""
    root = Path(root)
    exact = root / stem
    if exact.is_dir():
        return exact
    try:
        entries = list(root.iterdir())
    except OSError:
        return None
    siblings = []
    for p in entries:
        if not p.is_dir():
            continue
        m = re.fullmatch(re.escape(stem) + r" \((\d+)\)", p.name)
        if m:
            siblings.append((int(m.group(1)), p))
    if not siblings:
        return None
    siblings.sort(key=lambda item: item[0])
    return siblings[-1][1]


def _extracted_folder_for_pak(pakf):
    """Full-unpack folder for a pak: FULL UNPACK/<stem>, then legacy root."""
    stem = Path(pakf).stem
    base = Path(paths.RESULT_EXTRACTED)
    for root in (base / "FULL UNPACK", base):
        found = _numbered_extract_dir(root, stem)
        if found is not None:
            return found
    return None


def _choose_repack_pak(paks):
    """REPACK base-pak chooser. The extracted tree is never consulted."""
    rows = [_numbered_row(i, _PakName(pak)) for i, pak in enumerate(paks, 1)]
    rows.append(_tint("0 = cancel", "error"))
    bad = ""
    while True:
        shown = list(rows) + ([bad] if bad else [])
        c = _ask_boxed("REPACK PAK", "Choose the base pak to repack:",
                       shown, main="REPACK PAK")
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            return None
        c = str(c).strip()
        if c == "0":
            return None
        if c.isascii() and c.isdigit():
            try:
                i = int(c) - 1
            except (TypeError, ValueError):
                i = -1
            if 0 <= i < len(paks):
                return paks[i]
        bad = _tint("Invalid number. Pick 1 to {}.".format(len(paks)), "error")


def _ask_inject_path(f, paths, allow_skip=False, file_label=None):
    """PATH MODE for one inject file.

    Returns ``(target, is_new)``. ``_INJECT_SKIP`` (in a tuple) means S,
    ``None`` means 0/cancel, and ``_EOF_CHOICE`` means a closed input stream.
    ENTER replaces the same-basename path when the PAK has one; any number or
    a typed path is also accepted.
    """
    f = Path(f)
    exact = [_normalized_pak_path(p) for p in (paths or ())]
    canon = _canonical_path_map(exact)
    lower = {p.lower() for p in exact}
    matches = [p for p in exact
               if p.rsplit("/", 1)[-1].lower() == f.name.lower()]

    n = len(exact)
    page_size = 15
    pages = max(1, (n + page_size - 1) // page_size)
    page = 0
    if matches:
        try:
            page = exact.index(matches[0]) // page_size
        except ValueError:
            page = 0

    label = str(file_label or f.name)
    bad = ""
    while True:
        start = page * page_size
        end = min(n, start + page_size)
        rows = []
        for i, p in enumerate(exact[start:end], start + 1):
            present = p in matches
            mark = ("● This file exists in PAK — ENTER to replace."
                    if present else "")
            rows.append(_numbered_row(
                i, p, "success" if present else "text", mark))
        if matches:
            if len(matches) == 1:
                rows.append(_tint(
                    "● 1 PAK path matches this filename — ENTER replaces it.",
                    "success"))
            else:
                rows.append(_tint(
                    "● {} PAK paths match — ENTER will not guess; choose a "
                    "number.".format(len(matches)), "error"))
        rows.append(_tint("Or type a pak-relative path manually", "info"))
        if allow_skip:
            rows.append(_tint("S = Skip", "info"))
        rows.append(_tint(
            "OBB PAK example: ShadowTrackerExtra/Content/Lua/GameLua/Mod/"
            "BRMod/Gameplay/Core", "info"))
        rows.append(_tint(
            "UE4 PAK example: Content/Lua/GameLua/Mod/BRMod/Gameplay/Core",
            "info"))
        if pages > 1:
            rows.append(_tint("N = next page    P = previous page", "success"))
            rows.append(_tint("Page {}/{}".format(page + 1, pages),
                              "secondary"))
        rows.append(_tint("0 = cancel", "error"))
        shown = list(rows) + ([bad] if bad else [])
        ans = _ask_boxed(
            "PATH MODE", "Choose target path for {}:".format(f.name),
            shown, main=label)
        if not ans:
            if _consume_eof():
                return _EOF_CHOICE
            if len(matches) == 1:
                return matches[0], False
            if len(matches) > 1:
                bad = _tint(
                    "{} paths match {}. Pick a number or type the exact "
                    "path.".format(len(matches), f.name), "error")
                continue
            bad = _tint(
                "No file named {} in this PAK. Enter a number or type a path."
                .format(f.name), "error")
            continue
        c = str(ans).strip()
        if c == "0":
            return None
        if allow_skip and c.upper() == "S":
            return (_INJECT_SKIP, "Skipped by operator")
        if pages > 1 and c.upper() == "N":
            page = min(page + 1, pages - 1)
            bad = ""
            continue
        if pages > 1 and c.upper() == "P":
            page = max(page - 1, 0)
            bad = ""
            continue
        if c.isascii() and c.isdigit():
            try:
                i = int(c) - 1
            except (TypeError, ValueError):
                i = -1
            if 0 <= i < n:
                picked = exact[i]
                return canon.get(picked.lower(), picked), False
            bad = _tint("Invalid number. Pick 1 to {}.".format(n), "error")
            continue
        target = _canonical_inject_target(c, exact)
        if target is None:
            bad = _tint("Invalid path. Use a pak-relative path.", "error")
            continue
        if target.lower() in lower:
            return target, False
        leaf = target.rsplit("/", 1)[-1]
        if leaf != f.name and "." not in leaf:
            with_name = _canonical_inject_target(
                "{}/{}".format(target, f.name), exact)
            target = with_name or target
        return target, True


def _choose_csv_sku(pakf):
    """CSV MODE. Exactly 1 = PUBG or 2 = BGMI; no auto selection."""
    rows = [_tint("1. PUBG", "number"),
            _tint("2. BGMI", "number"),
            _tint("0 = cancel", "error")]
    bad = ""
    while True:
        shown = list(rows) + ([bad] if bad else [])
        ans = _ask_boxed("CSV MODE", "Choose CSV type:", shown,
                         main="CSV MODE")
        if not ans:
            if _consume_eof():
                return _EOF_CHOICE
            bad = _tint("Choose 1 = PUBG or 2 = BGMI.", "error")
            continue
        c = str(ans).strip().upper()
        if c == "0":
            return None
        if c in ("1", "PUBG"):
            return "PUBG"
        if c in ("2", "BGMI"):
            return "BGMI"
        bad = _tint("Invalid CSV mode. Choose 1, 2, or 0.", "error")


def _choose_csv_mapping(sku):
    """Fixed engine CSV. No CSV chooser and no DROP/CSV folder."""
    csv_file = _paths.ENGINE_CSV_PUBG if sku == "PUBG" else _paths.ENGINE_CSV_BGMI
    try:
        if not csv_file.is_file():
            hussain.show_error(
                "Fixed CSV missing: .engine/{}.csv\n"
                "Reinstall Hussain Ali Tool V5, then try again.".format(sku))
            hussain.pause()
            return None
    except OSError as exc:
        hussain_logger.log_exc("hussain_patch._choose_csv_mapping", exc)
        hussain.show_error("Cannot read .engine/{}.csv".format(sku))
        hussain.pause()
        return None
    return csv_file


def ensure_input_folder():
    """Pick only .pak files from DROP/PAK (OBB support removed)."""
    paks = [p for p in hussain.drop_files(hussain.DROP_PAK, [".pak"])
            if not _paths.is_internal_rel(
                Path(p).relative_to(Path(hussain.DROP_PAK)))]
    if not paks:
        hussain.show_error(
            "The pak folder is empty.\nAdd your .pak file to DROP/PAK/ and try again."
        )
        hussain.pause()
        return None
    return hussain.pick_file(
        hussain.DROP_PAK,
        "Choose a PAK file [bold {}](DROP/PAK/)[/bold {}]".format(hussain.MUTED, hussain.MUTED),
        [".pak"],
    )


def _is_pak(p):
    try:
        return Path(p).suffix.lower() == ".pak"
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._is_pak:321", _hussain_exc)
        return False


def _drop_items():
    """ALL files in DROP/PAK — .pak files are paks, everything else is assets/raw."""
    base = Path(hussain.DROP_PAK)
    if not base.is_dir():
        return []
    return [p for p in sorted(base.rglob("*"))
            if p.is_file()
            and not _paths.is_internal_rel(p.relative_to(base))]


def _copy_standalone(f):
    """Standalone non-pak file: raw copy -> RESULT/EXTRACTED/<name>/."""
    f = Path(f)
    raw_dir = _unique_out_dir(paths.RESULT_EXTRACTED / f.stem)
    raw_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, raw_dir / f.name)
    return str(raw_dir)


def _flatten_subset(stage, dest, exts, failures=None):
    """Move matching files from a staged tree into one flat folder.

    ``failures`` (optional list) receives the names that could not be moved so
    the caller can report them instead of silently losing an extracted file.
    """
    wanted = {str(e or "").lower().lstrip(".") for e in exts}
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    moved = 0
    for src in sorted(Path(stage).rglob("*"), key=lambda p: str(p).lower()):
        if not src.is_file():
            continue
        if _rel_ext(src.name) not in wanted:
            continue
        try:
            target = _unique_out_file(dest / src.name)
            shutil.move(str(src), str(target))
            moved += 1
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._flatten_subset:move", _hussain_exc)
            if failures is not None:
                failures.append(src.name)
    return moved


def _drop_stage(stage):
    try:
        shutil.rmtree(str(stage), ignore_errors=True)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._drop_stage", _hussain_exc)
    try:
        _source_manifest_path(stage).unlink()
    except Exception:
        pass


def pak_extract():
    """UNPACK MODE: one pak or ALL PAKS, then UNPACK TYPE MODE."""
    global _PAK_BOX_SHOWN, _LIVE_CONTEXT
    _PAK_BOX_SHOWN = False
    _LIVE_CONTEXT = []
    try:
        import vip_ui
        vip_ui._UNPACK_STATE.update({
            "active": True, "started": False, "completed": False,
        })
    except Exception as _exc:
        hussain_logger.log_exc("hussain_patch.pak_extract:unpack_state", _exc)
    paks = _drop_paks()
    if not paks:
        hussain.show_error(
            "No .pak files found in DROP/PAK/.\n"
            "Add a PAK there, then try again."
        )
        hussain.pause()
        return
    chosen = _choose_unpack_index(paks)
    if chosen is _EOF_CHOICE:
        return
    if chosen is None:
        hussain.show_info("Cancelled — nothing unpacked.")
        hussain.pause()
        return
    if chosen is _ALL_FULL:
        targets = list(paks)
        bulk = True
        mode = "full"           # ENTER: all paks, straight to FULL UNPACK
    elif chosen is _ALL_PAKS:
        targets = list(paks)
        bulk = True
        mode = None             # A: all paks, then the type menu
    else:
        targets = [paks[chosen]]
        bulk = False
        mode = None

    if mode is None:
        # Type mode offers Lua or ENTER = full unpack.
        mode = _choose_unpack_type()
        if mode is _EOF_CHOICE:
            return
        if mode is None:
            hussain.show_info("Cancelled — nothing unpacked.")
            hussain.pause()
            return

    if bulk:
        _LIVE_CONTEXT = [("PAKS", "ALL ({})".format(len(targets))),
                         ("STEP", "1/1")]
    else:
        _LIVE_CONTEXT = [("PAK", _PakName(targets[0])), ("STEP", "1/1")]

    notes = []
    t0 = time.monotonic()
    total_files = 0
    outputs = []
    full_root = Path(paths.RESULT_EXTRACTED) / "FULL UNPACK"

    for idx, pakf in enumerate(targets, 1):
        stage = None
        try:
            if mode == "full":
                full_root.mkdir(parents=True, exist_ok=True)
                out = _unique_out_dir(full_root / pakf.stem)
            else:
                # Stage keeps the engine's own tree + verification intact; the
                # final folder stays flat, one file per pak entry name.
                out = _only_dir(mode)
                out.mkdir(parents=True, exist_ok=True)
                stage = Path(tempfile.mkdtemp(
                    prefix="_stage_", dir=str(paths.RESULT_EXTRACTED)))

            ui = _boxed_progress("UNPACKING", collect_files=False)
            ui.phase("FILE {}/{} : {}".format(
                idx, len(targets), _PakName(pakf)))
            with ui:
                n, _kind = _unpack_one(
                    pakf, out if mode == "full" else stage,
                    log=ui.log, progress=ui, box=False,
                    problems=notes, show_context=False,
                    ext_filter=None if mode == "full" else [mode])

            if mode == "full":
                if n > 0:
                    total_files += int(n)
                    outputs.append(out)
            else:
                if n > 0:
                    failed = []
                    moved = _flatten_subset(stage, out, [mode], failures=failed)
                    if moved > 0:
                        total_files += moved
                    if failed:
                        notes.append(
                            "{}: {} .{} file(s) could not be moved: {}".format(
                                _PakName(pakf), len(failed), mode,
                                ", ".join(failed[:3])))
                    if moved <= 0:
                        notes.append(
                            "{}: no .{} files could be written.".format(
                                _PakName(pakf), mode))
                elif not bulk:
                    notes.append(
                        "{}: no .{} entries found in this pak.".format(
                            _PakName(pakf), mode))
        except Exception as exc:
            hussain_logger.log_exc("hussain_patch.pak_extract:unpack", exc)
            notes.append("{}: {}".format(_PakName(pakf),
                                         friendly_error_text(exc)))
        finally:
            if stage is not None:
                _drop_stage(stage)

    elapsed = max(0.0, time.monotonic() - t0)
    if total_files > 0:
        if mode == "full":
            display_out = full_root if bulk else outputs[0]
        else:
            display_out = _only_dir(mode)
        _emit_unpacked_complete(targets, total_files, elapsed,
                                [display_out], notes)
    else:
        hussain.show_error(
            "No files were extracted. The PAK may be encrypted or unsupported."
            + ("\n\n" + "\n".join("· " + x for x in notes[:4])
               if notes else "")
        )
    hussain.pause()


def _finish_report(pakf, n, kind, out, unpack=None):
    if n == 0 and _PAK_BOX_SHOWN:
        return
    if n == 0:
        hussain.show_error(
            "{}: no files extracted. The pak may be encrypted or "
            "not supported.".format(pakf.name)
        )
        return
    unpack = unpack or _empty_unpack_stats()
    vip = _vip_ref()
    if vip is not None:
        return
    hussain.show_success("UNPACKED")


_compiled_pak_inject = hussain.pak_inject
_compiled_inject_working_bytes = getattr(hussain, "_inject_working_bytes", None)
_show_success_original = None


def _inject_filename_error(f):
    """Reject names the pak writer cannot round-trip as UTF-8 text."""
    try:
        str(Path(f).name).encode("utf-8")
    except UnicodeEncodeError:
        return "filename uses an unsupported encoding"
    return None


def _safe_inject_target(target):
    """True for a pak-relative path a game index can actually hold.

    CSV rows and hand-typed paths share this gate: no leading/trailing
    separator, no empty/`.`/`..` segment, no control character, no edge
    whitespace that would silently become a different on-disk name, and no
    tool-internal staging tree.
    """
    raw = str(target or "")
    text = raw.strip()
    if raw != text:
        return False
    if not text or text.startswith(("/", "\\")) or text.endswith("/"):
        return False
    # A drive-relative or drive-absolute token is a real path on Windows even
    # though it is only a name on POSIX. Staging uses this same string, so
    # never let it select a location outside the temp tree.
    if (len(text) >= 2 and text[1] == ":"
            and text[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"):
        return False
    if "\\" in text:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    parts = text.split("/")
    if any((not p) or p in (".", "..") or p != p.strip() for p in parts):
        return False
    return not _paths.is_internal_rel(text)


def _inject_working_bytes(f):
    """Keep the compiled byte contract, record only the chosen label."""
    if _compiled_inject_working_bytes is None:
        raise RuntimeError("_inject_working_bytes is unavailable in hussain.pyc")
    prepared = _compiled_inject_working_bytes(f)
    try:
        data, label = prepared
        _inject_diag.record_working_file(f, label, data)
    except Exception:
        pass
    return prepared


if _compiled_inject_working_bytes is not None:
    hussain._inject_working_bytes = _inject_working_bytes


def _install_inject_result_shim():
    """Consume the read-only diagnosis without adding UI noise."""
    global _show_success_original
    if _show_success_original is not None:
        return
    original = getattr(hussain, "show_success", None)
    if original is None:
        return
    _show_success_original = original

    def _show_success(msg, *args, **kwargs):
        text = str(msg)
        if (text.lower().startswith("done") and "injected" in text.lower()
                and "game-ready" in text.lower()):
            try:
                _inject_diag.finish()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("hussain_patch._show_success:894", _hussain_exc)
        return _show_success_original(text, *args, **kwargs)

    hussain.show_success = _show_success


def _restore_inject_result_shim():
    """Restore the compiled global so no other flow sees the shim."""
    global _show_success_original
    if _show_success_original is None:
        return
    try:
        if getattr(hussain, "show_success", None) is not None:
            hussain.show_success = _show_success_original
    finally:
        _show_success_original = None


def _boxed_pick_match(matches, f):
    rows = ["{} = {}".format(i, m) for i, m in enumerate(matches, 1)]
    ans = _ask_boxed("PAK PATH", "Several paths match:",
                     rows, main=f.name)
    if not ans:
        if _consume_eof():
            return _EOF_CHOICE
        return matches[0]
    try:
        i = int(ans.strip()) - 1
    except ValueError:
        return None
    return matches[i] if 0 <= i < len(matches) else None


def _boxed_resolve_inject_path(f, pakf, kind, paths, folders):
    """Resolve one target. Returns (path, is_new), EOF, skip, or None cancel.

    Skips carry their reason so the caller can report every skipped file in the
    single result panel instead of stacking error panels above that panel.
    """
    name_map = _pak_name_map(paths)
    matches = list(name_map.get(f.name.lower(), ()))
    suggestion = matches[0] if matches else None
    existing_low = set(_canonical_path_map(paths))
    rows = []
    if suggestion:
        rows.append("auto -> " + suggestion)
    else:
        rows.append("{} not found in this pak".format(f.name))
    rows.append("ENTER = auto | number = folder | path = full path")
    rows.append("OBB PAK example: ShadowTrackerExtra/Content/Lua/GameLua/Mod/BRMod/Gameplay/Core")
    rows.append("UE4 PAK example: Content/Lua/GameLua/Mod/BRMod/Gameplay/Core")
    for i, folder in enumerate(folders, 1):
        rows.append("{} = {}".format(i, folder))
    answer = _ask_boxed("WHERE TO PUT FILE", "Choose target path:",
                        rows, main=f.name)
    inp = str(answer or "").strip()
    if not inp:
        if _consume_eof():
            return _EOF_CHOICE
        inp = ""
    if inp.isascii() and inp.isdigit():
        try:
            i = int(inp)
        except (TypeError, ValueError):
            return (_INJECT_SKIP, "Invalid folder number ({})".format(inp))
        if 1 <= i <= len(folders):
            target = _canonical_inject_target(
                "{}/{}".format(folders[i - 1], f.name), paths)
            if target is None:
                return (_INJECT_SKIP, "Invalid folder number ({})".format(inp))
            return target, target.lower() not in existing_low
        return (_INJECT_SKIP, "Invalid folder number ({})".format(inp))
    if inp:
        typed = _canonical_inject_target(inp, paths)
        if typed is None:
            return (_INJECT_SKIP, "Invalid target path for {}".format(f.name))
        if typed.lower() in existing_low:
            return typed, False
        last = typed.split("/")[-1]
        target = typed if last == f.name or "." in last else \
            _canonical_inject_target("{}/{}".format(typed, f.name), paths)
        if target is None:
            return (_INJECT_SKIP, "Invalid target path for {}".format(f.name))
        return target, target.lower() not in existing_low
    if len(matches) == 1:
        target = _canonical_inject_target(matches[0], paths)
        return (target, False) if target else (_INJECT_SKIP, "Invalid pak path")
    if len(matches) > 1:
        chosen = _boxed_pick_match(matches, f)
        if chosen is _EOF_CHOICE:
            return _EOF_CHOICE
        if chosen:
            target = _canonical_inject_target(chosen, paths)
            return (target, False) if target else (_INJECT_SKIP, "Invalid pak path")
        return None
    if not folders:
        return (_INJECT_SKIP, "No folders exist in this pak")
    rows = ["{} = {}".format(i, x) for i, x in enumerate(folders, 1)]
    ans = _ask_boxed("PAK FOLDER", "Choose a folder for {}:".format(f.name),
                     rows, main=f.name)
    if not ans:
        if _consume_eof():
            return _EOF_CHOICE
        return None
    try:
        i = int(str(ans).strip()) - 1
    except ValueError:
        return (_INJECT_SKIP, "Invalid folder number")
    if not (0 <= i < len(folders)):
        return (_INJECT_SKIP, "Invalid folder number")
    target = _canonical_inject_target(
        "{}/{}".format(folders[i], f.name), paths)
    if target is None:
        return (_INJECT_SKIP, "Invalid folder number")
    return target, target.lower() not in existing_low


def _inject_tencent_only(pakf, kind):
    """One actionable refusal for any non-Tencent inject path."""
    hussain.show_error(
        "Inject works on Tencent paks only.\n"
        '"{}" is a {} pak, and the writer this option uses reads a Tencent\n'
        "index, so it cannot open this archive.\n\n"
        "For a UE4 pak use Unpack -> edit -> Repack instead.".format(
            _PakName(pakf), str(kind or "unknown").upper()
        )
    )


def _inject_skip_rows(skips, limit=12):
    rows = ["  {}: {}".format(label, reason) for label, reason in skips[:limit]]
    if len(skips) > limit:
        rows.append("  ... and {} more".format(len(skips) - limit))
    return rows


def _inject_nothing_message(skips, verb="injected"):
    """One panel for a run that applied no edits, listing every reason once."""
    msg = "Nothing {} — no file could be applied.".format(verb)
    if skips:
        msg += "\n\nSkipped {} file(s):".format(len(skips))
        msg += "\n" + "\n".join(_inject_skip_rows(skips))
    return msg


def _inject_resolve_result(res, f, placed, skips):
    """Consume one target resolver result without stacking error panels."""
    if res is _EOF_CHOICE:
        return "eof"
    if res is None:
        return "cancel"
    if isinstance(res, tuple) and res and res[0] is _INJECT_SKIP:
        skips.append((f.name, str(res[1])))
        return "skip"
    if not isinstance(res, tuple) or len(res) != 2:
        skips.append((f.name, "invalid target"))
        return "skip"
    target, is_new = res
    if not target:
        skips.append((f.name, "invalid target"))
        return "skip"
    placed.append((f, target, is_new))
    return "ok"


def _inject_items():
    """Only files from DROP/INJECT/, in stable order."""
    base = Path(paths.DROP_INJ)
    base.mkdir(parents=True, exist_ok=True)
    return [p for p in sorted(base.rglob("*"))
            if p.is_file()
            and not _paths.is_internal_rel(p.relative_to(base))]


def _choose_inject_mode():
    """INJECT MODE: 1/2/3 plus 0 back. No hidden ENTER shortcut."""
    rows = [
        _tint("1. OneFile    (MANUALLY)", "number"),
        _tint("2. AllFiles   (MANUALLY)", "number"),
        _tint("3. CSV Inject (AUTO)", "success"),
        _tint("0 = cancel", "error"),
    ]
    bad = ""
    while True:
        shown = list(rows) + ([bad] if bad else [])
        c = _ask_boxed("INJECT MODE", "Choose inject mode:", shown,
                       main="INJECT MODE")
        if not c:
            if _consume_eof():
                return _EOF_CHOICE
            bad = _tint("Choose 1, 2, 3, or 0.", "error")
            continue
        c = str(c).strip()
        if c == "0":
            return None
        if c in ("1", "2", "3"):
            return c
        bad = _tint("Invalid mode. Choose 1, 2, 3, or 0.", "error")


def _inject_one_manual(pakf, pak_paths):
    """Mode 1: FILE MODE, then one PATH MODE prompt."""
    items = _inject_items()
    if not items:
        hussain.show_error(
            "No files found in DROP/INJECT/.\n"
            "Add a file there, then try again."
        )
        hussain.pause()
        return _INJECT_BACK
    fi = _choose_file_index(items, "FILE MODE", main="INJECT MODE")
    if fi is _EOF_CHOICE:
        return _EOF_CHOICE
    if fi is None:
        return _INJECT_BACK
    f = items[fi]
    name_error = _inject_filename_error(f)
    if name_error:
        hussain.show_error("{}: {}".format(f.name, name_error))
        hussain.pause()
        return _INJECT_BACK
    placed, skips = [], []
    outcome = _inject_resolve_result(
        _ask_inject_path(f, pak_paths), f, placed, skips)
    if outcome == "eof":
        return _EOF_CHOICE
    if outcome == "cancel":
        return _INJECT_BACK
    return placed, skips


def _inject_all_manual(pakf, pak_paths):
    """Mode 2: repeat PATH MODE for every file; S skips, 0 aborts the run."""
    items = _inject_items()
    if not items:
        hussain.show_error(
            "No files found in DROP/INJECT/.\n"
            "Add the files you want to inject there, then try again."
        )
        hussain.pause()
        return _INJECT_BACK
    placed, skips = [], []
    total = len(items)
    for ordinal, f in enumerate(items, 1):
        name_error = _inject_filename_error(f)
        if name_error:
            skips.append((f.name, name_error))
            continue
        label = "File: {} ({}/{})".format(f.name, ordinal, total)
        outcome = _inject_resolve_result(
            _ask_inject_path(f, pak_paths, allow_skip=True,
                             file_label=label),
            f, placed, skips)
        if outcome == "eof":
            return _EOF_CHOICE
        if outcome == "cancel":
            _inject_abort()
            return _INJECT_ABORT
    return placed, skips


def _inject_csv(pakf, pak_paths):
    """Mode 3: SKU -> CSV -> FILE MODE, with full pre-validation."""
    sku = _choose_csv_sku(pakf)
    if sku is _EOF_CHOICE:
        return _EOF_CHOICE
    if sku is None:
        return _INJECT_BACK
    csvf = _choose_csv_mapping(sku)
    if csvf is None:
        return _INJECT_BACK
    items = _inject_items()
    if not items:
        hussain.show_error(
            "No files found in DROP/INJECT/.\n"
            "Add the files listed in the CSV there, then try again."
        )
        hussain.pause()
        return _INJECT_BACK
    picked = _choose_csv_files(items)
    if picked is _EOF_CHOICE:
        return _EOF_CHOICE
    if picked is None:
        return _INJECT_BACK
    files = items if picked == [] else [items[picked]]
    report = _inject_csv_mod.parse_mapping(csvf)
    # CSV filenames and on-disk names can differ in case (Android and
    # Windows are case-insensitive). Match casefold, but never guess when the
    # selection itself contains two files with the same folded name.
    chosen = {}
    dup = set()
    for p in files:
        key = p.name.casefold()
        if key in chosen:
            dup.add(key)
        chosen[key] = p
    placed, skips = [], []
    for key in sorted(dup):
        skips.append((chosen[key].name,
                      "duplicate filename — remove one from DROP/INJECT"))
    selected_rows = []
    for row in report.rows:
        key = row.filename.casefold()
        if key not in chosen or key in dup:
            continue
        selected_rows.append(row)
    file_paths = {str(p).strip("/").lower() for p in pak_paths}
    dir_paths = set()
    for p in pak_paths:
        rel = str(p).strip("/").replace("\\", "/")
        parts = [x for x in rel.split("/") if x]
        for i in range(1, len(parts)):
            dir_paths.add("/".join(parts[:i]).lower())
    new_file_paths = set()
    new_dir_paths = set()
    owner = {}
    skips.extend(("CSV", reason) for reason in report.issues())

    def _normalize_csv_target(raw):
        target = str(raw).strip().replace("\\", "/").strip("/")
        # A CSV may carry the game's mount leaf (ShadowTrackerExtra/...) even
        # though the pak index is mount-relative. Injecting the prefixed path
        # would add a second, unreachable copy instead of replacing the file.
        parts = [x for x in target.split("/") if x]
        if parts and parts[0].casefold() in (
                "shadowtracker", "shadowtrackerextra"):
            target = "/".join(parts[1:])
        return target

    rows_by_file = {}
    for row in selected_rows:
        rows_by_file.setdefault(row.filename.casefold(), []).append(row)
    for key, file_rows in rows_by_file.items():
        f = chosen[key]
        name_error = _inject_filename_error(f)
        if name_error:
            skips.append((f.name, name_error))
            continue
        targets = []
        seen_targets = set()
        for row in file_rows:
            target = _normalize_csv_target(row.internal_path)
            if not _safe_inject_target(target):
                skips.append((f.name,
                              "unsafe internal path '{}'".format(target)))
                continue
            low = target.lower()
            if low in seen_targets:
                continue
            seen_targets.add(low)
            targets.append(target)
        if len(targets) > 1:
            # A basename can point at many folders in the shipped CSV. Injecting
            # one file into all of them silently overwrites unrelated game
            # assets, so refuse and let the operator pick one path by hand.
            skips.append((
                f.name,
                "ambiguous basename — {} CSV paths; use PATH MODE".format(
                    len(targets))))
            continue
        if not targets:
            continue
        target = targets[0]
        low = target.lower()
        if low in dir_paths or low in new_dir_paths:
            skips.append((f.name, "target is an existing folder '{}'".format(
                target)))
            continue
        segs = target.split("/")
        bad_parent = False
        for i in range(1, len(segs)):
            parent = "/".join(segs[:i]).lower()
            if parent in file_paths or parent in new_file_paths:
                bad_parent = True
                break
        if bad_parent:
            skips.append((f.name, "target parent is a file '{}'".format(
                target)))
            continue
        prior = owner.get(low)
        if prior is not None:
            if prior != f.name:
                skips.append((f.name, "duplicate target '{}' (also {})".format(
                    target, prior)))
            continue
        owner[low] = f.name
        is_new = low not in file_paths
        if is_new:
            new_file_paths.add(low)
            for i in range(1, len(segs)):
                new_dir_paths.add("/".join(segs[:i]).lower())
        placed.append((f, target, is_new))
    if not selected_rows and not dup:
        skips.append(("CSV", "selected file not found in CSV mapping"))
    if not placed:
        hussain.show_error(_inject_nothing_message(skips))
        hussain.pause()
        return _INJECT_BACK
    return placed, skips


def _confirm_unprotected_lua(names, action):
    """One explicit gate before any plain-source Lua leaves the tool."""
    names = [str(n) for n in names]
    if not names:
        return True
    rows = [
        _tint("{} Lua file(s) are not string-encrypted."
              .format(len(names)), "error"),
        _tint("Plain source is readable; a plain-safe compile exposes",
              "text"),
        _tint("its string constants instead. The game may reject either.",
              "text"),
    ]
    rows.extend(_tint("  " + n, "secondary") for n in names[:8])
    if len(names) > 8:
        rows.append(_tint("  + {} more".format(len(names) - 8), "secondary"))
    rows.extend([
        _tint("1 = {} anyway (unprotected)".format(action), "success"),
        _tint("0 = cancel — compile/protect them first", "error"),
    ])
    ans = _ask_boxed(
        "UNPROTECTED LUA",
        "These files are not compiled. Continue?",
        rows, main="LUA WARNING")
    if _consume_eof():
        return False
    return str(ans or "").strip() == "1"


def _write_inject_result(pakf, placed, skips, t0, *, result_dir=None,
                         title="INJECTED", count_label="Files injected",
                         out_label="RESULT/INJECTED/",
                         progress_title="INJECTING", action="Inject",
                         extra=(), use_reference=True):
    """Prepare, write one PAK, and emit exactly one result panel."""
    prep = []
    for f, target, _is_new in placed:
        try:
            data, label = hussain._inject_working_bytes(f)
        except Exception as exc:
            hussain_logger.log_exc("hussain_patch.pak_inject:prepare", exc)
            skips.append((f.name, friendly_error_text(exc)))
            continue
        if data is None:
            skips.append((f.name, str(label or "could not be prepared")))
            continue
        prep.append((f, target, data, label))
    if not prep:
        verb = "repacked" if action == "Repack" else "injected"
        hussain.show_error(_inject_nothing_message(skips, verb=verb))
        hussain.pause()
        return False
    unprotected = [f.name for f, _t, data, _l in prep
                   if f.suffix.lower() == ".lua"
                   and _repack_uncompiled_lua(data)]
    if unprotected and not _confirm_unprotected_lua(unprotected, action.lower()):
        hussain.show_info("Cancelled — nothing {}.".format(action.lower()))
        hussain.pause()
        return False
    # Two selected files can resolve to one pak path. Never let the later one
    # silently replace the earlier selection; refuse the duplicate and report
    # it in the same result panel.
    unique = {}
    for row in prep:
        key = str(row[1]).strip("/").lower()
        prior = unique.get(key)
        if prior is not None and prior is not row:
            skips.append((
                row[0].name,
                "duplicate target '{}' (also {})".format(row[1], prior[0].name)))
            continue
        unique[key] = row
    prep = list(unique.values())
    try:
        ui = _boxed_progress(progress_title)
        with ui:
            applied = _inject_many_into_pak(
                pakf, [(t, d) for _f, t, d, _l in prep], ui,
                out_dir=result_dir, action=action,
                use_reference=use_reference)
        if applied == 0:
            raise RuntimeError(
                "{} applied 0 files - the writer refused this pak "
                "or the target list was empty".format(action))
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_inject:write", exc)
        _show_handler_error(exc)
        hussain.pause()
        return False
    notes = []
    if skips:
        notes.append("Skipped {} file(s)".format(len(skips)))
        notes.extend(_inject_skip_rows(skips, limit=3))
    try:
        _inject_diag.finish()
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_inject:diag", exc)
    _emit_operation_complete(
        title, count_label, len(prep), out_label,
        max(0.0, time.monotonic() - t0),
        extra=[("PAK", _PakName(pakf))] + list(extra), notes=notes)
    return True


def pak_inject():
    """CHOOSE PAK -> INJECT MODE -> FILE/PATH/CSV flow -> one output PAK."""
    _inject_diag.begin()
    _install_inject_result_shim()
    try:
        while True:
            paks = _drop_paks()
            if not paks:
                hussain.show_error(
                    "No .pak files found in DROP/PAK/.\n"
                    "Add a PAK there, then try again."
                )
                hussain.pause()
                return None
            pi = _choose_pak_index(
                len(paks), paks, "CHOOSE PAK",
                question="Choose target pak:", main="CHOOSE PAK")
            if pi is _EOF_CHOICE:
                return None
            if pi is None:
                return _inject_abort()
            pakf = paks[pi]
            kind = hussain.detect_pak_type(pakf)
            if kind == "ue4":
                _inject_tencent_only(pakf, kind)
                hussain.pause()
                continue
            if kind not in ("tencent",):
                _pak_problem_box(pakf, kind, "This pak is not supported.")
                hussain.pause()
                continue
            pak_paths = hussain._pak_paths(pakf, kind)
            if not pak_paths:
                hussain.show_error(
                    "This pak has no file entries. Inject needs a pak with "
                    "an index template.\nUse a folder-based Custom Pak or "
                    "another pak."
                )
                hussain.pause()
                continue
            while True:
                mode = _choose_inject_mode()
                if mode is _EOF_CHOICE:
                    return None
                if mode is None:
                    hussain.show_info("Cancelled — nothing injected.")
                    hussain.pause()
                    break
                t0 = time.monotonic()
                if mode == "1":
                    outcome = _inject_one_manual(pakf, pak_paths)
                elif mode == "2":
                    outcome = _inject_all_manual(pakf, pak_paths)
                else:
                    outcome = _inject_csv(pakf, pak_paths)
                if outcome is _EOF_CHOICE:
                    return None
                if outcome is _INJECT_BACK:
                    # Any early return from a mode goes back to the pak list,
                    # never to the mode list again.
                    break
                if outcome is _INJECT_ABORT:
                    return None
                placed, skips = outcome
                if _write_inject_result(pakf, placed, skips, t0):
                    hussain.pause()
                return None
    finally:
        _restore_inject_result_shim()
        _inject_diag.end()


_compiled_inject_many = hussain._inject_many_into_pak


class _ResultInjectedRoot:
    """Route the compiled writer's RESULT/INJECTED to the exact output.

    The shipped bytecode hardcodes RESULT/INJECTED; the installed layout uses
    RESULT/INJECTED. Only this one path is redirected, for the duration of the
    compiled call, so the writer itself is untouched. Repack passes its own
    root so the fallback cannot land in RESULT/INJECTED.
    """

    def __init__(self, real_root, injected_dir=None):
        self._root = Path(real_root)
        self._injected = Path(injected_dir or paths.RESULT_INJECTED)

    def __truediv__(self, part):
        if str(part).strip("/\\").lower() == "injected":
            return self._injected
        return self._root / str(part)

    def __rtruediv__(self, part):
        return self._root / str(part)


def _call_compiled_inject_many(pakf, edits, ui, out_dir=None):
    old_result = hussain.RESULT
    try:
        hussain.RESULT = _ResultInjectedRoot(old_result, out_dir)
        return _compiled_inject_many(pakf, edits, ui)
    finally:
        hussain.RESULT = old_result


def _pak_base_name(name):
    """Strip the tool's "(1)/(2)" version suffix from a pak file name."""
    return re.sub(r"\s+\(\d+\)(?=\.[^.]+$)", "", str(name), flags=re.I)


def _reference_pak_candidates(pakf):
    """Original paks that can explain a Custom pak built from the same name."""
    target = Path(pakf)
    try:
        target_resolved = target.resolve()
    except OSError:
        target_resolved = target.absolute()
    want = _pak_base_name(target.name).lower()
    bases = [
        Path(hussain.DROP_PAK),
        Path(hussain.DROP_PAK).parent / "Paks",
        _TOOL_DIR.parent / "Paks",
        _TOOL_DIR / "Paks",
        _TOOL_DIR.parent / "ORGINAL-PAKS",
    ]
    seen = set()
    out = []
    for base in bases:
        try:
            if not base.is_dir():
                continue
            walker = base.rglob("*.pak") if base.name.lower() == "orginal-paks" \
                else base.glob("*.pak")
            for f in walker:
                key = str(f).lower()
                if key in seen:
                    continue
                seen.add(key)
                try:
                    if f.resolve() == target_resolved:
                        continue
                except OSError:
                    continue
                if f.name.lower() == want or _pak_base_name(f.name).lower() == want:
                    out.append(f)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._reference_pak_candidates", _hussain_exc)
            continue
    return out


def _reference_original(pakf, mount, version, edits, required_paths=()):
    """Find a real pak that shares the Custom pak's mount, version and paths.

    A Custom pak stores empty bodies, so it cannot preserve the original SM4
    metadata by itself. When the original pak is still in DROP/PAK (or in the
    corpus beside the tool), injecting into a Custom copy writes through THAT
    pak. Unchanged entries are then copied byte-for-byte and changed entries
    inherit the original cm/em convention instead of being rebuilt from empty
    template entries.

    Only a pak that contains every path the Custom pak carries is eligible.
    An exact base name wins; among the rest the highest edit overlap wins.
    A normal pak with real bodies never reaches this function.
    """
    wanted = {str(t).strip("/").lower() for t, _ in edits}
    required = {str(p).strip("/").lower() for p in required_paths if str(p)}
    best = None
    best_rank = (-1, -1)
    for candidate in _reference_pak_candidates(pakf):
        try:
            with _engines.pakmod().PakReader(candidate) as ref:
                ref_mount = str(getattr(ref, "mount_point", "") or "")
                ref_version = int(getattr(ref, "version", 0)
                                  or getattr(ref, "version_num", 0) or 0)
                if ref_mount != mount or (version and ref_version != version):
                    continue
                if not any(int(getattr(e, "size", 0) or 0) > 0
                           for e in ref.files):
                    # A Custom pak has the same name and mount but zero bodies.
                    # It cannot supply original metadata or SM4 bytes.
                    continue
                paths = {str(p).strip("/").lower() for p in ref.full_paths()}
                if required and not required <= paths:
                    continue
                score = len(wanted & paths)
                exact = 1 if candidate.name.lower() == \
                    _pak_base_name(Path(pakf).name).lower() else 0
                rank = (exact, score)
                if rank > best_rank:
                    best, best_rank = candidate, rank
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._reference_original", _hussain_exc)
            continue
    return best


def _verify_inject_output(out_path, edits, log=None, required_paths=None):
    """Read every edited entry back from the written pak.

    The writer can encode/encrypt/compress a body and still return a count.
    A count is not proof the game will read the operator's bytes. This reads
    only the edited entries, so a 40k-entry pak costs one index parse plus the
    changed payloads, and quarantines the output on any mismatch. When
    `required_paths` is supplied, every one of those entries must still exist:
    an inject must never drop an untouched source file.
    """
    out_path = Path(out_path)
    if not out_path.exists():
        raise ValueError("inject output missing: " + out_path.name)
    bad = []
    with _engines.pakmod().PakReader(str(out_path)) as check:
        written = {str(d) + str(n): e
                   for d, items in check.dirs.items()
                   for n, e in items.items()}
        fold = {}
        for key in written:
            fold.setdefault(key.strip("/").lower(), key)
        if required_paths:
            missing = []
            for raw in required_paths:
                rel = str(raw).strip("/").replace("\\", "/")
                if rel and rel.lower() not in fold:
                    missing.append(rel)
            if missing:
                bad.append("{} required entr{} missing".format(
                    len(missing), "y" if len(missing) == 1 else "ies"))
                bad.extend(missing[:10])
        for target, data in edits:
            rel = str(target).strip("/").replace("\\", "/")
            entry = written.get(rel)
            if entry is None:
                alt = fold.get(rel.lower())
                entry = written.get(alt) if alt is not None else None
            if entry is None:
                bad.append(rel + " (missing)")
                continue
            try:
                decoded = bytes(check.read_entry(entry) or b"")
            except Exception as exc:
                bad.append(rel + " (decode: {})".format(friendly_error_text(exc)))
                continue
            declared = int(getattr(entry, "uncompressed_size", 0) or 0)
            if declared > 0 and len(decoded) > declared:
                decoded = decoded[:declared]
            if decoded != bytes(data):
                bad.append(rel + " (payload)")
    if bad:
        _discard_unverified(out_path, bad, log)
        raise ValueError(
            "inject readback failed for {} problem{}: {}".format(
                len(bad), "" if len(bad) == 1 else "s",
                ", ".join(bad[:4])))
    return True


def _inject_many_into_pak(pakf, edits, ui=None, out_dir=None, action="Inject",
                          use_reference=True):
    """Never clobber a previous inject result.

    The compiled writer emits RESULT/INJECTED/<pak name> unconditionally, so a
    second inject into the same pak silently OVERWROTE the first run's pak —
    a finished 4-file mod pak was replaced by a 1-file one with no warning and
    no "(1)" suffix. Relocate any existing output first (same _unique_out_file
    rule Unpack/Repack use) so every run is kept.

    Also refuses non-Tencent paks up front. The writer this path uses is
    pak.pyc's PakWriter, which is built on the Tencent PakReader; handed a UE4
    archive it raised deep inside the compiled reader, the wizard swallowed it,
    printed the "N FILE(S) READY" screen and then returned to the menu having
    written NOTHING -- no output pak, no error, no log line. Silent no-op on a
    main feature. Now it says why and what to use instead.
    """
    try:
        _kind = _engines.detect_kind(pakf)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._inject_many_into_pak:kind", _hussain_exc)
        _kind = None
    if _kind and _kind != "tencent":
        _inject_diag.set_branch("refused/non-tencent")
        message = (
            "{} works on Tencent paks only.\n"
            '"{}" is a {} pak, and the writer this option uses reads a Tencent\n'
            "index, so it cannot open this archive.".format(
                action, _PakName(pakf), _kind.upper()
            )
        )
        if action == "Inject":
            message += "\n\nFor a UE4 pak use Unpack -> edit -> Repack instead."
        hussain.show_error(message)
        return 0
    out_dir = Path(out_dir or paths.RESULT_INJECTED)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        existing = out_dir / Path(pakf).name
        if existing.exists():
            keep = _unique_out_file(existing)
            existing.rename(keep)
            _write_line("-> previous result kept -> {}".format(keep.name))
    except Exception as _hussain_exc:
        # Renaming the previous result is the only thing standing between this
        # run and an overwrite. If it fails, abort instead of letting the
        # writer replace a finished result.
        hussain_logger.log_exc("hussain_patch._inject_many_into_pak:relocate", _hussain_exc)
        raise RuntimeError(
            "could not preserve the previous result ({})".format(
                friendly_error_text(_hussain_exc)))

    # The wizard's WHERE prompt accepts full game paths.  The pak index is
    # mount-relative, so a pasted "ShadowTrackerExtra/Content/..." would embed
    # the mount leaf twice and the game would never load the file.  Strip that
    # one component from Inject/Repack inputs only; the repack flow feeds
    # CSV internal paths straight into the same normalizer.
    mount = ""
    version = 0
    source_paths = set()
    target_has_bodies = True
    _target_reader = None
    try:
        _target_reader = _engines.pakmod().PakReader(str(pakf))
        _r = _target_reader
        mount = str(getattr(_r, "mount_point", "") or "")
        version = int(getattr(_r, "version", 0)
                      or getattr(_r, "version_num", 0) or 0)
        # A Custom/skeleton pak has an index but zero stored bodies. Only such
        # a pak needs a real original to copy unchanged entries from. A normal
        # pak must be written through itself: picking another same-version pak
        # would silently output that pak's file set instead of this one.
        target_has_bodies = any(
            int(getattr(e, "size", 0) or 0) > 0 for e in _r.files)
        # dirs already holds every mount-relative path in original case;
        # full_paths() re-walks the same tree through pathlib for no gain.
        source_paths = {
            (str(_d) + str(_n)).replace("\\", "/").strip("/").lower()
            for _d, _items in _r.dirs.items() for _n in _items}
        _leaf = mount.rstrip("/").rsplit("/", 1)[-1] if mount else ""
        if _leaf:
            _norm = []
            for _raw, _body in edits:
                _p = str(_raw).replace("\\", "/")
                while _p.startswith("./"):
                    _p = _p[2:]
                _p = _p.lstrip("/")
                if _p == _leaf:
                    _p = ""
                elif _p.startswith(_leaf + "/"):
                    _p = _p[len(_leaf) + 1:]
                _norm.append((_p, _body))
            edits = _norm
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._inject_many_into_pak:normalize", _hussain_exc)
        if _target_reader is not None:
            try:
                _target_reader.close()
            except Exception:
                pass
            _target_reader = None

    _inject_diag.set_context(pakf, edits, source_paths)

    # A Custom pak stores the original file names but zero bodies.  Writing
    # through it would re-encode every SM4 entry as simple2.  When the original
    # pak is available, write through that instead: unchanged bodies stay
    # byte-identical, changed bodies inherit the original convention, and a
    # no-op inject of every extracted file reproduces the source pak exactly.
    ref = _reference_original(pakf, mount, version, edits, source_paths) \
        if (use_reference and not target_has_bodies and source_paths) else None
    if ref is not None:
        # The reference path opens its own reader; the target reader is not
        # used once a reference wins, so release it before that open.
        if _target_reader is not None:
            try:
                _target_reader.close()
            except Exception:
                pass
            _target_reader = None
        try:
            pm = _engines.pakmod()
            with pm.PakReader(ref) as rp:
                full = list(rp.full_paths())
                existing_map = {
                    str(p).strip("/").replace("\\", "/").lower():
                    str(p).strip("/").replace("\\", "/")
                    for p in full
                }
                existing = set(existing_map)

                def _canon_target(t):
                    key = str(t).strip("/").replace("\\", "/").lower()
                    return existing_map.get(key, str(t).strip("/").replace("\\", "/"))

                force = not all(
                    str(t).strip("/").lower() in existing for t, _ in edits)
                writer_edits = [
                    (_canon_target(t), (d, None, Path(_canon_target(t)).stem))
                    for t, d in edits
                ]
                progress = getattr(ui, "progress", None) if ui is not None else None
                on_file = getattr(ui, "on_file", None) if ui is not None else None
                _inject_diag.set_branch("tencent_pak(reference)")
                out_path = out_dir / Path(pakf).name
                result = pm.PakWriter(rp).inject_files(
                    writer_edits, str(out_path),
                    force_add=force, target_path="/",
                    progress=progress, on_file=on_file)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._inject_many_into_pak:reference", _hussain_exc)
        else:
            # A failed readback is a hard stop. Retrying through a second
            # writer would replace the quarantined output and hide the mismatch.
            _verify_inject_output(out_path, edits,
                                  required_paths=source_paths)
            return result

    # Write through the target reader that was opened for normalization.  The
    # compiled fallback would reopen the same pak and reparse its whole index
    # just to call the identical writer; for a 42k-entry pak that is a second
    # full index build.  Non-Tencent paks still fall through to the compiled
    # dispatcher, which owns the UE4 branch.
    if _target_reader is not None:
        try:
            _is_tencent = False
            try:
                _is_tencent = str(
                    hussain.detect_pak_type(str(pakf)) or "") == "tencent"
            except Exception:
                _is_tencent = True
            if _is_tencent:
                full = [str(_d) + str(_n)
                        for _d, _items in _target_reader.dirs.items()
                        for _n in _items]
                existing_map = {
                    str(p).strip("/").replace("\\", "/").lower():
                    str(p).strip("/").replace("\\", "/")
                    for p in full
                }
                existing = set(existing_map)

                def _canon_target(t):
                    key = str(t).strip("/").replace("\\", "/").lower()
                    return existing_map.get(key, str(t).strip("/").replace("\\", "/"))

                force = not all(
                    str(t).strip("/").lower() in existing for t, _ in edits)
                writer_edits = [
                    (_canon_target(t), (d, None, Path(_canon_target(t)).stem))
                    for t, d in edits
                ]
                progress = getattr(ui, "progress", None) if ui is not None else None
                on_file = getattr(ui, "on_file", None) if ui is not None else None
                _inject_diag.set_branch("tencent_pak(target)")
                out_path = out_dir / Path(pakf).name
                result = _engines.pakmod().PakWriter(_target_reader).inject_files(
                    writer_edits, str(out_path),
                    force_add=force, target_path="/",
                    progress=progress, on_file=on_file)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._inject_many_into_pak:target", _hussain_exc)
        else:
            # Same rule as the reference branch: a readback mismatch is final.
            _verify_inject_output(out_path, edits,
                                  required_paths=source_paths)
            return result
        finally:
            try:
                _target_reader.close()
            except Exception:
                pass
            _target_reader = None
    _inject_diag.set_branch("compiled fallback")
    if ui is None:
        class _NullProgress:
            def progress(self, *a, **k):
                pass

            def on_file(self, *a, **k):
                pass

        ui = _NullProgress()
    result = _call_compiled_inject_many(pakf, edits, ui, out_dir)
    _verify_inject_output(out_dir / Path(pakf).name, edits,
                          required_paths=source_paths)
    return result


def _repack_cancel(message="Cancelled — nothing repacked."):
    """One cancel panel and one continue for REPACK early exits."""
    hussain.show_info(message)
    hussain.pause()
    return None


def _repack_items():
    """Only files from DROP/REPACK/, in stable order."""
    base = Path(paths.DROP_REPACK)
    base.mkdir(parents=True, exist_ok=True)
    return [p for p in sorted(base.rglob("*"))
            if p.is_file()
            and not _paths.is_internal_rel(p.relative_to(base))]


def _choose_repack_files(items):
    """REPACK FILE MODE. ENTER selects every DROP/REPACK/ file."""
    return _choose_file_index(items, "FILE MODE", main="REPACK",
                              allow_all=True)


def _repack_csv(pakf, pak_paths, mount_dir="", pak_dirs=()):
    """DROP/REPACK files + CSV -> edits for the full pak.

    The CSV maps a basename to its pak-internal path. An existing path is
    replaced at its real casing; a missing path is added at the CSV path and
    its folders are created by the writer. Repack never reads RESULT/EXTRACTED.
    """
    items = _repack_items()
    if not items:
        hussain.show_error(
            "No files found in DROP/REPACK/.\n"
            "Put the modified lua/uexp files there, then try again."
        )
        hussain.pause()
        return _INJECT_BACK
    picked = _choose_repack_files(items)
    if picked is _EOF_CHOICE:
        return _EOF_CHOICE
    if picked is None:
        return _INJECT_BACK
    files = items if picked == [] else [items[picked]]
    sku = _choose_csv_sku(pakf)
    if sku is _EOF_CHOICE:
        return _EOF_CHOICE
    if sku is None:
        return _INJECT_BACK
    csvf = _choose_csv_mapping(sku)
    if csvf is None:
        return _INJECT_BACK
    report = _inject_csv_mod.parse_mapping(csvf)
    mount_dir = str(mount_dir or "").replace("\\", "/").strip("/")
    if mount_dir:
        mount_dir += "/"
    canonical = {}
    dir_paths = set()
    file_paths = set()
    for p in (pak_paths or ()):
        rel = str(p).strip("/").replace("\\", "/")
        if not rel:
            continue
        # A malformed index can carry a traversal path. Never turn it into a
        # staging path or an edit target; the merge writer still carries the
        # original record verbatim.
        if not _safe_inject_target(rel):
            continue
        canonical[rel.lower()] = rel
        file_paths.add(rel.lower())
        if mount_dir:
            canonical.setdefault((mount_dir + rel).lower(), rel)
        parts = [x for x in rel.split("/") if x]
        for i in range(1, len(parts)):
            dir_paths.add("/".join(parts[:i]).lower())
    for d in (pak_dirs or ()):
        rel = str(d).strip("/").replace("\\", "/")
        if rel and _safe_inject_target(rel):
            dir_paths.add(rel.lower())
    rows_by_name = {}
    for row in report.rows:
        key = str(row.filename or "").strip().lower()
        if key:
            rows_by_name.setdefault(key, []).append(row)
    placed, skips = [], []
    skips.extend(("CSV", reason) for reason in report.issues())
    # The CSV maps by basename only, so two DROP/REPACK files with the same
    # basename are ambiguous. Refuse the whole group instead of guessing.
    by_name = {}
    dup = set()
    for f in files:
        key = f.name.lower()
        if key in by_name:
            dup.add(key)
        by_name[key] = f
    if dup:
        for key in sorted(dup):
            skips.append((by_name[key].name,
                          "duplicate filename — remove one from DROP/REPACK"))
        files = [f for f in files if f.name.lower() not in dup]
        if not files:
            hussain.show_error(_repack_nothing_message(skips))
            hussain.pause()
            return _INJECT_BACK
    new_file_paths = set()
    new_dir_paths = set()

    def _new_target_ok(target):
        if not _safe_inject_target(target):
            return False
        low = target.lower()
        if low in dir_paths or low in new_dir_paths:
            return False
        parts = target.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i]).lower()
            if parent in file_paths or parent in new_file_paths:
                return False
        return True

    path_by_name = {}
    for p in (pak_paths or ()):
        rel = str(p).strip("/").replace("\\", "/")
        if not rel or not _safe_inject_target(rel):
            continue
        bucket = path_by_name.setdefault(rel.rsplit("/", 1)[-1].lower(), [])
        if rel not in bucket:
            bucket.append(rel)

    owner = {}

    def _claim(f, target, is_new):
        key = target.lower()
        prior = owner.get(key)
        if prior is not None:
            if prior != f.name:
                skips.append((f.name, "duplicate target '{}' (also {})".format(
                    target, prior)))
            return
        owner[key] = f.name
        placed.append((f, target, is_new))
        if is_new:
            new_file_paths.add(target.lower())
            parts = target.split("/")
            for i in range(1, len(parts)):
                new_dir_paths.add("/".join(parts[:i]).lower())

    repack_root = Path(paths.DROP_REPACK)
    for f in files:
        name_error = _inject_filename_error(f)
        if name_error:
            skips.append((f.name, name_error))
            continue
        try:
            rel = f.relative_to(repack_root).as_posix()
        except ValueError:
            rel = f.name
        rel = rel.strip("/")
        rel_folders = "/".join(
            [p for p in rel.split("/") if p][:-1]).casefold()

        rows = rows_by_name.get(f.name.lower())
        if not rows:
            # The CSV is a fallback index, not the only truth. A file whose
            # name already exists exactly once in the chosen pak is a normal
            # replace and needs no CSV row.
            hits = path_by_name.get(f.name.lower(), [])
            if rel_folders:
                narrowed = [h for h in hits
                            if h.casefold() == rel.casefold()
                            or h.casefold().endswith("/" + rel.casefold())]
                if narrowed:
                    hits = narrowed
            if len(hits) == 1:
                _claim(f, hits[0], False)
            elif len(hits) > 1:
                skips.append((
                    f.name,
                    "ambiguous basename — {} pak paths; put it under its "
                    "folder path in DROP/REPACK".format(len(hits))))
            else:
                skips.append((f.name, "not found in CSV mapping"))
            continue

        candidates = []
        bad_paths = []
        for row in rows:
            target = str(row.internal_path or "").strip().replace("\\", "/")
            target = target.strip("/")
            if not target:
                continue
            if mount_dir and target.lower().startswith(mount_dir.lower()):
                target = target[len(mount_dir):].strip("/")
            existing = canonical.get(target.lower())
            if existing is not None:
                candidates.append((existing, False))
            elif _new_target_ok(target):
                candidates.append((target, True))
            else:
                bad_paths.append(target)

        # The CSV is a basename index: one name can point at many folders.
        # Never fan one file out over every row. Prefer an exact existing
        # path, else the single missing path; a nested DROP/REPACK file
        # (`Content/Lua/foo.lua`) narrows the candidates by its folder path.
        unique = {}
        for target, is_new in candidates:
            unique.setdefault(target.casefold(), (target, is_new))
        candidates = list(unique.values())
        if rel_folders:
            narrowed = [c for c in candidates
                        if c[0].casefold() == rel.casefold()
                        or c[0].casefold().endswith("/" + rel.casefold())]
            if narrowed:
                candidates = narrowed
        hits = [c for c in candidates if not c[1]]
        chosen_candidates = hits if hits else [c for c in candidates if c[1]]
        if len(chosen_candidates) > 1:
            skips.append((
                f.name,
                "ambiguous basename — {} CSV paths; put it under its "
                "folder path in DROP/REPACK".format(len(chosen_candidates))))
            continue
        if not chosen_candidates:
            reason = ("unsafe CSV path: " + bad_paths[0]) if bad_paths \
                else "no usable CSV path"
            skips.append((f.name, reason))
            continue
        target, is_new = chosen_candidates[0]
        _claim(f, target, is_new)
    if not placed:
        hussain.show_error(_repack_nothing_message(skips))
        hussain.pause()
        return _INJECT_BACK
    return placed, skips


def _repack_uncompiled_lua(data):
    """True for a .lua body that would ship without string encryption.

    Plain source has no chunk signature, so it is caught directly. A chunk
    produced by this tool's plain-safe fallback carries an HUSSAINPLAIN source
    marker; the encrypted path carries HUSSAINENC and must not warn. A compiled
    chunk from somewhere else has no marker and is left alone.
    """
    if not data:
        return False
    if data[:1] == b"\x1b":
        try:
            import lua_vm_protect
            marker = lua_vm_protect.chunk_source_marker(data)
        except Exception:
            return False
        return b"HUSSAINPLAIN" in marker
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        # Not a chunk magic, not UTF-8 source: the tool cannot prove this is
        # protected bytecode, so it must not ship without the explicit gate.
        return True
    return bool(text.strip())


def _repack_nothing_message(skips):
    """Repack's no-edit panel: file skips and CSV warnings stay separate."""
    file_skips = [row for row in skips
                  if str(row[0]).strip().upper() != "CSV"]
    csv_issues = [row for row in skips
                  if str(row[0]).strip().upper() == "CSV"]
    msg = "Nothing repacked — no file could be applied."
    if file_skips:
        msg += "\n\nSkipped {} file(s):".format(len(file_skips))
        msg += "\n" + "\n".join(_inject_skip_rows(file_skips))
    if csv_issues:
        msg += "\n\nCSV warnings: {}".format(len(csv_issues))
        msg += "\n" + "\n".join(_inject_skip_rows(csv_issues, limit=5))
    return msg


def _repack_write(pakf, placed, skips, t0, kind):
    """Full-pak repack through the original merge writer.

    Only the changed files go into a temporary tree; repack_folder carries
    every untouched source entry into the output verbatim. The result is the
    complete pak, not a pak containing only the selected files.

    Files are written and released one at a time, so a large DROP/REPACK set
    does not sit in RAM all at once.
    """
    # Two selected files can resolve to one pak path. Repack must never let a
    # later file silently replace an earlier selection.
    unique = {}
    for f, target, _is_new in placed:
        rel = str(target).replace("\\", "/").strip("/")
        if not rel:
            continue
        if not _safe_inject_target(rel):
            skips.append((f.name, "unsafe pak path '{}'".format(rel)))
            continue
        key = rel.lower()
        prior = unique.get(key)
        if prior is not None:
            skips.append((f.name, "duplicate target '{}' (also {})".format(
                rel, prior[0].name)))
            continue
        unique[key] = (f, rel)
    if not unique:
        hussain.show_error(_repack_nothing_message(skips))
        hussain.pause()
        return
    unprotected = []
    for f, _rel in unique.values():
        if f.suffix.lower() != ".lua":
            continue
        try:
            if _repack_uncompiled_lua(f.read_bytes()):
                unprotected.append(f.name)
        except Exception as exc:
            hussain_logger.log_exc(
                "hussain_patch.pak_repack_folder:prescan", exc)
    if unprotected and not _confirm_unprotected_lua(unprotected, "repack"):
        hussain.show_info("Cancelled — nothing repacked.")
        hussain.pause()
        return
    tmp = None
    written = False
    try:
        tmp = tempfile.mkdtemp(prefix="hussain_repack_")
        applied = 0
        lua_source = 0
        for f, rel in unique.values():
            try:
                data = f.read_bytes()
            except Exception as exc:
                hussain_logger.log_exc(
                    "hussain_patch.pak_repack_folder:read", exc)
                skips.append((f.name, friendly_error_text(exc)))
                continue
            if f.suffix.lower() == ".lua" and _repack_uncompiled_lua(data):
                # Still the user's chosen file; record it so the result is
                # never a silent unprotected-Lua ship.
                lua_source += 1
            dest = Path(tmp) / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            applied += 1
        if applied == 0:
            hussain.show_error(_repack_nothing_message(skips))
            hussain.pause()
            return
        out_dir = Path(paths.RESULT_REPACKED)
        out_dir.mkdir(parents=True, exist_ok=True)
        # Same naming rule as the original Repack: keep every previous result.
        out = _unique_out_file(out_dir / "{}.pak".format(Path(pakf).stem))
        vip = _vip_ref()
        log = (lambda *a, **k: None) if vip is not None else _write_line
        ui = _boxed_progress("REPACKING")
        with ui:
            n = _engines.repack_folder(
                pakf, tmp, out, kind=kind, log=log)
            try:
                ui.progress(int(n or 0), max(1, int(n or 0)), "")
            except Exception as exc:
                hussain_logger.log_exc(
                    "hussain_patch.pak_repack_folder:progress", exc)
        if not out.exists() or out.stat().st_size == 0:
            raise RuntimeError("Repack produced no output PAK")
        # From here the pak is complete and verified by repack_folder. A
        # failure while painting the result box must never delete it.
        written = True
        count = int(n or 0)
        notes = []
        if count != applied:
            notes.append("{} file(s) selected, {} written".format(
                applied, count))
        if lua_source:
            notes.append("{} Lua file(s) are source, not compiled".format(
                lua_source))
        file_skips = [row for row in skips
                      if str(row[0]).strip().upper() != "CSV"]
        csv_issues = [row for row in skips
                      if str(row[0]).strip().upper() == "CSV"]
        if csv_issues:
            notes.append("CSV warnings: {}".format(len(csv_issues)))
        if file_skips:
            notes.append("Skipped {} file(s)".format(len(file_skips)))
            notes.extend(_inject_skip_rows(file_skips, limit=3))
        _emit_operation_complete(
            "REPACKED", "Files repacked", count, "RESULT/REPACKED/",
            max(0.0, time.monotonic() - t0),
            extra=[("PAK", _PakName(pakf)), ("PAK FILE", out.name)],
            notes=notes)
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_repack_folder:write", exc)
        if not written:
            try:
                out.unlink(missing_ok=True)
            except (OSError, UnboundLocalError):
                pass
        _show_handler_error(exc)
        _emit_operation_complete(
            "REPACKED", "Files repacked", 0, "RESULT/REPACKED/",
            max(0.0, time.monotonic() - t0),
            extra=[("PAK", _PakName(pakf))], ok=False)
    except BaseException:
        # Ctrl+C or a hard stop must not leave a half-written result pak. A
        # finished, verified pak is user output and stays even on a hard stop.
        if not written:
            try:
                out.unlink(missing_ok=True)
            except (OSError, UnboundLocalError):
                pass
        raise
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    hussain.pause()


def pak_repack_folder():
    """CHOOSE PAK -> DROP/REPACK files -> CSV -> full PAK in RESULT/REPACKED/."""
    t0 = time.monotonic()
    paks = _drop_paks()
    if not paks:
        hussain.show_error(
            "No .pak files found in DROP/PAK/.\n"
            "Add the base pak there, then try again."
        )
        hussain.pause()
        return
    # Always choose the base pak, even when only one is present.
    pakf = _choose_repack_pak(paks)
    if pakf is _EOF_CHOICE:
        return
    if pakf is None:
        return _repack_cancel()
    try:
        kind = hussain.detect_pak_type(pakf)
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_repack_folder:kind", exc)
        _show_handler_error(exc)
        hussain.pause()
        return
    if kind != "tencent":
        hussain.show_error(
            "CSV Repack works on Tencent (PUBG/BGMI) paks only.\n"
            '"{}" is a {} pak.'.format(
                _PakName(pakf), str(kind or "unknown").upper())
        )
        hussain.pause()
        return
    mount_dir = ""
    pak_paths = []
    pak_dirs = []
    try:
        with _engines.pakmod().PakReader(pakf) as _r:
            mount = str(getattr(_r, "mount_point", "") or "")
            if mount.count("/") >= 2:
                mount_dir = mount.rstrip("/").rsplit("/", 1)[-1] + "/"
            pak_paths = [str(d) + str(n)
                         for d, items in _r.dirs.items() for n in items]
            pak_dirs = list(_r.dirs.keys())
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_repack_folder:index", exc)
        _show_handler_error(exc)
        hussain.pause()
        return
    if not pak_paths:
        hussain.show_error(
            "This pak has no readable file index.\n"
            "Try UNPACK first; if that fails, the pak is not supported."
        )
        hussain.pause()
        return
    outcome = _repack_csv(pakf, pak_paths, mount_dir, pak_dirs)
    if outcome is _EOF_CHOICE:
        return
    if outcome is _INJECT_BACK:
        return
    placed, skips = outcome
    _repack_write(pakf, placed, skips, t0, kind)


def _chain_dirs(target):
    """Target rel-dir se full ancestor chain — har level mount-relative,
    trailing '/' ke saath (PakWriter index format).
    'ShadowTrackerExtra/Content/Lua' -> ['ShadowTrackerExtra/',
    'ShadowTrackerExtra/Content/', 'ShadowTrackerExtra/Content/Lua/']"""
    parts = [p for p in str(target).replace("\\", "/").split("/") if p]
    return ["/".join(parts[:i]) + "/" for i in range(1, len(parts) + 1)]


def _sanitize_custom_path(p, mount):
    """Custom path — resolved under the auto source-mount.
    If the mount already ends with 'ShadowTrackerExtra' (e.g.
    '../../../ShadowTrackerExtra/'), the path stays under it,
    otherwise the 'ShadowTrackerExtra/' prefix is added automatically.
    'Content/Lua/...' never creates a doubled ShadowTrackerExtra."""
    import ntpath
    raw = str(p).strip().strip("'\"`")
    # Root-anchored, UNC and drive-qualified pastes are not pak-internal paths.
    if raw.startswith(("/", "\\")) or ntpath.splitdrive(
            raw.replace("/", "\\"))[0]:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    s = raw.replace("\\", "/")
    segs = s.split("/")
    # ../../../ShadowTrackerExtra/... is a common paste from extracted
    # trees. Drop only leading parent hops, then refuse real traversal.
    while segs and segs[0] == "..":
        segs.pop(0)
    if ".." in segs:
        return None
    parts = [seg for seg in segs if seg and seg != "."]
    if not parts:
        return None
    # A segment with edge whitespace becomes a different on-disk name on some
    # engines. Refuse instead of silently trimming the operator's paste.
    if any(seg != seg.strip() for seg in parts):
        return None
    mount_has_st = any(
        seg.lower() in ("shadowtracker", "shadowtrackerextra")
        for seg in str(mount).replace("\\", "/").split("/")
    )
    # A pasted extracted path can repeat the mount leaf several times, and a
    # drive-qualified paste can hide it after "C:". The mount supplies that
    # component already; leaving extra copies creates unreachable index paths.
    while parts and parts[0].lower() in ("shadowtracker", "shadowtrackerextra"):
        parts.pop(0)
    if not parts:
        return None
    if any(":" in seg for seg in parts):
        return None
    _reserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5",
        "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
        "LPT6", "LPT7", "LPT8", "LPT9",
    }
    if any(seg.split(".")[0].upper() in _reserved for seg in parts):
        return None
    if mount_has_st and any(
            seg.lower() in ("shadowtracker", "shadowtrackerextra")
            for seg in parts):
        return None
    if mount_has_st:
        return "/".join(parts)
    return "ShadowTrackerExtra/" + "/".join(parts)


def _pick_folders(pakf):
    """All FOLDER paths inside the pak — choose by number, 0 = cancel,
    or type your own path (auto under ShadowTrackerExtra).
    Returns (mount-relative target dir, exists_in_source), or None on cancel."""
    with _engines.pakmod().PakReader(pakf) as r:
        mount = r.mount_point
        all_paths = [k.rstrip("/") for k in r.dirs if k.strip("/")]
        file_map = r.full_paths()
    paths = [p for p in all_paths if p]
    if not paths and not file_map:
        hussain.show_error(
            "No folders inside this pak — can't build a structure pak."
        )
        hussain.pause()
        return None
    boxed = _vip_ref() is not None
    if not boxed:
        _write_panel(
            '"{}" — {} folders'.format(pakf.name, len(paths)),
            ["{} = {}".format(i, p) for i, p in enumerate(paths, 1)] +
            ["number = choose folder · 0 = cancel · type new path = auto "
             "under ShadowTrackerExtra"])
    rows = [_tint("{} = {}".format(i, p), "text")
            for i, p in enumerate(paths, 1)]
    rows.append(_tint("ENTER = ALL (skeleton)", "success"))
    rows.append(_tint("0 = cancel", "error"))
    rows.append(_tint("typed path = new folder under ShadowTrackerExtra",
                      "secondary"))
    c = _ask_boxed(
        "Custom Pak TARGET FOLDER",
        "Choose target folder in {}:".format(_PakName(pakf)),
        rows, main=_PakName(pakf),
        fallback="[bold {}]> Select: [/]".format(hussain.INP),
    ).strip()
    if hussain.eof_exit():
        hussain.show_info("Cancelled.")
        hussain.pause()
        return None
    if not c:
        # ENTER (nothing typed) -> FULL SKELETON mode: all folders + all
        # file names, every file EMPTY (engine-valid, for inject-into pak).
        return _SKELETON, False
    if c == "0":
        hussain.show_info("Cancelled.")
        hussain.pause()
        return None
    if c.isascii() and c.isdigit():
        try:
            i = int(c)
        except ValueError:
            # Defensive: the ASCII gate above already excludes Unicode
            # digits that int() would reject (e.g. "²").
            hussain.show_error("Invalid number — cancelled.")
            hussain.pause()
            return None
        if 1 <= i <= len(paths):
            return paths[i - 1], True
        hussain.show_error("Invalid number — cancelled.")
        hussain.pause()
        return None
    target = _sanitize_custom_path(c, mount)
    if not target:
        hussain.show_error("Invalid path — cancelled.")
        hussain.pause()
        return None
    exists = target in all_paths
    return target, exists


def _prompt_empty_file_name(target):
    """Target folder not found in source — ask for a name for the empty file.
    '0' or empty = cancel. Path separators / '..' rejected."""
    boxed = _vip_ref() is not None
    if not boxed:
        _write_line(_plain_line(
            "[bold {}]Folder '{}' not found in source pak -> an empty file "
            "will be created.[/bold {}]".format(hussain.WARN, target, hussain.WARN)))
        _write_line(_plain_line(
            "[bold {}]0 = cancel[/bold {}]".format(hussain.MUTED, hussain.MUTED)))
    while True:
        nm = _ask_boxed(
            "EMPTY FILE NAME",
            "Folder '{}' is missing. Name the empty file:".format(target),
            ["basename only", "0 = cancel"], main=str(target),
            fallback="[bold {}]> File name (e.g. Xxx.lua): [/]".format(hussain.INP),
        ).strip()
        if not nm or hussain.eof_exit() or nm == "0":
            return None
        if (
            "/" in nm
            or "\\" in nm
            or ".." in nm
            or nm in (".", "", ".")
            or nm.startswith(".")
        ):
            if not boxed:
                _write_line(_plain_line(
                    "[bold {}]Invalid name — bas file name, no slashes.[/]".format(
                        hussain.WARN)))
            continue
        return nm


def _custom_ordinal(n):
    """1st / 2nd / 3rd / 4th / 11th / 21st for FILE MODE prompts."""
    n = int(n)
    if 10 <= (n % 100) <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return "{}{}".format(n, suffix)


def _valid_custom_file_name(name):
    """One basename only. No traversal, no drive letters, no control chars."""
    s = str(name or "").strip()
    if not s or s in (".", "..") or s.startswith("."):
        return False
    if "/" in s or "\\" in s or ".." in s or ":" in s:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return False
    if s.endswith((" ", ".")):
        return False
    if s.split(".")[0].upper() in {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
            "LPT6", "LPT7", "LPT8", "LPT9"}:
        return False
    return True


def _custom_source_index(pakf):
    """Read once: mount, folder paths, file map, and files grouped by folder."""
    with _engines.pakmod().PakReader(pakf) as r:
        mount = r.mount_point
        fp_map = {str(k).replace("\\", "/"): v for k, v in r.full_paths().items()}
        raw_dirs = [str(k) for k in r.dirs]
    paths = set()
    for raw in raw_dirs:
        clean = raw.replace("\\", "/").strip("/")
        if clean:
            paths.add(clean)
    for fp in fp_map:
        parts = [p for p in fp.split("/") if p]
        for i in range(1, len(parts)):
            paths.add("/".join(parts[:i]))
    ordered = sorted(paths)
    lookup = {p.lower(): p for p in ordered}
    files_by_path = {}
    for fp in fp_map:
        folder, _, name = fp.rpartition("/")
        files_by_path.setdefault(folder, []).append(name)
    for folder in files_by_path:
        files_by_path[folder].sort()
    return mount, ordered, lookup, fp_map, files_by_path


def _custom_path_direct_files(path, fp_map):
    """Files directly inside this folder, never from child folders."""
    target = str(path).replace("\\", "/").strip("/")
    return [fp for fp in fp_map if fp.rpartition("/")[0] == target]


def _custom_path_has_files(path, fp_map):
    return bool(_custom_path_direct_files(path, fp_map))


def _ask_custom_path_mode():
    """PATH MODE box. Returns 'skeleton', a path count, or None on cancel."""
    while True:
        rows = [
            _tint("1. OnePath", "number"),
            _tint("2. How Many Paths", "number"),
            _tint("3. All Paths + Empty Files", "success"),
            _tint("0 = cancel", "error"),
        ]
        c = _ask_boxed(
            "PATH MODE", "Choose PATH MODE:", rows,
            main="CUSTOM PAK",
        ).strip()
        if _consume_eof() or c == "0":
            _custom_cancel()
            return None
        if c == "3":
            return "skeleton"
        if c == "1":
            return 1
        if c == "2":
            return _ask_custom_path_count()
        hussain.show_error("Invalid PATH MODE. Choose 1, 2, 3, or 0.")
        hussain.pause()


def _ask_custom_path_count():
    while True:
        rows = [
            _tint("1 .. {}".format(_MAX_CUSTOM_PATHS), "text"),
            _tint("0 = cancel", "error"),
        ]
        c = _ask_boxed(
            "PATH COUNT", "How many paths?", rows,
            main="CUSTOM PAK",
        ).strip()
        if _consume_eof() or c == "0":
            _custom_cancel()
            return None
        if c.isascii() and c.isdigit():
            try:
                n = int(c)
            except ValueError:
                n = 0
            if 1 <= n <= _MAX_CUSTOM_PATHS:
                return n
        hussain.show_error(
            "Enter a number from 1 to {}.".format(_MAX_CUSTOM_PATHS)
        )
        hussain.pause()


def _ask_custom_path(mount, paths, lookup, files_by_path, fp_map, ordinal,
                     total):
    """Number = original path. Typed path = original copy or new FILE MODE."""
    file_keys = {str(fp).replace("\\", "/").casefold() for fp in fp_map}
    for _attempt in range(12):
        rows = []
        shown = paths[:_CUSTOM_PATH_ROWS]
        for i, p in enumerate(shown, 1):
            n = len(files_by_path.get(p, ()))
            rows.append(_numbered_row(
                i, p, "text", "({}-files)".format(n)))
        hidden = len(paths) - len(shown)
        if hidden > 0:
            rows.append(_tint(
                "... +{} more — type a number 1..{} or a path".format(
                    hidden, len(paths)), "dim"))
        rows.append(_tint("Or type a pak-relative path manually", "info"))
        rows.append(_tint("0 = cancel", "error"))
        c = _ask_boxed(
            "PATH {} OF {}".format(ordinal, total),
            "Choose a path number or type a path:",
            rows, main="CUSTOM PAK",
        ).strip()
        if _consume_eof() or c == "0":
            _custom_cancel()
            return None
        if not c:
            hussain.show_error("Type a path or choose a number.")
            hussain.pause()
            continue
        if c.isascii() and c.isdigit():
            try:
                i = int(c)
            except ValueError:
                i = 0
            if 1 <= i <= len(paths):
                return paths[i - 1], True
            hussain.show_error("No path with that number. Choose from the box.")
            hussain.pause()
            continue
        target = _sanitize_custom_path(c, mount)
        if not target:
            hussain.show_error("Invalid path. Use a pak-relative folder path.")
            hussain.pause()
            continue
        canonical = lookup.get(target.lower())
        if canonical:
            return canonical, True
        # A typed path can collide with a stored FILE. Writing under it would
        # create a directory record whose name is already a file entry.
        low = target.casefold()
        if low in file_keys:
            hussain.show_error(
                "That path is an existing file. Choose a folder instead.")
            hussain.pause()
            continue
        segs = [seg for seg in target.split("/") if seg]
        bad_parent = False
        for i in range(1, len(segs)):
            parent = "/".join(segs[:i]).casefold()
            if parent in file_keys:
                bad_parent = True
                break
        if bad_parent:
            hussain.show_error(
                "A parent of that path is an existing file. Choose another.")
            hussain.pause()
            continue
        return target, False
    _custom_cancel("Too many invalid path entries. Cancelled.")
    return None


def _ask_custom_file_mode(path):
    """FILE MODE box. Returns file count, or None on cancel."""
    while True:
        rows = [
            _tint("1. OneFile", "number"),
            _tint("2. How Many Files", "number"),
            _tint("0 = cancel", "error"),
        ]
        c = _ask_boxed(
            "FILE MODE", "Choose FILE MODE for {}:".format(path), rows,
            main="CUSTOM PAK",
        ).strip()
        if hussain.eof_exit() or c == "0":
            _custom_cancel()
            return None
        if c == "1":
            return 1
        if c == "2":
            while True:
                n_raw = _ask_boxed(
                    "FILE COUNT", "How many files for {}?".format(path),
                    [_tint("1 .. {}".format(_MAX_CUSTOM_FILES), "text"),
                     _tint("0 = cancel", "error")],
                    main="CUSTOM PAK",
                ).strip()
                if hussain.eof_exit() or n_raw == "0":
                    _custom_cancel()
                    return None
                if n_raw.isascii() and n_raw.isdigit():
                    try:
                        n = int(n_raw)
                    except ValueError:
                        n = 0
                    if 1 <= n <= _MAX_CUSTOM_FILES:
                        return n
                hussain.show_error(
                    "Enter a number from 1 to {}.".format(_MAX_CUSTOM_FILES)
                )
                hussain.pause()
        hussain.show_error("Invalid FILE MODE. Choose 1, 2, or 0.")
        hussain.pause()


def _ask_custom_file_names(path, count, existing_names=()):
    """One FILE box per file, labelled 1st file, 2nd file, 3rd file, ..."""
    names = []
    seen = set()
    existing_keys = {str(n).casefold() for n in (existing_names or ())}
    suggestions = list(existing_names or ())[:12]
    for index in range(1, count + 1):
        label = "{} file".format(_custom_ordinal(index))
        while True:
            rows = [
                _tint("Enter the " + label, "primary"),
                _tint("basename only — no slashes", "dim"),
                _tint("0 = cancel", "error"),
            ]
            if suggestions:
                rows.append(_tint("examples: " + ", ".join(suggestions[:6]),
                                  "secondary"))
            if names:
                rows.append(_tint("added: " + ", ".join(names[-4:]), "dim"))
            nm = _ask_boxed(
                "FILE MODE", "{} under {}:".format(label.capitalize(), path),
                rows, main="CUSTOM PAK",
                marker="{} File: > ".format(_custom_ordinal(index).capitalize()),
            ).strip()
            if hussain.eof_exit() or nm == "0" or not nm:
                _custom_cancel()
                return None
            if not _valid_custom_file_name(nm):
                hussain.show_error("Invalid file name. Use one basename, no slashes.")
                hussain.pause()
                continue
            key = nm.casefold()
            if key in existing_keys:
                hussain.show_error(
                    "That file already exists in this path. Choose a new name.")
                hussain.pause()
                continue
            if key in seen:
                hussain.show_error("That file name was already added.")
                hussain.pause()
                continue
            seen.add(key)
            names.append(nm)
            break
    return names


def _plan_custom_pak(pakf):
    """Build a bounded path/file plan from PATH MODE and FILE MODE."""
    mount, paths, lookup, fp_map, files_by_path = _custom_source_index(pakf)
    if not paths and not fp_map:
        hussain.show_error("No folders or files in this pak — Custom Pak cannot run.")
        hussain.pause()
        return None
    mode = _ask_custom_path_mode()
    if mode is None:
        return None
    if mode == "skeleton":
        return True, None
    count = int(mode)
    plans = []
    seen_paths = set()
    guard = 0
    while len(plans) < count:
        guard += 1
        if guard > count * 4:
            _custom_cancel("Too many invalid path entries. Cancelled.")
            return None
        picked = _ask_custom_path(
            mount, paths, lookup, files_by_path, fp_map,
            len(plans) + 1, count,
        )
        if picked is None:
            return None
        path, exists = picked
        key = path.lower()
        if key in seen_paths:
            hussain.show_error("That path was already added. Choose another.")
            hussain.pause()
            continue
        if exists and _custom_path_has_files(path, fp_map):
            files = None
        else:
            n = _ask_custom_file_mode(path)
            if n is None:
                return None
            # A file name must not collide with a direct child folder either:
            # the writer would emit a file and a directory with one name.
            direct_dirs = {
                p.rsplit("/", 1)[-1] for p in paths
                if p != path and p.startswith(path + "/")
                and p.count("/") == path.count("/") + 1
            }
            reserved = sorted(set(files_by_path.get(path, ())) | direct_dirs,
                              key=str.casefold)
            files = _ask_custom_file_names(path, n, reserved)
            if files is None:
                return None
        seen_paths.add(key)
        plans.append({"path": path, "files": files})
    return False, plans


def _inject_custom_plan(r, out, plans, log, ui=None):
    """Write a mixed plan: copied original bodies + new empty-body files.

    Originals never enter the edit list. tencent_pak.py carries every entry no
    edit claims verbatim, so their exact stored bytes survive without a second
    decode and without holding the decoded payloads in RAM. Only new empty
    files are materialised here.

    Entry order follows the source pak for copied files and plan order for
    additions, so the same plan always lands on the same bytes regardless of
    the order the operator selected the paths.
    """
    fp_map = {str(k).replace("\\", "/"): v for k, v in r.full_paths().items()}
    source_fp_order = list(fp_map)
    source_dir_order = [str(k).replace("\\", "/") for k in r.dirs]
    version = getattr(r, "version", None)
    if version is None:
        version = getattr(r, "version_num", 14)

    def norm(p):
        return str(p or "").replace("\\", "/").strip("/")

    # Resolve plan rows: exact source files (copied) and named new files
    # (empty). Folders and files resolve case-insensitively, so a hand-typed
    # path cannot fork a second spelling of a source folder.
    fp_fold = {fp.casefold(): fp for fp in source_fp_order}
    dir_fold = {}
    for fp in source_fp_order:
        parent = fp.rpartition("/")[0]
        dir_fold.setdefault(parent.casefold(), parent)
    wanted = {}
    new_rows = []
    new_seen = set()
    for plan in plans or ():
        path = norm(plan.get("path"))
        if not path:
            continue
        files = plan.get("files")
        if files is None:
            canon = fp_fold.get(path.casefold())
            if canon is not None:
                wanted.setdefault(canon.casefold(), canon)
                continue
            folder = dir_fold.get(path.casefold(), path)
            for fp in source_fp_order:
                if fp.rpartition("/")[0] == folder:
                    wanted.setdefault(fp.casefold(), fp)
            continue
        folder = dir_fold.get(path.casefold(), path)
        for name in files:
            name = str(name)
            fp = folder + "/" + name
            key = fp.casefold()
            if key in new_seen:
                continue
            if key in fp_fold:
                # Defensive: the picker refuses this, but a stale plan or a
                # caller-built plan must not silently drop a requested file.
                log("  skip: {} already exists in the source pak".format(fp))
                continue
            new_seen.add(key)
            new_rows.append((folder, name, fp))

    # Additions are appended after the copied entries. Sort them so the same
    # set of new files produces the same index no matter which order the
    # operator typed them in.
    new_rows.sort(key=lambda row: (row[0].casefold(), row[1].casefold(), row[2]))

    selected = [(fp, fp_map[fp]) for fp in source_fp_order
                if fp.casefold() in wanted]

    # Folders: the selected files' ancestors plus the new files' chain. Source
    # dir records keep their original order; folders the source never declared
    # are appended after them. The root "" record is only created when a file
    # at the pak root is selected, exactly like the source tree.
    needed = set()
    needed_order = []

    def need_dir(parent):
        d = norm(parent)
        if not d:
            if "" not in needed:
                needed.add("")
                needed_order.append("")
            return
        chain = []
        while d:
            chain.append(d)
            d = d.rpartition("/")[0]
        for part in reversed(chain):
            if part not in needed:
                needed.add(part)
                needed_order.append(part)

    for fp, _e in selected:
        need_dir(fp.rpartition("/")[0])
    for folder, _name, _fp in new_rows:
        need_dir(folder)

    all_dirs = {}
    covered = set()
    for d in source_dir_order:
        name = d.rstrip("/")
        if name in needed:
            all_dirs[d] = {}
            covered.add(name)
    for d in needed_order:
        if d in covered:
            continue
        key = (d + "/") if d else ""
        all_dirs.setdefault(key, {})

    # One suffix scan, cached: the source order already exists, so no sorted
    # copy of the whole map per new file.
    template_cache = {}

    def template_for(suffix):
        if suffix in template_cache:
            return template_cache[suffix]
        found = None
        for old in source_fp_order:
            if Path(old).suffix.lower() == suffix:
                found = fp_map[old]
                break
        if found is None:
            found = _corpus_templates(log).get(suffix)
        template_cache[suffix] = found
        return found

    entries = []
    new_expected = {}
    dir_key = {k.rstrip("/"): k for k in all_dirs}
    for fp, e in selected:
        d, _, nm = fp.rpartition("/")
        key = dir_key.get(d, (d + "/") if d else "")
        all_dirs.setdefault(key, {})[nm] = e
        entries.append(e)

    for folder, name, fp in new_rows:
        key = dir_key.get(folder, (folder + "/") if folder else "")
        ne = _make_empty_entry(template_for(Path(name).suffix.lower()), version)
        ne.stem = Path(name).stem
        all_dirs.setdefault(key, {})[name] = ne
        entries.append(ne)
        new_expected[fp] = ne

    r.dirs = all_dirs
    r.files = entries
    progress, on_file = _writer_ui_callbacks(ui)
    _engines.pakmod().PakWriter(r).inject_files(
        [], str(out), force_add=False,
        progress=progress, on_file=on_file)
    if progress and not entries:
        try:
            progress(1, 1, "")
        except Exception:
            pass
    bad = _verify_custom_output(out, dict(selected), new_expected, log)
    if bad:
        log("  ⚠ {}/{} custom entries failed verification.".format(
            len(bad), len(entries)))
        _discard_unverified(out, bad, log)
        return len(all_dirs), len(entries) - len(bad)
    return len(all_dirs), len(entries)


_CORPUS_TEMPLATES = None


def _candidate_paks():
    """Accessible pak corpus: Paks/ next to the tool, DROP/PAK, home — whenever.
    Returns sorted list of .pak paths, deduped, no double scans."""
    seen = set()
    out = []
    bases = []
    for b in (
        _TOOL_DIR.parent / "Paks",
        _TOOL_DIR / "Paks",
        Path(hussain.DROP_PAK),
        Path(hussain.DROP_PAK).parent / "Paks",
        Path.home(),
    ):
        try:
            if b.is_dir():
                bases.append(b)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._candidate_paks:711", _hussain_exc)
            continue
    for b in bases:
        try:
            for f in sorted(b.glob("*.pak")):
                key = str(f).lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append(f)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._candidate_paks:722", _hussain_exc)
            continue
    return out


def _corpus_templates(log=None):
    """First entry per file-extension (a-z order) from corpus as template —
    so an empty file of ANY extension can be engine-valid.
    Lazy memoised: scanned on first empty-file need, then cached."""
    global _CORPUS_TEMPLATES
    if _CORPUS_TEMPLATES is not None:
        return _CORPUS_TEMPLATES
    log = log or (lambda *a, **k: None)
    _CORPUS_TEMPLATES = {}
    paks = _candidate_paks()
    scanned = 0
    for pf in paks:
        tmpl_key = _PakName(pf)
        try:
            with _engines.pakmod().PakReader(pf) as r:
                for fp, e in r.full_paths().items():
                    ext = Path(fp).suffix.lower()
                    if ext and ext not in _CORPUS_TEMPLATES:
                        _CORPUS_TEMPLATES[ext] = e
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._corpus_templates:747", _hussain_exc)
            continue
        scanned += 1
        if scanned % 10 == 0:
            log("  corpus: {} paks scanned, {} templates...".format(scanned, len(_CORPUS_TEMPLATES)))
    log(
        "  corpus: {} paks scanned, {} extension templates cached".format(
            scanned, len(_CORPUS_TEMPLATES)
        )
    )
    return _CORPUS_TEMPLATES


def _make_empty_entry(tmpl, version):
    """Engine-valid empty entry. Template clone (if found) inherits ONLY the
    compression/encryption fields for its extension; otherwise a raw CM_NONE
    entry. compressed_blocks/offset/size zero. Content-derived fields are
    ALWAYS computed from the empty payload (B6): a clone must not keep the
    template's foreign signature, and a raw entry must not carry zeros --
    the real empty file in the corpus (em0 '1.txt') carries
    unk2 = md5(b"")+dup4 and content_hash = sha1(b"")."""
    import hashlib
    pak = _engines.pakmod()
    if tmpl is not None:
        ne = tmpl.clone()
        ne.compressed_blocks = []
    else:
        ne = pak.TencentPakEntry.__new__(pak.TencentPakEntry)
        ne.compression_method = pak.CM_NONE
        ne.unk1 = 0
        ne.compressed_blocks = []
        ne.compression_block_size = 65536
        ne.encrypted = False
        ne.encryption_method = 0
        ne.index_new_sep = 0
        ne.stem = ""
    # A zero-body entry is ALWAYS written as the corpus writes 1.txt: no
    # compression, no encryption, no block size.  Cloning a template's cm/em/cbs
    # onto an empty body produced phantom SM4/zstd entries the game rejects.
    ne.compression_method = pak.CM_NONE
    ne.cm_raw = pak.CM_NONE
    ne.unk1 = 0
    ne.encryption_method = 0
    ne.encrypted = False
    ne.compression_block_size = 0
    # index_new_sep only exists from v14; writing it for an older source would
    # desync the expected record from what pw_entry actually serializes.
    ne.index_new_sep = 0xFFFFFFFF if int(version or 0) >= 14 else 0
    ne.offset = 0
    ne.size = 0
    ne.uncompressed_size = 0
    ne.content_hash = hashlib.sha1(b"").digest()
    _md = hashlib.md5(b"").digest()
    ne.unk2 = _md + _md[4:8]
    return ne


def _subtree_files(r, target):
    """All files under the target folder: {full_path: entry}.
    If target itself is a file, it is also included."""
    target_r = str(target).replace("\\", "/").rstrip("/")
    prefix = target_r + "/"
    fp_map = r.full_paths()
    return {
        fp: e
        for fp, e in fp_map.items()
        if fp == target_r or fp.startswith(prefix)
    }


def _inject_empty_file(r, out, target, fname, mount, version, log, ui=None):
    """Chain + one empty file (engine-valid entry). Template = source/same-suffix
    entry, else a corpus scan template, else a raw CM_NONE."""
    target_r = str(target).replace("\\", "/").rstrip("/")
    fname_p = Path(fname)
    fp = target_r + "/" + fname
    stem = fname_p.stem
    suffix = fname_p.suffix.lower()
    chain = _chain_dirs(target)
    # B5.1: scan the INTACT source tree BEFORE the dirs wipe. The old order
    # wiped r.dirs first, so this loop ran over an empty tree, always missed,
    # and the same-suffix template branch was dead code.
    tmpl = None
    for old, e in r.full_paths().items():
        if Path(old).suffix.lower() == suffix:
            tmpl = e
            break
    if tmpl is None:
        tmpl = _corpus_templates(log).get(suffix)
    r.dirs = {d: {} for d in chain}
    ne = _make_empty_entry(tmpl, version)
    ne.stem = stem
    # B5.2: no more sha1((mount+fp)) fallback here -- _make_empty_entry always
    # computes the real empty-payload signature (md5(b"")+dup4 / sha1(b"")).
    r.dirs[target_r + "/"] = {fname: ne}
    r.files = [ne]
    edits = [(fp, (b"", None, stem))]
    progress, on_file = _writer_ui_callbacks(ui)
    _engines.pakmod().PakWriter(r).inject_files(
        edits, str(out), force_add=False,
        progress=progress, on_file=on_file)
    if progress:
        try:
            progress(1, 1, "")
        except Exception:
            pass
    return len(chain), 1


def _verify_written_subtree(out_pak, payloads, log=None):
    """Confirm a freshly written pak really carries the source bytes.

    tencent_pak.py copies kept bodies verbatim and rewrites the index from the
    tree, so a subtree pak should read back byte-identical. This check exists
    because "should" is not "does": it reads every entry through the real
    reader and compares against the source payload captured before the write.
    `payloads` is the {rel-path: source bytes} map. Returns the list of
    rel-paths that came back wrong; the caller must not present those as
    delivered.
    """
    log = log or (lambda *a, **k: None)
    mod = _engines.pakmod()
    try:
        out = mod.PakReader(str(out_pak))
    except Exception as e:
        hussain_logger.log_exc("hussain_patch._verify_written_subtree:855", e)
        log("  ✗ verification could not open the written pak: {}".format(frien(e)))
        return sorted(payloads)
    try:
        return _verify_subtree_in_reader(out, payloads, log)
    finally:
        try:
            out.close()
        except Exception:
            pass


def _verify_subtree_in_reader(out, payloads, log):
    """Readback half of _verify_written_subtree; the caller owns `out`."""
    bad = []
    written = {"%s%s" % (dp, fn): e
               for dp, entries in out.dirs.items()
               for fn, e in entries.items()}
    import hashlib as _hl
    for rel, src_bytes in payloads.items():
        got = written.get(rel)
        if got is None:
            bad.append(rel)
            log("  ✗ MISSING {} — not present in the written pak".format(rel))
            continue
        # An entry we cannot read back is an entry we cannot vouch for, so a
        # raise here counts as failed rather than aborting the whole check.
        try:
            if _hl.sha1(out._read_at(got.offset, got.size)).digest() != got.content_hash:
                bad.append(rel)
                log("  ✗ CORRUPT {} — written bytes fail the pak's own SHA1 "
                    "index".format(rel))
                continue
            payload = _declared_entry_body(out, got)
        except Exception as e:
            hussain_logger.log_exc("hussain_patch._verify_written_subtree:878", e)
            bad.append(rel)
            log("  ✗ UNVERIFIED {} — written pak could not be read back: "
                "{}".format(rel, frien(e)))
            continue
        if src_bytes != payload:
            bad.append(rel)
            log("  ✗ ALTERED {} — written content differs from the source "
                "payload".format(rel))
    return bad


def _entry_meta(entry):
    """Serialized index record minus the absolute body offset.

    Block windows are compared relative to the body start: a copied body moves
    in the file, so absolute block offsets change while the geometry must not.
    """
    off = int(getattr(entry, "offset", 0) or 0)
    return (
        bytes(getattr(entry, "content_hash", b"")),
        int(getattr(entry, "uncompressed_size", 0) or 0),
        int(getattr(entry, "cm_raw", 0) or 0),
        int(getattr(entry, "compression_method", 0) or 0),
        int(getattr(entry, "size", 0) or 0),
        int(getattr(entry, "unk1", 0) or 0),
        bytes(getattr(entry, "unk2", b"")),
        int(getattr(entry, "compression_block_size", 0) or 0),
        bool(getattr(entry, "encrypted", False)),
        int(getattr(entry, "encryption_method", 0) or 0),
        int(getattr(entry, "index_new_sep", 0) or 0),
        tuple((int(b.start) - off, int(b.end) - off)
              for b in getattr(entry, "compressed_blocks", ())),
    )


def _verify_custom_output(out_pak, originals, new_files, log=None):
    """Prove a custom pak carries every selected record unchanged.

    Copied entries are held to their full index record (offset aside) and to
    the stored SHA1 of their body — the writer streams those bytes verbatim, so
    that is the same proof repack uses, without decoding them a second time.
    New empty entries must match the exact signature this module wrote. The
    written set must equal the selected set: a custom pak is a subset, so an
    extra entry is a failure, not a merge. Returns the rel-paths that failed.
    """
    log = log or (lambda *a, **k: None)
    mod = _engines.pakmod()
    bad = []
    expected = set(originals) | set(new_files)
    try:
        out = mod.PakReader(str(out_pak))
    except Exception as e:
        hussain_logger.log_exc("hussain_patch._verify_custom_output:open", e)
        log("  ✗ verification could not open the written pak: {}".format(
            frien(e)))
        return sorted(expected)
    try:
        written = {"%s%s" % (dp, fn): e
                   for dp, items in out.dirs.items()
                   for fn, e in items.items()}
        for rel in sorted(expected - set(written)):
            bad.append(rel)
            log("  ✗ MISSING {} — not present in the written pak".format(rel))
        for rel in sorted(set(written) - expected):
            bad.append(rel)
            log("  ✗ UNEXPECTED {} — the custom pak added an entry that was "
                "not selected".format(rel))
        for rel, src in originals.items():
            got = written.get(rel)
            if got is None:
                continue
            try:
                if _entry_meta(got) != _entry_meta(src):
                    bad.append(rel)
                    log("  ✗ ALTERED {} — index record differs from the "
                        "source".format(rel))
                    continue
                chash = bytes(got.content_hash)
                if int(got.size) or chash.strip(b"\x00"):
                    stored = out._read_at(got.offset, got.size)
                    if hashlib.sha1(stored).digest() != chash:
                        bad.append(rel)
                        log("  ✗ CORRUPT {} — stored bytes fail the source "
                            "SHA1".format(rel))
            except Exception as e:
                hussain_logger.log_exc("hussain_patch._verify_custom_output", e)
                bad.append(rel)
                log("  ✗ UNVERIFIED {} — written pak could not be read back: "
                    "{}".format(rel, frien(e)))
        for rel, want in new_files.items():
            got = written.get(rel)
            if got is None:
                continue
            if _entry_meta(got) != _entry_meta(want):
                bad.append(rel)
                log("  ✗ ALTERED {} — empty entry signature differs".format(
                    rel))
    finally:
        try:
            out.close()
        except Exception:
            pass
    return bad


def _discard_unverified(out_pak, bad, log=None):
    """Make an output pak that failed verification un-shippable, in place.

    An injected entry that does not read back as the source payload is a
    silently broken game file, and the user asked for their own bytes back.
    Renames to .pak.UNVERIFIED rather than unlinking, so a mistaken click is
    recoverable and the directory listing is self-explanatory.

    A read-only or otherwise stubborn file is reported by name, because
    "silently still there" is exactly the failure this whole check exists to
    prevent.
    """
    log = log or (lambda *a, **k: None)
    p = Path(out_pak)
    dest = p.with_name(p.name + ".UNVERIFIED")
    try:
        if dest.exists():
            dest.unlink()
        p.replace(dest)
        log("  -> output pak withheld as {} — it contains {} entry/entries that "
            "could not be verified byte-for-byte. Rename it back only if you "
            "accept altered content.".format(dest.name, len(bad)))
    except OSError as e:
        hussain_logger.log_exc("hussain_patch._discard_unverified:915", e)
        log("  ⚠ could not withhold {}: {}. IT STILL CONTAINS ALTERED CONTENT "
            "({} entries) — do not ship it.".format(p.name, frien(e), len(bad)))


def _writer_ui_callbacks(ui):
    """Writer progress/on_file pair for a fixed-height shell frame."""
    if ui is None:
        return None, None
    return (getattr(ui, "progress", None), getattr(ui, "on_file", None))


def _inject_subtree_copy(r, out, target, log, ui=None):
    """Files of the target folder — kept entries keep their original bodies and
    block windows, the index is rebuilt from the new tree.

    tencent_pak.py copies every unchanged body region verbatim (so SM4 and
    multi-block encrypted entries survive untouched) and rebases block windows
    when a body lands at a different offset. The written pak is still verified
    against the source before it is handed back.
    """
    sel = _subtree_files(r, target)
    if not sel:
        return None
    payloads = {fp: _declared_entry_body(r, e) for fp, e in sorted(sel.items())}
    chain = _chain_dirs(target)
    r.dirs = {d: {} for d in chain}
    for fp, e in sorted(sel.items()):
        d, _, nm = fp.rpartition("/")
        key = (d + "/") if d else ""
        r.dirs.setdefault(key, {})[nm] = e
    r.files = [e for _, e in sorted(sel.items())]
    edits = [(fp, (payloads[fp], None, e.stem)) for fp, e in sorted(sel.items())]
    progress, on_file = _writer_ui_callbacks(ui)
    _engines.pakmod().PakWriter(r).inject_files(
        edits, str(out), force_add=False,
        progress=progress, on_file=on_file)
    if progress:
        total_bytes = sum(len(v) for v in payloads.values())
        done, total = (total_bytes, total_bytes) if total_bytes \
            else (len(edits), len(edits))
        try:
            progress(done, total, "")
        except Exception:
            pass
    return len(r.dirs), len(sel), payloads


def _inject_skeleton(r, out, target, log, ui=None):
    """Custom Pak ENTER-mode: the index gets ALL folder paths + ALL file NAMES
    from the source pak, but every file body is EMPTY (engine-valid zero entries).
    Templates come from a same-suffix entry in source (else corpus) — so the
    skeleton pak loads in the real game, and the user injects into it later."""
    fp_map = r.full_paths()
    # The caller hands us the source mount ("../../../ShadowTrackerExtra/") as
    # `target`. _chain_dirs() on that turned the mount into four junk index
    # records — '../', '../../', '../../../', '../../../ShadowTrackerExtra/' —
    # none of which exist in the source, and it STILL dropped the ten real
    # ancestor folders that hold no files of their own (Content, Content/Lua,
    # Content/Lua/GameLua, ...). The pak index is mount-relative and the mount
    # lives in the footer, so mirror the source's OWN dir records instead of
    # deriving them from the mount. Every folder the source declares survives,
    # and no "../" noise is invented.
    all_dirs = {d: {} for d in r.dirs}
    for fp in fp_map:
        d, _, nm = fp.rpartition("/")
        key = (d + "/") if d else ""
        all_dirs.setdefault(key, {})
    version = getattr(r, "version", None)
    if version is None:
        version = getattr(r, "version_num", 14)
    edits = []
    all_files = []
    for fp, e in sorted(fp_map.items()):
        d, _, nm = fp.rpartition("/")
        key = (d + "/") if d else ""
        stem_p = Path(fp).stem
        tmpl = e
        suffix = Path(fp).suffix.lower()
        if tmpl is None:
            tmpl = _corpus_templates(log).get(suffix)
        ne = _make_empty_entry(tmpl, version)
        ne.stem = stem_p
        # B5.3/B6: no sha1((mount+fp)) override here -- _make_empty_entry
        # already computes the empty-payload signature on both branches, and
        # the old override was the wrong RULE 12 formula anyway.
        all_dirs.setdefault(key, {})[nm] = ne
        all_files.append(ne)
        edits.append((fp, (b"", None, stem_p)))
    r.dirs = all_dirs
    r.files = all_files
    progress, on_file = _writer_ui_callbacks(ui)
    _engines.pakmod().PakWriter(r).inject_files(
        edits, str(out), force_add=False,
        progress=progress, on_file=on_file)
    if progress:
        total = max(1, len(edits))
        try:
            progress(total, total, "")
        except Exception:
            pass
    return len(all_dirs), len(edits)


def _make_custom_pak(pakf, out, target, kind=None, aes_key=None, log=None,
                     empty_name=None, ui=None, plan=None):
    """Build a Custom Pak from source pakf:

      empty_name None  + target in source -> keep chain-dir + copy the chosen
                                     folder's files byte-identical (real pak)
      empty_name None  + target missing  -> folderless / structure-only pak
                                     (chain-dirs only, files = 0, tencent)
      empty_name set   + target missing  -> chain + one empty file (valid entry)

    tencent: keep the source mount_point, index only the chosen chain +
    files. The writer rebuilds the index and footer from the new tree and
    copies kept bodies verbatim.

    ue4: standard UE4 pak has no folder-only records — build an
    empty twin (mount + version preserved, zero records)."""
    log = log or (lambda *a, **k: None)
    pakf = Path(pakf)
    out = Path(out)
    kind = kind or hussain.detect_pak_type(pakf)
    if kind == "tencent":
        log("  engine: hussain-custom (tencent)")
        out.parent.mkdir(parents=True, exist_ok=True)
        with _engines.pakmod().PakReader(pakf) as r:
            if plan is not None:
                return _inject_custom_plan(r, out, plan, log, ui=ui)
            chain = _chain_dirs(target)
            version = getattr(r, "version", None)
            if version is None:
                version = getattr(r, "version_num", 14)
            mount = r.mount_point
            if target == _SKELETON:
                # ENTER pressed: ALL folders + ALL file names, EMPTY bodies.
                return _inject_skeleton(r, out, mount, log, ui=ui)
            if empty_name is not None:
                got = _inject_empty_file(
                    r, out, target, empty_name, mount, version, log, ui=ui
                )
                return got
            got = _inject_subtree_copy(r, out, target, log, ui=ui)
            if got is not None:
                chain, n, payloads = got
                bad = _verify_written_subtree(out, payloads, log)
                if bad:
                    log("  ⚠ {}/{} entries came back altered — they are NOT "
                        "safe to ship.".format(len(bad), n))
                    _discard_unverified(out, bad, log)
                return chain, n - len(bad)
            r.files = []
            r.dirs = {d: {} for d in chain}
            progress, on_file = _writer_ui_callbacks(ui)
            _engines.pakmod().PakWriter(r).inject_files(
                [], str(out), force_add=False,
                progress=progress, on_file=on_file
            )
            if progress:
                try:
                    progress(1, 1, "")
                except Exception:
                    pass
            return len(chain), 0
    if kind == "ue4":
        log("  engine: repak-pack (standard UE4)")
        repak = _engines.find_repak()
        if repak is None:
            raise RuntimeError(
                "repak missing — can't build an empty UE4 pak (install repak)"
            )
        version, mount_point, compression_u8 = _engines._ue4_meta(
            pakf, aes_key=aes_key
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        if out.exists():
            out.unlink()
        with tempfile.TemporaryDirectory(prefix="hussain_custom_") as tmp:
            _engines._run(
                [
                    repak, "pack", tmp,
                    "--mount-point", mount_point,
                    "--version", _engines._repak_version_str(version, compression_u8),
                    "--compression", "Zlib", out,
                ],
                log,
            )
        if not out.exists() or out.stat().st_size == 0:
            raise RuntimeError("UE4 empty-pak write produced no output")
        return 0, 0
    _pak_problem_box(pakf, kind, "This pak is not supported.")
    return 0, 0


def _custom_cancel(message="Cancelled."):
    hussain.show_info(message)
    hussain.pause()
    return None


def pak_custom_pak():
    """Custom Pak — numbered PAK, PATH MODE, FILE MODE, one RESULT/CUSTOMPAK PAK."""
    t0 = time.monotonic()
    paks = _drop_paks()
    if not paks:
        hussain.show_error(
            "No .pak files found in DROP/PAK/.\n"
            "Add a source PAK there, then try again."
        )
        hussain.pause()
        return
    idx = _choose_pak_index(
        len(paks), paks, "CHOOSE PAK",
        question="Choose source pak:", main="CHOOSE PAK")
    if idx is _EOF_CHOICE:
        return
    if idx is None:
        return _custom_cancel()
    pakf = paks[idx]
    out_root = Path(paths.RESULT_CUSTOMPAK)
    out_root.mkdir(parents=True, exist_ok=True)
    out = _unique_out_file(out_root / pakf.name)
    try:
        kind = hussain.detect_pak_type(pakf)
        aes_key = None
        target = None
        empty_name = None
        plan = None
        skeleton = False
        if kind == "ue4":
            key = _ask_boxed(
                "UE4 AES KEY",
                "AES key for {} (ENTER = default, 0 = cancel):".format(_PakName(pakf)),
                ["ENTER = built-in default", "0 = cancel"], main=_PakName(pakf),
                fallback="  [bold {}]-> {} AES key (ENTER = default, 0 = cancel): [/]".format(
                    hussain.INP, Path(pakf).name),
            )
            if _consume_eof():
                return
            key = (key.strip() if key and key.strip() else "")
            if key == "0":
                return _custom_cancel()
            aes_key = key or None
        else:
            built = _plan_custom_pak(pakf)
            if built is None:
                return
            skeleton, plan = built
            if skeleton:
                target = _SKELETON
        detail = []
        if skeleton:
            detail.append("ALL folders + all file names, EMPTY bodies")
        elif plan:
            for item in plan[:12]:
                path_text = str(item.get("path") or "")
                detail.append(path_text)
                files = item.get("files")
                if files is None:
                    detail.append("  original files copied")
                else:
                    detail.extend("  " + str(n) for n in files[:3])
            if len(plan) > 12:
                detail.append("+ {} more path(s)".format(len(plan) - 12))
        elif target:
            detail.extend(_chain_dirs(target))
        if empty_name is not None:
            detail.append("{} (empty file)".format(Path(empty_name).name))
        _show_context(
            str(target) if target else _PakName(pakf), detail,
            title="CUSTOM PAK", mode=kind, target="DROP/PAK/",
            output="RESULT/CUSTOMPAK/" + out.name, limit=12)
        ui = _boxed_progress("CUSTOM PAK")

        def log(*a, **k):
            _write_line(" ".join(str(x) for x in a))

        with ui:
            ndirs, nfiles = _make_custom_pak(
                pakf, out, target, kind=kind, aes_key=aes_key,
                log=log, empty_name=empty_name, ui=ui, plan=plan,
            )
            frame = getattr(ui, "frame", None)
            if getattr(frame, "_paints", 1) == 0:
                ui.progress(1, 1, "")
        if out.exists() and out.stat().st_size > 0:
            _emit_operation_complete(
                "CUSTOM PAK", "Paths created", int(ndirs or 0),
                "RESULT/CUSTOMPAK/", max(0.0, time.monotonic() - t0),
                extra=[("PAK", _PakName(pakf)), ("PAK FILE", out.name),
                       ("Files created", int(nfiles or 0))])
        else:
            withheld = Path(str(out) + ".UNVERIFIED")
            _emit_operation_complete(
                "CUSTOM PAK", "Paths created", 0,
                "RESULT/CUSTOMPAK/", max(0.0, time.monotonic() - t0),
                extra=[("PAK", _PakName(pakf))],
                notes=["output withheld as {}".format(withheld.name)], ok=False)
    except Exception as exc:
        hussain_logger.log_exc("hussain_patch.pak_custom_pak:write", exc)
        _show_handler_error(exc)
        _emit_operation_complete(
            "CUSTOM PAK", "Paths created", 0, "RESULT/CUSTOMPAK/",
            max(0.0, time.monotonic() - t0),
            extra=[("PAK", _PakName(pakf))], ok=False)
    hussain.pause()


def pak_tool_menu():
    """PAK TOOL menu (patched): original 4 options + '4. Custom Pak'.
    Mirrors the compiled pak_tool_menu byte-for-byte in style/flow."""
    while True:
        hussain.clear_screen()
        opts = [
            ("[1]", "Unpack PAK",
             "WORK: take all files out of the pak.\nPUT FILE IN: DROP/PAK/\nOUTPUT: RESULT/EXTRACTED/FULL UNPACK/"),
            ("[2]", "Inject File",
             "WORK: put any file (lua/uasset/asset) into the pak —\ntype is found automatically and added to the game.\n1 file or all files at once — auto or manual path.\nPUT FILE IN: DROP/INJECT/ + DROP/PAK/\nOUTPUT: RESULT/INJECTED/"),
            ("[3]", "Repack PAK",
             "WORK: replace or add files inside the base pak.\n1 CHOOSE PAK from DROP/PAK/.\n2 PUT NEW FILES IN: DROP/REPACK/ + pick FILE MODE.\n3 CSV MODE: PUBG / BGMI maps each file to its pak path.\nExisting path = replace. Missing path = add + folders.\nOUTPUT: full pak in RESULT/REPACKED/ (original logic)."),
            ("[4]", "Custom Pak",
             "WORK: build a pak from PATH MODE + FILE MODE.\nPATH MODE: 1 ONE PATH - 2 HOW MANY PATHS -\n3 ALL FOLDERS + EMPTY FILES.\nExisting pak paths are shown; choosing one uses\nonly files inside that folder. Empty folders open\nFILE MODE for names. A typed path works too.\nPUT FILE IN: DROP/PAK/\nOUTPUT: RESULT/CUSTOMPAK/"),
            ("[0]", "Back", "back to main menu"),
        ]
        body = []
        for key, label, help_text in opts:
            body.append("{} {}".format(key.strip("[]"), label))
            for line in str(help_text).splitlines():
                body.append("  " + line)
        _write_panel("PAK TOOL", body, role="accent")
        c = hussain.safe_input("[bold {}]-> Select: [/]".format(hussain.INP))
        if hussain.eof_exit():
            return
        if c == "1":
            hussain.pak_extract()
        elif c == "2":
            hussain.pak_inject()
        elif c == "3":
            hussain.pak_repack_folder()
        elif c == "4":
            hussain.pak_custom_pak()
        elif c == "0":
            return
        else:
            hussain.invalid_choice()
            hussain.pause()


hussain.pak_extract = pak_extract
hussain.ensure_input_folder = ensure_input_folder
hussain.pak_inject = pak_inject
# Bind the wrapper the same way: the compiled wizard resolves
# _inject_many_into_pak from module globals at CALL time, so this takes effect
# inside the original wizard without recompiling hussain.pyc.
hussain._inject_many_into_pak = _inject_many_into_pak
hussain.pak_repack_folder = pak_repack_folder
hussain.pak_custom_pak = pak_custom_pak
hussain.pak_tool_menu = pak_tool_menu

# =========================================================================
# DECOMPILE REDESIGN - one file, one engine, chosen by the user from a
# numbered menu. Every engine shown with LANGUAGE + GAMES metadata. No
# auto-detect, no hidden cascade. Chosen engine alone does the work.
# =========================================================================
from engine_menu import ENGINE_REGISTRY, _tool_path, run_engine


def _engine_available(e):
    """Only offer engines that can actually start on this platform."""
    kind = e.get("kind")
    engine_id = str(e.get("id", "")).lower()
    if kind == "jar":
        try:
            from engine_menu import _ENG_DIR
        except Exception:
            _ENG_DIR = Path(__file__).resolve().parent
        return (_ENG_DIR / "unluac.jar").is_file() and shutil.which("java") is not None
    if engine_id == "unluac_rs":
        return _tool_path("unluac_rs", "unluac_rs").is_file()
    if engine_id == "luadec":
        return _tool_path("luadec.fresh", "luadec").is_file()
    return True


def _engine_registry():
    rows = [e for e in ENGINE_REGISTRY if _engine_available(e)]
    return rows or list(ENGINE_REGISTRY)


def _boxed_invalid_choice():
    vip = _vip_ref()
    if vip is not None and hasattr(vip, "warn_box"):
        vip.warn_box(["Invalid option. Choose a listed number."])
        return
    hussain.invalid_choice()


def _pick_lua_items_all(items, title):
    """Replace the compiled item picker: ENTER = ALL files, number = one file,
    A = ALL, 0 = cancel. The compiled picker forces a number and shows an ERROR
    panel on ENTER, which contradicts the tool-wide 'ENTER = auto default' -- the
    same promise the engine step already keeps."""
    rows = sorted(Path(x) for x in items)
    boxed = _vip_ref() is not None
    while True:
        if not boxed:
            lines = []
            for i, p in enumerate(rows, 1):
                try:
                    sz = p.stat().st_size
                    hs = ("{:.1f} MB".format(sz / (1024 * 1024))
                          if sz >= 1024 * 1024 else
                          "{:.1f} KB".format(sz / 1024) if sz >= 1024
                          else "{} B".format(sz))
                except Exception:
                    hs = "?"
                lines.append("{} = {}  {}".format(i, p.name, hs))
            _write_panel("{} — choose a file".format(title), lines,
                         role="success")
        chosen_rows = [_tint("{} = {}".format(i, p.name), "number")
                       for i, p in enumerate(rows, 1)]
        chosen_rows.extend([_tint("ENTER = ALL files", "success"),
                            _tint("0 = cancel", "error")])
        c = _ask_boxed(
            "LUA FILE",
            "{}:".format(title),
            chosen_rows, main=rows[0].name if rows else "-",
            fallback="\n[bold {}]-> ENTER = ALL files   ·   number = one file   ·   0 = cancel: [/]".format(
                hussain.INP),
        )
        if hussain.eof_exit():
            return None
        s = c.strip().rstrip(".")
        if s == "" or s.lower() == "a":
            return list(rows)
        if s == "0":
            return None
        try:
            n = int(s)
            if 1 <= n <= len(rows):
                return [rows[n - 1]]
        except ValueError:
            pass
        hussain.invalid_choice()
        hussain.pause()


# Same trick as _silence_owner_handoff: the picker lives inside hussain.pyc, so
# rebind it on the module -- every caller already resolves the name at call
# time. This gives the whole tool (not just Decompile) the same ENTER = AUTO
# default without touching bytecode.
hussain._pick_lua_items = _pick_lua_items_all


class _UpperLuaResultProxy:
    """Map only `RESULT / "lua"` to `RESULT/LUA` for compiled lua helpers."""

    __slots__ = ("_real",)

    def __init__(self, real):
        self._real = Path(real)

    def __truediv__(self, part):
        if str(part).lower() == "lua":
            return self._real / "LUA"
        return self._real / part

    def __getattr__(self, name):
        return getattr(self._real, name)

    def __fspath__(self):
        return os.fspath(self._real)

    def __str__(self):
        return str(self._real)

    def __repr__(self):
        return repr(self._real)


def _lua_upper_text(value):
    return _canonical_path_text(value)


def _lua_upper_print(saved_print):
    def _print(*args, **kwargs):
        return saved_print(*(_lua_upper_text(a) for a in args),
                           **{k: _lua_upper_text(v) for k, v in kwargs.items()})
    return _print


def _lua_upper_panel(saved_panel):
    def _panel(*args, **kwargs):
        for key in ("title", "subtitle"):
            if key in kwargs:
                kwargs[key] = _lua_upper_text(kwargs[key])
        return saved_panel(*args, **kwargs)
    return _panel


def _run_lua_with_upper_result(fn, src, *args, **kwargs):
    saved_result = getattr(hussain, "RESULT", None)
    saved_console = getattr(hussain, "console", None)
    saved_print = getattr(saved_console, "print", None)
    saved_panel = getattr(hussain, "panel", None)
    if saved_result is not None:
        hussain.RESULT = _UpperLuaResultProxy(saved_result)
    if saved_console is not None and callable(saved_print):
        saved_console.print = _lua_upper_print(saved_print)
    if callable(saved_panel):
        hussain.panel = _lua_upper_panel(saved_panel)
    try:
        return fn(src, *args, **kwargs)
    finally:
        if saved_result is not None:
            hussain.RESULT = saved_result
        if saved_console is not None and callable(saved_print):
            saved_console.print = saved_print
        if callable(saved_panel):
            hussain.panel = saved_panel


_compiled_lua_compile_path = getattr(hussain, "lua_compile_path", None)


def _lua_compile_path_single_result(src, *args, **kwargs):
    """Compile Lua source -> protected BGMI bytecode (game-safe, anti-decompile)."""
    src = Path(src)
    try:
        import univ
        kind = str(univ.detect(src) or "")
        if ((kind.startswith("Lua") and kind != "Lua source")
                or kind == "LuaJIT"):
            return False
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._lua_compile_path:detect", _hussain_exc)

    try:
        import lua_vm_protect
        _paths = sys.modules.get("paths") or __import__("paths")
        out_dir = _paths.RESULT_LUA
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = src.stem
        # match old naming style: "name [compiled].lua"
        out_name = stem + " [compiled].lua"
        out = out_dir / out_name
        ok, msg = lua_vm_protect.compile_protected(src, out)
        if not ok:
            try:
                hussain.console.print(hussain.panel(
                    "[red]✖ COMPILE FAILED[/red]\n[white]{}[/white]\n[dim]{}[/dim]".format(
                        safe_text(src.name), safe_text(msg)),
                    title="Compile Error", color="red"))
            except Exception:
                print("COMPILE FAILED:", src.name, msg)
            return False

        size = out.stat().st_size if out.exists() else 0
        try:
            human = _paths.human(size)
        except Exception:
            human = str(size) + " B"
        plain = "strings not encrypted" in str(msg).casefold()
        mode = ("BGMI bytecode (strings NOT encrypted)" if plain else
                "BGMI protected (game-safe, string-encrypted + mangled)")
        if plain:
            line = "! COMPILED WITHOUT ENCRYPTION -> RESULT/LUA/{} ({})".format(
                out.name, human)
        else:
            line = "✔ PROTECTED -> RESULT/LUA/{} ({}, PUBG/BGMI bytecode)".format(
                out.name, human)
        rows = [
            "FILE   : {}".format(src.name),
            "OUTPUT : {}".format(out.name),
            "SIZE   : {}".format(human),
            "MODE   : {}".format(mode),
            "OUT    : {}".format(out_dir),
            "DETAIL : {}".format(msg),
        ]
        try:
            vip = _vip_ref()
            if vip is not None and plain and hasattr(vip, "warn_box"):
                vip.warn_box(rows)
            elif vip is not None and hasattr(vip, "success_box"):
                vip.success_box(rows)
            else:
                hussain.console.print(hussain.panel(
                    "[{}]{}[/{}]".format(
                        "yellow" if plain else "green",
                        safe_text(line),
                        "yellow" if plain else "green"),
                    title=("Compiled — NOT encrypted" if plain
                           else "📜 Compiled + Protected"),
                    color=("yellow" if plain else "green")))
        except Exception:
            print(line)
        return True
    except Exception as _hussain_exc:
        hussain_logger.log_exc("hussain_patch._lua_compile_path:protected", _hussain_exc)
        try:
            hussain.console.print(hussain.panel(
                "[red]✖ COMPILE FAILED[/red]\n[white]{}[/white]\n[dim]{}[/dim]".format(
                    safe_text(getattr(src,'name',src)), safe_text(friendly_error_text(_hussain_exc))),
                title="Compile Error", color="red"))
        except Exception:
            pass
        return False


_lua_compile_path_single_result._hussain_lua_compile_overlay = True
if (_compiled_lua_compile_path is not None
        and not getattr(_compiled_lua_compile_path,
                        "_hussain_lua_compile_overlay", False)):
    hussain.lua_compile_path = _lua_compile_path_single_result



def _engine_boxes():
    """One numbered box per runnable engine. No shelf, no 'nothing' rows."""
    for i, e in enumerate(_engine_registry(), 1):
        rows = ["{}   {}".format(_tint(str(i), "number"),
                                 _tint(e["name"], "accent")),
                "Lua   : {}".format(e["lang"]),
                "Games : {}".format(e["games"])]
        if e.get("note"):
            rows.append("Note  : {}".format(e["note"]))
        _write_panel("ENGINE {} — {}".format(i, e["name"]), rows,
                     role="success")


def _pick_engine(src=None):
    boxed = _vip_ref() is not None
    main = Path(src).name if src else "LUA ENGINE"
    engines = _engine_registry()
    while True:
        if not boxed:
            _engine_boxes()
        rows = [_tint("{} = {}".format(i, e["name"]), "number")
                for i, e in enumerate(engines, 1)]
        rows.append(_tint("ENTER = AUTO (game-ready)", "success"))
        rows.append(_tint("0 = cancel", "error"))
        c = _ask_boxed(
            "LUA ENGINE",
            "Choose decompile engine:",
            rows, main=main,
            fallback="[bold {}]-> engine number (1-{}), ENTER = AUTO (game-ready), 0 = cancel: [/]".format(
                hussain.INP, len(engines)
            ),
        )
        if hussain.eof_exit():
            return None
        s = c.strip().rstrip(".")
        if s == "":
            return dict(
                id="AUTO",
                name="Auto (game-ready)",
                ver="full pipeline",
                lang="Lua 5.x / LuaJIT",
                games="any file",
                kind="auto",
                note="runs every recovery until one works",
            )
        if s == "0":
            return None
        try:
            n = int(s)
            if 1 <= n <= len(engines):
                return engines[n - 1]
        except ValueError:
            pass
        _boxed_invalid_choice()
        hussain.pause()


def _lua_check_text(n):
    """Robust 'score · roundtrip · garbage' line for the validator result.

    The validator dict has drifted between callers (the round-trip key is
    spelled 'round-trip recompile' in one builder and 'roundtrip' in another),
    so read both spellings and never let a missing field raise inside a panel.
    Returns None when there is nothing to show."""
    if not n:
        return None
    score = n.get("score", "-")
    checks = n.get("checks") or n
    rt = checks.get("round-trip recompile")
    if rt is None:
        rt = checks.get("roundtrip", "-")
    garbage = n.get("garbage", 0)
    try:
        g = "{:.0%}".format(float(garbage))
    except Exception:
        g = str(garbage)
    return "score {} · roundtrip {} · garbage {}".format(score, rt, g)


def _mark_outcome(state):
    """Record this operation's result for the main menu's 'Last:' line."""
    try:
        ref = getattr(hussain, "_vip_ref", None)
        if ref is not None:
            ref._last_outcome = state
    except Exception:
        pass


def _engine_success_panel(eng, src, res):
    _mark_outcome("SUCCESS")
    n = res.get("validate") or {}
    text = res.get("text") or ""
    rows = ["ENGINE : {} · {}".format(eng["name"], eng["ver"]),
            "FILE   : {}".format(Path(src).name)]
    if eng.get("lang"):
        rows.append("LANG   : {}".format(eng["lang"]))
    if eng.get("games"):
        rows.append("GAMES  : {}".format(eng["games"]))
    check = _lua_check_text(n)
    if check:
        rows.append("CHECK  : {}".format(check))
    if res.get("bytecode_only"):
        rows.append("OUTPUT : game-ready bytecode (byte identity not asserted)")
    else:
        rows.append("LINES  : {}".format(text.count("\n") + 1))
        try:
            rows.append("SIZE   : {}".format(_paths.human(len(text.encode("utf-8")))))
        except Exception:
            pass
    rows.append("OUT    : {}".format(res["out_root"]))
    vip = _vip_ref()
    if vip is not None and hasattr(vip, "success_box"):
        vip.success_box(rows + ["NEXT   : PAK TOOL -> inject / repack this file"])
        return
    _write_panel("SUCCESS",
                 rows + ["NEXT   : PAK TOOL -> inject / repack this file"],
                 role="success")


def _engine_error_panel(eng, src, res):
    _mark_outcome("ERROR")
    rows = ["FILE   : {}".format(Path(src).name)]
    if res.get("rjtool"):
        rows.extend([
            "REASON : this file is encrypted and can't be decompiled by this Tool",
            "NOTE   : the real code is hidden inside decoy functions - only the "
                     "VIP engine can read it",
        ])
        next_step = "choose ENTER for AUTO (VIP / SKUY engine)"
    else:
        rows.append("REASON : this file is not supported by {}".format(eng["name"]))
        next_step = "pick a different engine number"
    err = friendly_error_text(res.get("err") or "").strip().replace("\n", " / ")
    if err:
        rows.append("DETAIL : {} — {}".format(eng["name"], err[:140]))
    vip = _vip_ref()
    if vip is not None and hasattr(vip, "error_box"):
        vip.error_box(rows, next_step="run DECOMPILE again and " + next_step)
        return
    _write_panel("ERROR",
                 rows + ["NEXT   : run DECOMPILE again and " + next_step],
                 role="error")


def _ensure_work_dirs():
    """Recreate exact tool folders lost when empty dirs don't survive a zip."""
    for d in (_paths.DROP_PAK, _paths.DROP_INJ, _paths.DROP_LUA,
              _paths.DROP_SAVEGAMES, _paths.RESULT_CUSTOMPAK,
              _paths.RESULT_INJECTED, _paths.RESULT_REPACKED,
              _paths.RESULT_EXTRACTED, _paths.RESULT_SAVEGAMES,
              _paths.RESULT_SKINS, _paths.RESULT_LUA):
        Path(d).mkdir(parents=True, exist_ok=True)


def _safe(fn):
    """Wrap a user-facing handler so NOTHING escapes as an 'Unexpected error'."""
    try:
        fn()
    except Exception as e:
        hussain_logger.log_exc("hussain_flow", e)
        try:
            _show_handler_error(e)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_patch._safe:show", _hussain_exc)
            try:
                hussain.show_error(
                    "Something went wrong\n"
                    "This operation could not be completed.\nTry again."
                )
            except Exception:
                pass
        try:
            hussain.pause()
        except Exception:
            pass


def _lua_phase_progress(title, fallback_fmt):
    """Phase messages go through the fixed progress box when a shell is live."""
    ui = _boxed_progress(title)
    phase = getattr(ui, "phase", None)
    close = getattr(ui, "close", None)
    if callable(phase):
        if callable(close):
            return phase, close
        # Compiled _ProgressUI has phase() but no close(); keep the CLI
        # fallback visible through the shell writer instead of a raw print.
    def fallback(message):
        _write_line(_plain_line(fallback_fmt.format(message)))

    return fallback, lambda: None


def _auto_decompile(eng, src):
    """AUTO = the full recovery cascade (encryption sweep, wrap strip, every
    decompiler, validation). Produces the same game-ready result the compiled
    flow used to give on Enter-without-typing."""
    import lua_pipeline as _pipe
    _rjt_why = None
    try:
        _rjt_why = _engine_menu_rjtool(src)
    except Exception:
        _rjt_why = None
    if _rjt_why:
        # RJTOOL-marked: STANDARD engines can't read it, but universal pipeline
        # (mega_lua + lua_pipeline) already produces game-ready output (bytecode+readable)
        # for these chunks. Try full pipeline FIRST; if it fails, fall back to SKUY VIP.
        try:
            out_dir = _paths.RESULT_LUA
            out_dir.mkdir(parents=True, exist_ok=True)
            _pr, _pr_close = _lua_phase_progress(
                "LUA DECOMPILE | {}".format(Path(src).name),
                "[dim]  ⇢ [/][bold {}]{{}}[/dim]".format(hussain.ACCENT))
            try:
                ret = _pipe.run(src, out_dir, progress=_pr)
            finally:
                _pr_close()
            if ret and ret.get("ok"):
                out_p = ret.get("out")
                if out_p and Path(out_p).exists():
                    if Path(out_p).suffix.lower() == ".luac":
                        src_p = ret.get("source")
                        text = ""
                        if src_p and Path(src_p).exists():
                            text = Path(src_p).read_text(errors="replace")
                        eng_used = dict(
                            id="AUTO", name=ret.get("msg") or "Auto · game-ready bytecode",
                            ver="game-ready bytecode", lang="", games="",
                            kind="bytecode", note="",
                        )
                        _engine_success_panel(eng_used, src, {
                            "text": text or ("game-ready bytecode -> %s" % out_p),
                            "validate": ret.get("validate"), "out_root": Path(out_p),
                            "bytecode_only": text == "",
                        })
                        return
                    text = Path(out_p).read_text(errors="replace")
                    win = str(ret.get("msg") or (ret.get("attempts") or [("", "")])[-1][0])
                    eng_used = dict(
                        id="AUTO", name=win or "Auto", ver="game-ready",
                        lang="", games="", kind="auto", note="",
                    )
                    _engine_success_panel(eng_used, src, {
                        "text": text, "validate": ret.get("validate"),
                        "out_root": Path(out_p),
                    })
                    return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_flow.auto-rjtool-pipe", _hussain_exc)

        # fallback to SKUY VIP if pipeline failed
        try:
            import skuy_runner as _skuyr
            _phase_probe, _phase_close = _lua_phase_progress(
                "LUA DECOMPILE | {}".format(Path(src).name),
                "[dim]  ⇢ [/][bold {}]{{}}[/dim]".format(hussain.ACCENT))
            _phase_probe("SKUY VIP (custom chunk decode)...")
            _phase_close()
            _rr = _skuyr.decompile(src.read_bytes(),
                                   timeout=min(1800, 400 + src.stat().st_size // 8000))
        except Exception as _hussain_exc:
            hussain_logger.log_exc("hussain_flow.auto-rjtool", _hussain_exc)
            _rr = {"ok": False, "error": "SKUY VIP unavailable"}
        if _rr.get("ok") and (_rr.get("text") or "").strip():
            out_dir = _paths.RESULT_LUA
            out_dir.mkdir(parents=True, exist_ok=True)
            from mega_lua import game_output_path as _game_output_path
            out_p = _game_output_path(out_dir, src.stem)
            out_p.write_text(_rr["text"], encoding="utf-8")
            eng_used = dict(
                id="AUTO", name="SKUY VIP · custom chunk",
                ver="native Cython core", lang="Lua 5.3 custom/NADEEM/BYRJ6",
                games="BGMI · PUBG", kind="native", note="",
            )
            try:
                _val = _pipe.validate(_rr["text"])
            except Exception:
                _val = {}
            _engine_success_panel(eng_used, src, {
                "text": _rr["text"], "validate": _val, "out_root": out_p,
            })
            return
        _engine_error_panel(eng, src, dict(ok=False, rjtool=True, err=_rjt_why))
        return
    try:
        out_dir = _paths.RESULT_LUA
        out_dir.mkdir(parents=True, exist_ok=True)
        _pr, _pr_close = _lua_phase_progress(
            "LUA DECOMPILE | {}".format(Path(src).name),
            "[dim]  ⇢ [/][bold {}]{{}}[/][dim] …[/dim]".format(hussain.ACCENT))
        _show_context(Path(src).name, (), title="LUA AUTO RECOVERY",
                      mode="decompile", output="RESULT/LUA")
        try:
            ret = _pipe.run(src, out_dir, progress=_pr)
        finally:
            _pr_close()
    except Exception as e:
        hussain_logger.log_exc("hussain_flow.auto", e)
        _engine_error_panel(eng, src, dict(ok=False, err=friendly_error_text(e)))
        return
    if ret and ret.get("ok"):
        out_p = ret.get("out")
        if out_p and Path(out_p).exists():
            if Path(out_p).suffix.lower() == ".luac":
                src_p = ret.get("source")
                text = ""
                if src_p and Path(src_p).exists():
                    text = Path(src_p).read_text(errors="replace")
                eng_used = dict(
                    id="AUTO", name=ret.get("msg") or "Auto · game-ready bytecode",
                    ver="game-ready bytecode", lang="", games="",
                    kind="bytecode", note="",
                )
                _engine_success_panel(eng_used, src, {
                    "text": text or ("game-ready bytecode -> %s" % out_p),
                    "validate": ret.get("validate"), "out_root": Path(out_p),
                    "bytecode_only": text == "",
                })
                return
            text = Path(out_p).read_text(errors="replace")
            win = str(ret.get("msg") or (ret.get("attempts") or [("", "")])[-1][0])
            eng_used = dict(
                id="AUTO", name=win or "Auto", ver="game-ready",
                lang="", games="", kind="auto", note="",
            )
            _engine_success_panel(eng_used, src, {
                "text": text, "validate": ret.get("validate"),
                "out_root": Path(out_p),
            })
            return
    try:
        _last = (ret.get("attempts") or [])[-1]
        err = "{}: {}".format(*_last)[:160].replace("[", "").replace("]", "")
    except Exception:
        err = "no engine in the pipeline could read this file"
    _engine_error_panel(eng, src, dict(ok=False, err=err))


def _engine_menu_rjtool(src):
    from engine_menu import rjtool_guard
    return rjtool_guard(src)


def lua_decompile_one():
    _ensure_work_dirs()
    _safe(lambda: _lua_decompile_one_inner())


# Files that ride along with a pack to carry its key, not to be decompiled.
# Picking them as targets wasted a full cascade on `key.txt` and printed an
# error panel for a file nobody asked to open.
_SIDECAR_EXT = {".txt", ".key", ".json", ".ini", ".cfg", ".conf", ".xml",
                ".yml", ".yaml", ".env", ".md"}
_SIDECAR_HINT = re.compile(
    r"(?i)(?:^|[._\-])(key|keys|pass|passwd|password|secret|pwd|salt|iv)(?:$|[._\-])")
_LUA_MAGIC = b"\x1bLua"


def _is_key_sidecar(p):
    """True for a small text file that only carries a key/passphrase."""
    try:
        p = Path(p)
        if p.suffix.lower() not in _SIDECAR_EXT:
            return False
        if p.stat().st_size > 4096:
            return False
        with p.open("rb") as fh:
            head = fh.read(16)
    except Exception:
        return False
    if head.startswith(_LUA_MAGIC):
        return False
    return bool(_SIDECAR_HINT.search(p.stem))


def _lua_decompile_one_inner():
    # 1) scan DROP/LUA
    items = hussain._scan_lua_inputs("decompile")
    if len(items) > 1:
        # Keep a lone key.txt selectable (a user may point at it deliberately),
        # but never treat a sidecar as a target when real payloads are present.
        payloads = [p for p in items if not _is_key_sidecar(p)]
        if payloads:
            items = payloads
    if not items:
        hussain.show_error(
            "Decompile\n"
            "No files found in DROP/LUA.\nPut a file there and try again.",
        )
        hussain.pause()
        return
    # 2) user picks files
    selected = hussain._pick_lua_items(items, "Decompile — choose a file")
    if not selected:
        return
    # 3) user picks ONE engine (one box per engine)
    eng = _pick_engine()
    if not eng:
        return
    # 4) that engine alone decompiles each file (AUTO = full pipeline, game-ready)
    _total = len(selected)
    for _idx, src in enumerate(selected, 1):
        src = Path(src)
        if _total > 1:
            _write_line(_tint("[{}/{}] {}".format(_idx, _total, src.name),
                              "accent"))
        if eng["id"] == "AUTO":
            _auto_decompile(eng, src)
            continue
        try:
            res = run_engine(eng["id"], src)
        except Exception as e:
            res = dict(ok=False, err=friendly_error_text(e))
        if res.get("ok") and res.get("text"):
            out_dir = _paths.RESULT_LUA
            out_dir.mkdir(parents=True, exist_ok=True)
            out_p = _unique_out_file(
                out_dir / "{}.{}.lua".format(src.stem, eng["id"]))
            out_p.write_text(res["text"], encoding="utf-8")
            res["out_root"] = out_p
            _engine_success_panel(eng, src, res)
            continue
        # V5 RULE 5/6: chosen engine only, honest failure (engine + reason).
        _engine_error_panel(eng, src, res)
    hussain.pause()


def lua_decompile_path(src, univ=None, out_root=None, kind=None):
    """Single-engine path used by any compiled caller: pick engine, run it."""
    _ensure_work_dirs()
    _safe(lambda: _lua_decompile_path_inner(src, out_root))


def _lua_decompile_path_inner(src, out_root):
    src = Path(src)
    if not src.is_file():
        hussain.show_error("Decompile\nfile not found: {}".format(src))
        hussain.pause()
        return
    eng = _pick_engine()
    if not eng:
        return
    if eng["id"] == "AUTO":
        _auto_decompile(eng, src)
        hussain.pause()
        return
    try:
        res = run_engine(eng["id"], src)
    except Exception as e:
        res = dict(ok=False, err=friendly_error_text(e))
    if res.get("ok") and res.get("text"):
        out_root = (Path(out_root) if out_root else _paths.RESULT_LUA)
        out_root.mkdir(parents=True, exist_ok=True)
        out_p = _unique_out_file(
            out_root / "{}.{}.lua".format(src.stem, eng["id"]))
        out_p.write_text(res["text"], encoding="utf-8")
        res["out_root"] = out_p
        _engine_success_panel(eng, src, res)
        hussain.pause()
        return
    # V5 RULE 5/6: the chosen engine is the ONLY engine. No silent
    # pipeline cascade. Failure is reported with the engine name and its
    # exact reason (rjtool marker, timeout, crash, format mismatch) so the
    # user can pick a different engine from the menu themselves.
    _engine_error_panel(eng, src, res)
    hussain.pause()


def _lua_decompile_path_upper(src, *args, **kwargs):
    return _run_lua_with_upper_result(lua_decompile_path, src, *args, **kwargs)


_lua_decompile_path_upper._hussain_lua_decompile_overlay = True

hussain.lua_decompile_one = lua_decompile_one
hussain.lua_decompile_path = _lua_decompile_path_upper

if __name__ == "__main__":
    import vip_ui
    # Last line of defence. Vip.run() already contains its own errors, but a
    # failure in the setup path (theme load, terminal probe, first import)
    # used to escape as a raw traceback that told the user nothing and left
    # the terminal in whatever state the crash found it. Log it, say one plain
    # sentence, and where to look - never a stack dump on a phone screen.
    try:
        vip_ui.Vip(hussain=hussain).run()
    except KeyboardInterrupt:
        pass
    except Exception as _e:
        try:
            hussain_logger.log_exc("main", _e)
        except Exception:
            pass
        try:
            _write_line("\n  " + safe_text(glyph("fail"))
                        + " Hussain Ali stopped on an unexpected error.")
            _write_line("    Detail: %s"
                        % safe_text(hussain_logger.log_path() or "unavailable"))
        except Exception:
            pass

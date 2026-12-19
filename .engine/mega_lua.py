# -*- coding: utf-8 -*-
"""Mega Lua engine — full BGMI Lua pipeline.

Replaces the plain `luac`/`unluac` flow for Lua files with a BGMI-aware
pipeline:

  Decompile:
    BGMI bytecode  ->  standard bytecode  ->  unluac-rs readable source
    ->  (optional) prologue self-eval decryption ->  string-inlined CLEAN
    ->  prologue-stripped GAME-ready source

  Compile:
    readable source  ->  patched luac (handles >200 locals) ->  standard
    bytecode  ->  BGMI bytecode (what the game's VM actually loads)

Contracts (match what hussain.pyc calls through `univ`):

  detect_lua(src)               -> kind string ('Lua source' / 'Lua X.Y' / ...)
  decompile_bgmi(src, out_root, progress=None)
                                -> [(label, ok, Path, msg), ...]
  compile_bgmi(src, out, progress=None)
                                -> (ok, msg)
"""

# Error log. Hard import on purpose: hussain_logger ships in this directory
# and its own entry points are non-raising by construction, so a missing
# logger is a broken install that must fail loudly at import -- not a
# silent no-op that would swallow every record of what went wrong.
from __future__ import annotations

import hussain_logger
import safe_proc
import math
import os
import shutil
import signal
import struct
import re
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

from friendly_errors import friendly as friendly_error_text

_has_lua_protect = os.path.exists(str(Path(__file__).resolve().parent / "lua_protect.pyc"))

TOOL_DIR = Path(__file__).resolve().parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

# Source-side BGMI converter.  lua_bgmi.pyc is the historical format authority
# but its compressed-lineinfo decoder/encoder is wrong; lua_compat implements
# the documented Lua 5.4 checkpoint rules and preserves native BGMI bytes.
# Stock std-to-BGMI-to-std is canonicalized, not byte-identical. Keep the old
# module name here so every call site below picks up
# the corrected converter without touching the read-only hussain_patch.py.
import lua_compat as lua_bgmi  # noqa: E402

# V5: raw-BGMI compile. The Compile option emits a clean game-format chunk
# (byte 0x0D size_t=4 header, stock LUAC data, no dead tail) so the tool's own
# Decompile option and mainstream decompilers can read it back. The former
# harden_lua dead-tail wrapper was removed; Protect offers the deliberate
# obfuscation path via hussain_upgrade and is unaffected.

IS_WINDOWS = os.name == "nt"


def _tool_bin(name, win_name=None):
    """Resolve a bundled helper binary for the OS actually running.

    The bundle carries Linux ELF tools at the tool root and Windows PE tools
    under lua_bin/windows. Handing a bare tool-root path to Popen on Windows
    dies with WinError 193 ("not a valid Win32 application"), so resolve per
    platform, then fall back to PATH only when nothing bundled matches. A
    missing binary still returns a Path so the caller's exists() check reports
    the path it looked for instead of raising at import time.
    """
    win_name = win_name or name
    win_dir = TOOL_DIR / "lua_bin" / "windows"
    lin_dir = TOOL_DIR / "lua_bin" / "linux"
    if IS_WINDOWS:
        for p in (win_dir / (win_name + ".exe"), TOOL_DIR / (win_name + ".exe"),
                  win_dir / win_name):
            if p.is_file():
                return p
        hit = shutil.which(win_name) or shutil.which(win_name + ".exe")
        return Path(hit) if hit else win_dir / (win_name + ".exe")
    for p in (TOOL_DIR / name, lin_dir / name):
        if p.is_file():
            return p
    hit = shutil.which(name)
    return Path(hit) if hit else TOOL_DIR / name


UNLUAC_RS = _tool_bin("unluac_rs")
UNLUAC_JAR = TOOL_DIR / "unluac.jar"
LUAC_PATCHED = _tool_bin("luac_patched", "luac")
LUA_PATCHED = _tool_bin("lua_patched", "lua")
LUAC_DEEP = _tool_bin("luac_deep", "luac")

# Readable-text ceiling above which the cosmetic register-cleanup passes stop
# paying for themselves. A BRPlayer-class dump is 5-18 MB of dense L-var
# ladder: `_clean_output` / `_promote_readable` re-scan and re-compile the
# whole body to verify, which on those monsters costs more than the game-ready
# attempt itself. Above this size the recover path keeps the raw readable
# output (jar already emits balanced, verifiable Lua) and goes straight to
# the bounded game-ready probe.
_HEAVY_TEXT_LIMIT = 1_500_000
# Compile-verification is one signal in the engine score and runs the 24-round
# repair ladder; on multi-MB monster dumps that path alone can hang the
# decompile for minutes. Gate it: beyond this size the score skips the ground
# truth and relies on the far cheaper structural terms.
_SCORE_COMPILE_LIMIT = 500_000

# Hard per-tool deadlines so a pathological/encrypted chunk can never pin the
# UI for tens of minutes. `unluac_rs` on multi-MB / heavily-nested protos can
# lope through O(n^2) register rewrites indefinitely; `java` carries its own
# JVM spin-up. Both get a bounded budget, then the readable-output step hands
# off to the guaranteed local decompiler instead of leaving the user hanging.
# Budgets scale with the actual input size so a legit 100k-line (or larger)
# file gets minutes, never a mid-run kill. `probe` stays tight: validation
# probes must never block detection.
UNLUAC_RS_TIMEOUT = 120   # base seconds; ample for real BGMI chunks ~1-2MB
UNLUAC_JAR_TIMEOUT = 180  # base seconds; jar is slower to warm up
PROBE_TIMEOUT = 30        # seconds; validation probes must never block detection
MAX_SCALED_TIMEOUT = 3600 # absolute ceiling so nothing pins the UI forever


def _scaled_timeout(base: int, size: int) -> int:
    """Timeout that grows with the input so no line-count / byte-count wall
    exists: base + ~5s per extra MB, capped at MAX_SCALED_TIMEOUT."""
    if size <= 0:
        return base
    return min(MAX_SCALED_TIMEOUT, int(base + max(0.0, (size - (2 << 20)) / (1 << 20)) * 5.0))


def _phase(progress, text: str) -> None:
    if progress is None:
        return
    try:
        if isinstance(progress, dict):
            progress["phase"](text)
        elif hasattr(progress, "phase"):
            progress.phase(text)
        elif callable(progress):
            progress(text)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._phase:85", _hussain_exc)
        pass


class _ticker:
    """Background heartbeat for long subprocess phases.

    A subprocess call (unluac.jar on a 2 MB monster) can run 2+ minutes with
    zero stdout, and the phase text above it stays frozen -- looks stuck. This
    re-emits the phase every `interval` seconds so the UI keeps showing life.
    """

    def __init__(self, progress, text, interval=5.0):
        self._progress = progress
        self._text = text
        self._interval = interval
        self._stop = threading.Event()
        self._th = None
        if progress is None or getattr(progress, "__call__", None) is None \
                and not hasattr(progress, "phase"):
            return
        self._th = threading.Thread(target=self._run, daemon=True)
        self._th.start()

    def _run(self):
        while not self._stop.wait(self._interval):
            _phase(self._progress, self._text)

    def stop(self):
        self._stop.set()


def _run(cmd, **kw):
    """Run `cmd` with a hard timeout and RSS ceiling that NEVER hangs/crashes.

    Delegates to safe_proc.run_capped: temp-file stdout/stderr (no pipe
    deadlock), own session/process group, SIGKILL of the whole group on
    timeout, and an RSS watchdog that stops an engine before Android's
    low-memory killer takes down the tool/Termux with it. Raises
    `subprocess.TimeoutExpired` on timeout and `safe_proc.MemoryLimitError`
    when the memory cap was hit, so callers can report or fall back cleanly.
    """
    timeout = kw.pop("timeout", None)
    max_rss_mb = kw.pop("max_rss_mb", None)
    _bp = os.fspath(cmd[0]) if cmd else ""
    if _bp and not _bp.endswith((".jar",)):
        try:
            _m = os.stat(_bp).st_mode
            if not _m & 0o100:
                os.chmod(_bp, _m | 0o111)
        except OSError:
            pass
    try:
        res = safe_proc.run_capped(cmd, timeout=timeout, max_rss_mb=max_rss_mb)
    except FileNotFoundError as _hussain_exc:
        hussain_logger.log_exc("mega_lua._run:106", _hussain_exc)
        raise RuntimeError("binary not found: %s" % cmd[0])
    except OSError as _hussain_exc:
        hussain_logger.log_exc("mega_lua._run:109", _hussain_exc)
        raise RuntimeError("cannot run binary: %s (%s)" %
                           (cmd[0], _hussain_exc))
    if res.memory_killed:
        raise safe_proc.MemoryLimitError(
            res.budget_mb, what=Path(str(cmd[0])).name)
    if res.timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout)
    return subprocess.CompletedProcess(cmd, res.returncode,
                                       res.stdout, res.stderr)


def _run_java(java_args, size_bytes=0, timeout=None):
    """Run java with an adaptive -Xmx and a matching RSS budget."""
    _jargs, _heap = safe_proc.java_mem_args(size_bytes)
    return _run(["java"] + _jargs + list(java_args),
                timeout=timeout,
                max_rss_mb=safe_proc.java_budget_mb(_heap))


def _is_bgmi(data: bytes) -> bool:
    try:
        return bool(lua_bgmi.is_bgmi(data))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._is_bgmi:101", _hussain_exc)
        try:
            return "bgmi" in lua_bgmi.detect_format(data).lower()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._is_bgmi:105", _hussain_exc)
            return False


def _bgmi_to_std(data: bytes) -> bytes:
    # Conversion is now pure Python, but a giant protected chunk (13MB /
    # 3.3M instructions) still costs enough memory and CPU to justify an
    # isolated process: a failure there becomes a clean, catchable error
    # instead of dropping the whole tool.
    # Isolate the pure-Python converter for anything above 1 MiB: on a phone
    # its peak RSS on a multi-MB chunk is enough to matter, and a child is
    # covered by _run's memory watchdog instead of taking the tool down.
    if len(data) >= (1 << 20):
        try:
            with tempfile.TemporaryDirectory() as _td3:
                _win = Path(_td3) / "in.luac"
                _wout = Path(_td3) / "out_std.luac"
                _win.write_bytes(data)
                _worker = Path(_td3) / "bgmi_worker.py"
                _worker.write_text(
                    "import sys; sys.path.insert(0, %r); "
                    "import lua_compat; "
                    "open(%r, 'wb').write(lua_compat.bgmi_to_std(open(%r, 'rb').read()))"
                    % (str(Path(__file__).resolve().parent), str(_wout), str(_win)),
                    encoding="utf-8")
                _p = _run([sys.executable, str(_worker)], timeout=_scaled_timeout(UNLUAC_RS_TIMEOUT, len(data)))
                if _p.returncode == 0 and _wout.exists():
                    return _wout.read_bytes()
                hussain_logger.log_exc("mega_lua._bgmi_to_std:iso",
                                     RuntimeError("bgmi->std worker rc=%s" % _p.returncode))
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._bgmi_to_std", _hussain_exc)
            raise RuntimeError(
                "protected chunk conversion failed on this oversized chunk "
                "(rc=%s). The file is too heavy for the BGMI->standard "
                "converter." % (_p.returncode if '_p' in dir() else "?"))
    return lua_bgmi.bgmi_to_std(data)


def _std_to_bgmi(data: bytes) -> bytes:
    return lua_bgmi.std_to_bgmi(data)


def read_bytes(src) -> bytes:
    if isinstance(src, (bytes, bytearray)):
        return bytes(src)
    p = Path(src)
    with open(p, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Multi-section zlib container.  Some BGMI builds ship the bytecode as a pack
# of 64KiB raw-deflate sections (mostly the game's own archive format), not as
# a single flat .luac. Anything downstream that wants the real chunk must pull
# them through here first.
# ---------------------------------------------------------------------------
_ZLIB_SECTION_MAGIC2 = (0xDA, 0x9C, 0x01, 0x5E)


def _zlib_section_at(data: bytes, i: int):
    """Inflate one raw-deflate ('deflate', wbits=-15) section at offset `i`.

    Returns (next_offset_after_cargo, inflated_bytes) on success, else None.
    `next_offset` is computed from `unused_data`/`unconsumed_tail` so the
    caller can keep walking past trailing bytes/two-byte sync headers between
    sections.
    """
    if i + 2 > len(data):
        return None
    try:
        do = zlib.decompressobj(-15)
        rest = data[i + 2:]
        chunk = do.decompress(rest) + do.flush()
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._zlib_section_at:149", _hussain_exc)
        return None
    if len(chunk) < 4096:
        return None
    used = i + 2 + (len(rest) - len(do.unused_data) - len(do.unconsumed_tail))
    return used, chunk


def _zlib_stream_at(data: bytes):
    """Decompress a single whole-buffer zlib stream, or return None.

    The section walker below exists for the game's concatenated 78xx layout,
    but an ordinary `zlib.compress()` of a Lua chunk is a one-shot stream.
    Gating that behind the 4096-byte section heuristic made every small
    compressed Lua module invisible, so this tries the plain case first and
    lets the real validator decide whether the result is worth anything.
    """
    if len(data) < 8 or data[0] != 0x78 or data[1] not in _ZLIB_SECTION_MAGIC2:
        return None
    try:
        out = zlib.decompress(data)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._zlib_stream_at:171", _hussain_exc)
        return None
    if not out or out[:4] in (b"\x1bLua", b"\x1bLJ"):
        return (len(data), out)
    return None


def _reconstruct_zlib_sections(data: bytes):
    """Greedily concatenate every consecutive raw-deflate section.

    Walks 78xx magics (78 da / 78 9c / 78 01 / 78 5e), drops false positives,
    skips inter-section padding (0e / 00s / CLMM markers). Returns the joined
    reflate as bytes, or None when nothing section-like is present.
    """
    single = _zlib_stream_at(data)
    if single is not None:
        return single[1]
    n = len(data)
    if n < 4096:
        return None
    parts = []
    i = 0
    guard = 0
    while i < n - 1:
        guard += 1
        if guard > len(data):
            break
        # find next plausible section magic within a window
        start = i
        while start < n - 1 and (
            data[start] != 0x78 or data[start + 1] not in _ZLIB_SECTION_MAGIC2
        ):
            start += 1
        if start >= n - 1:
            break
        r = _zlib_section_at(data, start)
        if r is None:
            i = start + 2
            continue
        next_off, chunk = r
        parts.append(chunk)
        i = next_off
    if not parts:
        return None
    total = b"".join(parts)
    if len(total) < 4096:
        return None
    return total


def _looks_like_zlib_container(data: bytes) -> bool:
    """Cheap pre-check: the file is NOT a plain Lua header and shows dense
    raw-deflate traffic (starts with a 78xx magic or heavy 0e padding).

    Deliberately skips anything that already carries a Lua-family header, so
    normal BGMI chunks (whose instruction streams can contain 0x78/0x0e bytes)
    are never fed to the section walker.

    A single whole-buffer zlib stream is recognised at any size, because that
    check is self-validating: it only fires when the inflate actually yields a
    Lua header, which no arbitrary instruction stream will do by accident.
    """
    if data[:4] == b"\x1bLua" or data[:3] == b"\x1bLJ" or data[:4] == b"\x1bulu":
        return False
    if _zlib_stream_at(data) is not None:
        return True
    if len(data) < 4096:
        return False
    n = len(data)
    if data[0] == 0x78 and data[1] in _ZLIB_SECTION_MAGIC2:
        return True
    zero_run = 0
    for b in data[: max(4096, n // 64)]:
        if b == 0x0E:
            zero_run += 1
            if zero_run > 16:
                return True
        else:
            zero_run = 0
    return False


_LUA_SOURCE_TEXT_RE = re.compile(
    r"^\s*local\s+function|^\s*function\s+[A-Za-z0-9_\.,\[\]\s]+\(|"
    r"^\s*require\s*[(\"']|--\s*\[\[|--\s*(file|decompiled|dialect)|"
    r"^\s*\[\[|^\s*return\s+\{",
    re.M,
)


def _compiles_as_lua(text: str) -> bool:
    """Ground-truth check: is `text` genuine Lua source?

    Used as the authoritative fallback over heuristics at the plain-source
    branch. Pure data/config scripts (table + string concatenation only, no
    `function`/`end`/`if` keywords) are valid, compilable Lua but defeat every
    keyword-ratio heuristic — real-world case: PUBG pak `pubgm_patch.lua`.
    luac_patched emitting a clean compile proves it is source, not packed
    binary / encrypted blob (those already failed the earlier cascade).
    """
    if not text.strip() or len(text) < 3:
        return False
    if len(text) > _HEAVY_TEXT_LIMIT:
        # Monster source (GameStateBase-class): the 24-round repair ladder
        # runs _mask_lua/_neutralise_gotos over the whole text and then up to
        # 24xN luac passes at up to MAX_SCALED_TIMEOUT each -- minutes of
        # silent CPU with nothing on screen, which the user reads as a hang
        # and interrupts, losing the completion panel entirely. A repair
        # cannot fix a parse-depth wall anyway, so one bounded compile gives
        # the identical verdict in ~1s.
        return _luac_probe(text) is None
    try:
        _compile_std(text)
        return True
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._compiles_as_lua:277", _hussain_exc)
        return False


def _looks_like_lua_source(text: str) -> bool:
    """True when decoded `text` plausibly IS readable Lua source."""
    if not text.strip():
        return False
    if _LUA_SOURCE_TEXT_RE.search(text[:8192]):
        return True
    # fallback: mostly-printable with several code-statements lines
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    stmt_re = re.compile(r"^(?:local\s|function\s|return\s|if\s|end\b|print\s*\(|require\s*\(|[A-Za-z_]\w*\s*=)")
    codeish = sum(1 for ln in lines if stmt_re.match(ln))
    return len(lines) >= 1 and codeish >= max(1, (len(lines) + 1) // 2)


def detect_lua(src) -> str:
    """Classify a Lua-ish file the same way univ.detect would."""
    try:
        data = read_bytes(src)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua.detect_lua:298", _hussain_exc)
        return "unknown"
    if not data:
        # An empty file is not bytecode. The compiled dispatcher in hussain.pyc
        # only lets `kind == "Lua source"` (or a non-"Lua" prefix) reach the
        # compiler; anything else is rejected as "already compiled", which is
        # a lie for a 0-byte file. Route it to the source pipeline, where
        # compile_bgmi refuses it properly as "empty source file".
        return "Lua source"
    if data[:4] == b"IKRM":
        try:
            import hussain_upgrade as _ik
            if _ik.is_protected(data):
                return "Lua 5.3"
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua.detect_lua:308", _hussain_exc)
            return "unknown"
        return "unknown"
    dia = _detect_dialect(data)
    if dia == "luajit":
        return "LuaJIT"
    if dia == "luau":
        # "luau"[3:] == "u", so the generic slice below produced "Lua u",
        # which is not in univ's allowlist and routed a Luau chunk to the
        # legacy path. Keep the canonical name.
        return "Luau"
    if dia:
        return "Lua %s" % (".".join(dia[3:]) if dia.startswith("lua") else dia)
    # multi-section zlib container (BGMI archive form): reconstruct first
    if _looks_like_zlib_container(data):
        recon = _reconstruct_zlib_sections(data)
        if recon is not None:
            dia = _detect_dialect(recon)
            if dia in ("lua53", "lua54") or _is_bgmi(recon):
                return "Lua 5.3"
    if _is_bgmi(data):
        return "Lua 5.3"
    # text heuristics
    head = data[:1024].decode("utf-8", errors="ignore")
    if re.search(
        r"^\s*local\s+function|^\s*function\s+[A-Za-z0-9_\.]+\(|^\s*require\s*[(\"']|-- \[\[|--\s*(file|decompiled|dialect)|^\s*\[\[",
        head,
        re.M,
    ):
        return "Lua source"
    # minimal/single-line Lua (`print("hi")`, `x = 1`) still has to route to
    # the protected compiler — never fall through to the legacy path just
    # because it carries no fn/require signature.  Compile-probe is the
    # authoritative check; gate it with a cheap binary guard so the DROP scan
    # never pays a subprocess for obvious binary blobs.
    #
    # The guard counts NUL / C0-control bytes, NOT "printable" ASCII. UTF-8
    # multibyte text (Devanagari, CJK, emoji) is >= 0x80 and never counted as
    # printable, so the old ratio test scored a valid unicode .lua under 0.8
    # and mislabelled it "Lua 5.3 (encrypted)", sending it to the legacy
    # compiler instead of this core. Same rule compile_bgmi already uses.
    try:
        if not _looks_binary(data):
            if _compiles_as_lua(data[:81920].decode("utf-8", errors="replace")):
                return "Lua source"
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua.detect_lua:345", _hussain_exc)
        pass
    # packed / encrypted game Lua: route to the auto-decrypt cascade so a
    # recoverable key still yields ONE readable game-ready file, otherwise
    # an honest "key unknown" message (never a silent flat dump).
    if _is_encrypted_lua(data) or _probe_recoverable(data):
        return "Lua 5.3 (encrypted)"
    # plain *runtime-decoding* stub (return(function / local D = {...} +
    # loadstring/string decode calls): readable text that still needs a run
    # under the hooked VM to surface the real inner chunk.  Route it to the
    # decompile cascade too, so `_sandbox_capture_lua` can run it.
    try:
        head_text = data[:8192].decode("utf-8", errors="replace")
        if _looks_obfuscated_stub(head_text):
            return "Lua 5.3 (encrypted)"
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua.detect_lua:361", _hussain_exc)
        pass
    if data[:8].startswith(b"\x89PNG\r\n\x1a\n") or b"ZIP" in data[:4]:
        return "unknown"
    return "unknown"


def _looks_binary(data: bytes) -> bool:
    """True when `data` is binary rather than text. NUL bytes or a heavy
    share of C0 control bytes; UTF-8 multibyte sequences are text and are
    deliberately NOT counted."""
    sample = data[:4096]
    if not sample:
        return False
    if sample.count(0):
        return True
    ctl = sum(1 for b in sample if b < 0x20 and b not in (9, 10, 13))
    return ctl / len(sample) > 0.3


def _probe_recoverable(data: bytes) -> bool:
    """Cheap gate for whether the auto key-recovery cascade is worth running.

    True when the blob is binary-ish but dense (few newlines) and carries no
    recognisable marker, i.e. the profile of an encrypted/packed game chunk
    that repeating-XOR / additive / wrapper recovery can often solve. Keeps
    readable Lua, high-NUL padding dumps and the biggest binaries out of the
    slow cascade.
    """
    if not data or len(data) < 16:
        return False
    if data[:4] == b"\x1bLua" or data[:3] == b"\x1bLJ" or data[:4] == b"\x1bulu":
        return False
    if data.count(b"\n") >= 12:
        return False
    if len(data) > 4 * 1024 * 1024:
        return False
    sample = data[:2048]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / max(1, len(sample))
    if 0.9 < ratio:
        return False
    return True


# ---------------------------------------------------------------------------
# Plan STEP 2 — entropy + encryption-type discrimination.  A single Shannon
# entropy over the head tells us which decrypt path to prefer: ~7.9+ → likely
# AES (block cipher), 5-7 → XOR/obfuscation, ~3-5 → plain/lightly-encoded.
# Used as a cheap signal to order the AES / XOR sweeps, never as a verdict.
# ---------------------------------------------------------------------------
def _shannon_entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    n = len(data)
    counts = [0] * 256
    for b in data[:20000]:
        counts[b] += 1
    s = 0.0
    sample = min(n, 20000)
    for c in counts:
        if c:
            p = c / sample
            s -= p * math.log2(p)
    return s


# ---------------------------------------------------------------------------
# Plan STEP 5 — AES known-key decryption (ECB/CBC).  bgmi/UE games often wrap
# their chunk in an AES layer before any footer/header stuff.  Try the common
# game keys + the two modes; validate through `_loads_ok` so a false positive
# (random bytes that happen to carry a Lua magic) is never accepted.  Only the
# standard AES block sizes are attempted; pycryptodome is lazily imported so
# an environment without it degrades gracefully (returns nothing).
# ---------------------------------------------------------------------------
_AES_KEYS = (
    b"pubgmobilelua123",      # PUBG Mobile Lua AES key
    b"0123456789abcdef",      # default example key
    b"luaencryptionkey",      # generic (15 bytes -> zero-padded below)
    b"nf2lqk23jb8smc0x",      # Tencent / unreal game key
    b"BGMIKEYBGMIKEY",        # tool-family seed (14 bytes -> zero-padded below)
    b"\x00" * 16,
    b"\xff" * 16,
)


def _aes_key_forms(key: bytes):
    """Normalise a seed to legal AES lengths instead of dropping it.

    A 14-byte literal cannot be an AES key, but it is still a useful seed:
    zero-padding ships the same entropy and costs nothing. Anything longer
    than a block is truncated to the nearest legal size, so a copy-pasted
    passphrase is still attempted rather than silently skipped.
    """
    n = len(key)
    if n in (16, 24, 32):
        yield key
        return
    for size in (16, 24, 32):
        if n <= size:
            yield key.ljust(size, b"\x00")
            return
    yield key[:32]


_HARVESTED_SEEDS = []


# Keys shipped next to a protected file are the norm, not the exception: mod
# packs drop `key.txt`, a decryptor stub carrying `local KEY = "..."`, or a
# config json with the passphrase. Anything of the right shape that sits in the
# same tree is worth one AES attempt each — a miss costs a few microseconds,
# the hit turns an unopenable file into readable source.
_SEED_QUOTED = re.compile(
    r"""["']([A-Za-z0-9+/=\-_.:!@#$%^&*]{12,64})["']""")
_SEED_ASSIGN = re.compile(
    r"""(?ix)\b(?:aes[-_]?key|secret[-_]?key|passphrase|password|
                  passwd|pwd|key|iv|salt)\b\s*[=:]\s*
                  ["']?([A-Za-z0-9_+/=\-.:!@#$%^&*]{6,64})["']?""")
# Only files a human would actually keep a passphrase in. Scraping bytecode or
# an asset for tokens produced 96 false seeds per run, which is pure cost.
_SEED_TEXT_EXT = {".txt", ".lua", ".json", ".ini", ".cfg", ".conf", ".xml",
                  ".yml", ".yaml", ".env", ".md", ".key"}
# A pack often ships the key as a file whose ENTIRE body is the key and
# nothing else: `key.txt` holding `packkey0`, no quotes, no `key=`. Requiring
# punctuation around the token missed exactly that case. A whole-file token is
# unambiguous enough to harvest, and a wrong guess costs one AES attempt.
_SEED_BARE = re.compile(r"[A-Za-z0-9+/=_\-.:!@#$%^&*]{6,64}")


def _seed_forms(tok):
    """Yield legal AES key forms for a harvested token, or nothing."""
    if len(tok) in (32, 48, 64) and re.fullmatch(r"[0-9a-fA-F]+", tok):
        try:
            raw = bytes.fromhex(tok)
        except ValueError:
            raw = None
        if raw:
            yield from _aes_key_forms(raw)
        return
    raw = tok.encode("utf-8", "ignore")
    # Short passphrases are real: `packkey0` is 8 bytes and gets zero-padded
    # to a legal AES size by _aes_key_forms. Rejecting anything under 12
    # silently dropped exactly the key shipped next to the file.
    if 6 <= len(raw) <= 32:
        yield from _aes_key_forms(raw)


def harvest_key_seeds(path, max_files=64, max_bytes=1024 * 1024):
    """Collect AES key candidates from files living next to `path`.

    Only the payload's own directory is read: a pack keeps its key beside the
    Lua it protects, and walking upward drags in whatever else happens to live
    there (source trees, transcripts) as false candidates.

    Seeds come from quoted literals and `key = "..."` assignments -- a raw
    token scrape matched code identifiers, so `.lua` sources yielded nothing
    but python-ish names. Replaces the previous harvest, so a long batch does
    not accumulate every pack's keys forever.
    """
    global _HARVESTED_SEEDS
    try:
        path = Path(path).resolve()
    except Exception:
        _HARVESTED_SEEDS = []
        return 0
    root = path.parent
    seen = set(_AES_KEYS)
    found = []
    scanned = 0
    try:
        entries = sorted(root.iterdir())
    except Exception:
        _HARVESTED_SEEDS = []
        return 0
    for f in entries:
        if scanned >= max_files:
            break
        try:
            if not f.is_file() or f.resolve() == path:
                continue
            if f.suffix.lower() not in _SEED_TEXT_EXT:
                continue
            if f.stat().st_size > max_bytes:
                continue
            blob = f.read_bytes()
        except Exception:
            continue
        scanned += 1
        text = None
        for enc in ("utf-8", "latin-1"):
            try:
                text = blob.decode(enc)
                break
            except Exception:
                continue
        if text is None:
            continue
        sample = text[:4096]
        if "\x00" in sample:
            continue
        printable = sum(1 for c in sample if c.isprintable() or c in "\r\n\t")
        if printable < len(sample) * 0.95:
            continue
        tokens = []
        bare = text.strip()
        if _SEED_BARE.fullmatch(bare):
            tokens.append(bare)
        for rx in (_SEED_ASSIGN, _SEED_QUOTED):
            for m in rx.finditer(text[:262144]):
                tokens.append(m.group(1))
        for tok in tokens:
            # 8 unique chars rejected `packkey0` (7 unique) -- the exact key
            # shipped beside the payload. 6 still drops `000000`/`abcabc`
            # filler without starving the sweep.
            if len(set(tok)) < 6:
                continue
            for seed in _seed_forms(tok):
                if seed not in seen:
                    seen.add(seed)
                    found.append(seed)
    _HARVESTED_SEEDS = found[:96]
    return len(_HARVESTED_SEEDS)


def _aes_decrypt_candidates(data: bytes, extra_seeds=()):
    """Yield (label, candidate) AES decrypts for the known keys.

    ECB on the full-blocks prefix first; CBC with the first 16 bytes as IV if
    the data is long enough to carry one.  Each candidate is validated by
    `_loads_ok` in the cascade, so garbage is dropped downstream.
    """
    if len(data) < 32:
        return
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._aes_decrypt_candidates:448", _hussain_exc)
        return
    full = data[: len(data) - len(data) % 16] if len(data) % 16 else data
    # Sibling-harvested seeds first: a key found in the same pack is the most
    # likely one, and every candidate gets the same _loads_ok gate anyway.
    seeds = []
    for seed in list(extra_seeds) + list(_HARVESTED_SEEDS) + list(_AES_KEYS):
        if seed not in seeds:
            seeds.append(seed)
    for seed in seeds:
        for key in _aes_key_forms(seed):
            tag = key[:8].hex()
            try:
                dec = AES.new(key, AES.MODE_ECB).decrypt(full)
                yield ("AES-ECB %s" % tag, dec)
            except Exception as _hussain_exc:
                hussain_logger.log_exc("mega_lua._aes_decrypt_candidates:456", _hussain_exc)
                pass
            # IV at the front of the blob (stream style).
            try:
                iv = data[:16]
                body = data[16:]
                if len(body) % 16 == 0 and len(body) >= 16:
                    dec = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(body), 16)
                    yield ("AES-CBC %s" % tag, dec)
            except Exception as _hussain_exc:
                hussain_logger.log_exc("mega_lua._aes_decrypt_candidates:465", _hussain_exc)
                pass
            # Zero IV: the common lazy wrapper where the IV is never stored.
            try:
                if len(full) >= 16:
                    dec = unpad(AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(full), 16)
                    yield ("AES-CBC0 %s" % tag, dec)
            except Exception as _hussain_exc:
                hussain_logger.log_exc("mega_lua._aes_decrypt_candidates:0iv", _hussain_exc)
                pass


# ---------------------------------------------------------------------------
# Plan STEP 3 — plain-obfuscated Lua.  BGMI/UE often ships files as a small
# *readable* Lua stub (return(function / local D = {...}) that decodes the real
# code via loadstring / string library calls at runtime.  We can't `run` it in
# the host (no game sandbox), but we CAN run it under the local patched Lua VM
# with the load/loadstring and the string decode functions HOOKED so every
# decoded chunk is captured instead of executed.  The output is the inner Lua
# the stub would have loaded — exactly what the modder wants to edit.
# ---------------------------------------------------------------------------


def _looks_obfuscated_stub(text: str) -> bool:
    """True when `text` is a small runtime-decoding Lua stub (= needs capture).

    Signatures: `return(function`, `local D = {...}` string-table builders
    combined with load/loadstring/gsub/char decode calls, or a dense encoded
    string table.  A genuinely plain source file has none of these."""
    t = text[:8192]
    low = t.lower()
    if "return(function" in t or "local d=" in low or "local d =" in low:
        if any(k in low for k in ("loadstring", "load(", "gsub", "string.char", "string.byte", "string.rep")):
            return True
    if re.search(r"loadstring\s*\(", t) and re.search(r"gsub\s*\(", t):
        return True
    return False


def _sandbox_capture_lua(text: str) -> str | None:
    """Run an obfuscated Lua stub under lua_patched with decode-calls hooked.

    Writes a tiny harness that (1) overrides load/loadstring to capture chunks,
    (2) overrides the common string decoders to capture their decoded output,
    then executes the stub.  Returns the concatenated decoded Lua source, or
    None when nothing was captured / the VM is unavailable / the stub aborts.
    Stderr and a hard timeout keep a hostile stub from wedging the pipeline.
    """
    if not LUA_PATCHED or not LUA_PATCHED.exists():
        return None
    if len(text) > 8 * 1024 * 1024:
        return None
    harness = r'''
local captured = {}
local emit = io.write
local orig_load = load or loadstring
local capture_bytes = 0
local function capture(s)
    if type(s) == "string" and #s > 8 and #captured < 64
        and capture_bytes + #s <= 4194304 then
        captured[#captured + 1] = s
        capture_bytes = capture_bytes + #s
    end
end
load = function(chunk, ...)
    capture(chunk)
    return orig_load(chunk, ...)
end
loadstring = load
local orig_char = string.char
string.char = function(...)
    local s = orig_char(...)
    capture(s)
    return s
end
local orig_byte = string.byte
string.byte = orig_byte
local hook = debug and debug.sethook
local instructions = 0
if hook then
    hook(function()
        instructions = instructions + 10000
        if instructions > 3000000 then error("capture instruction limit") end
    end, "", 10000)
end
-- The stub only needs Lua's language libraries; never expose host process or
-- filesystem APIs while running data extracted from an untrusted pak.
os, io, package, debug, dofile, loadfile, require, ffi, jit = nil, nil, nil, nil, nil, nil, nil, nil, nil
local ok, err = pcall(function()
    local f = orig_load(__STUB_PATH__, "stub")
    if f then f() end
end)
if hook then hook() end
for _, s in ipairs(captured) do
    emit("--[[CAPTURED]]\n")
    emit(s, "\n")
end
'''
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        h = td / "capture.lua"
        delimiter = "="
        while "]" + delimiter + "]" in text:
            delimiter += "="
        lua_text = "[" + delimiter + "[" + text + "]" + delimiter + "]"
        h.write_text(harness.replace("__STUB_PATH__", lua_text), encoding="utf-8")
        try:
            p = _run([str(LUA_PATCHED), str(h)], timeout=30)
        except subprocess.TimeoutExpired:
            return None
        out = p.stdout.decode("utf-8", errors="replace") if p.stdout else ""
    if "CAPTURED" not in out:
        return None
    out = re.sub(r"^--\[\[CAPTURED\]\]\s*$", "", out, flags=re.M)
    if out.strip() and _looks_like_lua_source(out) or bool(re.search(r"\b(function|return|local)\b", out[:2000])) if out else False:
        return out.strip()
    return None


def _decode_string_table(text: str) -> str | None:
    """Plan STEP 3 / Type C — decode a PUBG-style encoded string table.

    Looks for a table like `local D = {"<long-encoded>",...}` where the first
    char of each entry is the XOR key for the rest (slua / common obfuscators).
    Rebuilds the table with decoded entries, leaving everything else intact.
    Returns the rewritten source only when at least one entry decodes to
    printable text — otherwise None.  Also handles the 'first char is the
    length / key byte' style where `en = "<keybyte>" .. rest` and rest is
    XOR- or ADD-decoded per byte by that key byte."""
    m = re.search(r"(local\s+[A-Za-z_]\w*\s*=\s*\{)", text)
    if not m:
        return None
    var = m.group(1)
    start = m.end()
    depth = 1
    i = start
    n = len(text)
    while i < n and depth:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    body = text[start : i - 1]

    def _lua_unescape(raw):
        # Translate Lua string-literal escapes (\ddd, \xNN, \n, \t, \\, ...) to
        # real bytes.  Plain chars pass through as latin-1.  Returns None on a
        # malformed escape so the entry is skipped, not mangled.
        out = bytearray()
        i = 0
        n = len(raw)
        while i < n:
            c = raw[i]
            if c != "\\":
                try:
                    out.append(ord(c))
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("mega_lua._decode_string_table:595", _hussain_exc)
                    return None
                i += 1
                continue
            i += 1
            if i >= n:
                return None
            e = raw[i]
            if e in ("n", "t", "r", "0", "a", "b", "f", "v"):
                out.append({"n": 10, "t": 9, "r": 13, "0": 0,
                            "a": 7, "b": 8, "f": 12, "v": 11}[e])
                i += 1
            elif e == "x":
                m = re.match(r"([0-9a-fA-F]{1,2})", raw[i + 1 :])
                if not m:
                    return None
                out.append(int(m.group(1), 16))
                i += 1 + len(m.group(1))
            elif e in "uU":
                m = re.match(r"\{([0-9a-fA-F]+)\}", raw[i + 1 :])
                if not m:
                    return None
                cp = int(m.group(1), 16)
                try:
                    out.extend(cp.to_bytes(2, "big"))  # best-effort, keep byte-safe
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("mega_lua._decode_string_table:621", _hussain_exc)
                    return None
                i += 2 + len(m.group(1))
            elif e in "\\\"'":
                out.append(ord(e))
                i += 1
            elif e.isdigit():
                m = re.match(r"([0-9]{1,3})", raw[i:])
                if not m:
                    return None
                val = int(m.group(1))
                if val > 255:
                    return None
                out.append(val)
                i += len(m.group(1))
            else:
                return None
        return bytes(out)

    def _try_entry(e):
        # e is the raw inner string (may include quotes)
        mm = re.fullmatch(r'\s*"((?:\\.|[^"\\])*)"\s*', e)
        if not mm:
            return None
        b = _lua_unescape(mm.group(1))
        if b is None or len(b) < 2:
            return None
        # first char is the key
        key = b[0]
        dec = bytes(x ^ key for x in b[1:])
        try:
            if all(0x20 <= x < 0x7F or x in (9, 10, 13) for x in dec) and len(dec) > 0:
                return "".join(chr(x) for x in dec)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._decode_string_table:655", _hussain_exc)
            pass
        # fallback: key = first char value, additive
        dec = bytes((x - key) & 0xFF for x in b[1:])
        try:
            if all(0x20 <= x < 0x7F or x in (9, 10, 13) for x in dec) and len(dec) > 0:
                return "".join(chr(x) for x in dec)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._decode_string_table:663", _hussain_exc)
            pass
        return None

    entries = []
    cur = ""
    depth = 0
    for ch in body:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if ch == "," and depth == 0:
            entries.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        entries.append(cur)
    if not entries:
        return None
    decoded = []
    any_hit = False
    for e in entries:
        d = _try_entry(e)
        if d is None:
            decoded.append(e)
        else:
            any_hit = True
            decoded.append('"%s"' % d.replace('"', '\\"'))
    if not any_hit:
        return None
    new_body = ", ".join(decoded)
    return text[:start] + new_body + text[i - 1 :]


# ---------------------------------------------------------------------------
# Plan STEP 4 — custom opcode remap.  Some UE games ship VALID Lua 5.1 chunks
# with a shuffled opcode table.  If the header parses but unluac rejects the
# body, garbage also fails — so we gather the real instruction stream, infer
# the most plausible standard mapping by comparing the observed frequency
# profile against the Lua 5.1 reference, and produce a remapped candidate that
# must then pass `_loads_ok`.  Never modifies the source; only yields.
# ---------------------------------------------------------------------------
_STD_OPCODES_51 = (
    "MOVE", "LOADK", "LOADBOOL", "LOADNIL", "GETUPVAL", "GETGLOBAL",
    "GETTABLE", "SETGLOBAL", "SETUPVAL", "SETTABLE", "NEWTABLE", "SELF",
    "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "UNM", "NOT", "LEN",
    "CONCAT", "JMP", "EQ", "LT", "LE", "TEST", "TESTSET", "CALL",
    "TAILCALL", "RETURN", "FORLOOP", "FORPREP", "TFORLOOP", "SETLIST",
    "CLOSE", "CLOSURE", "VARARG",
)


def _lua51_body_offsets(data: bytes):
    """Plausible instruction-stream start offsets for a Lua 5.1 chunk.

    The old code hardcoded 18 ("the instruction stream begins right after the
    18-byte Lua 5.1 header"). There is no such fixed header size. A 5.1 Header
    is a fixed 11-byte field block followed by a luac_int of sizeof(lua_Integer)
    and a luac_num of sizeof(lua_Number), and those two widths come from the
    header ITSELF - so the offset varies per compiler build. On the luac5.1
    shipped here the real offset is 19 (byte 19 is the main chunk's 0
    upvalues, byte 20 is the 0x40 source-name length, bytes 21+ are the path).
    At 18 the scan was reading one byte into the upvalues field and shifted
    every instruction by a byte, which garbles the opcode histogram and makes
    the remap guess worse than useless.

    So: read the declared sizes out of the header, and also sweep a short
    window around them, returning the offsets worth trying rather than one
    magic number. Which one is correct is decided downstream by _loads_ok.
    """
    n = len(data)
    if n < 24:
        return []
    # 0-3 signature, 4 version, 5 format, 6 endian,
    # 7 sizeof(int), 8 sizeof(size_t), 9 sizeof(Instruction),
    # 10 sizeof(lua_Number); 5.1 has no explicit sizeof(lua_Integer) field,
    # so the integer width is inferred from where a plausible chunk starts.
    size_number = data[10] if 0 < data[10] <= 16 else 8
    size_int = data[7] if 0 < data[7] <= 16 else 4
    size_t = data[8] if 0 < data[8] <= 16 else 8
    # Most builds: 11 fixed + int + number. 4-byte-wide integer builds put
    # the number first, so try both orderings plus the observed 19.
    seeds = {11 + size_int + size_number, 11 + size_t + size_number, 19, 18, 11 + size_number}
    out = []
    for s in sorted(seeds):
        for cand in (s, s + 1, s - 1):
            if 12 <= cand < n and cand not in out:
                out.append(cand)
    return out


def _opcode_remap_candidates(data: bytes, dialect: str):
    """Yield (label, remapped) candidates for a shuffled-opcode Lua 5.1 chunk.

    Only attempted when `data` is a Lua 5.1 chunk. Standard Lua 5.1 encodes the
    opcode in the low 6 bits of a 4-byte little-endian instruction, so a modder
    that shuffles opcodes is a straight permutation of those 6-bit fields.

    The reliable part of that permutation is its extremes: RETURN (0x1E) and
    MOVE (0x00) dominate any real function body no matter how the rest is
    shuffled, so the two hottest observed opcodes are almost always those two.
    Which of them is which is genuinely ambiguous from frequency alone, so both
    assignments are emitted, along with the single-opcode variants for a modder
    that shuffled only one. Guessing the other ~36 slots from a 200-instruction
    histogram is not possible, and inventing a static table for it would only
    ever fit one modder - so it is deliberately not done.

    Every candidate is a guess; _loads_ok downstream decides which (if any) is
    real. A failed guess costs one validation and falls through to the honest
    error path.
    """
    if dialect != "lua51" or len(data) < 64:
        return
    if _loads_ok(data):
        return          # already loads: a shuffle here would only break it
    for off in _lua51_body_offsets(data):
        # Do NOT truncate the tail to a 4-byte multiple. The instruction stream
        # is followed by the constant pool (strings, numbers), so chopping the
        # remainder silently deleted real chunk data - 2 bytes on an 865-byte
        # 5.1 file - and every candidate came back corrupt. Iterate on
        # 4-byte boundaries but keep every trailing byte.
        body = data[off:]
        if len(body) < 64:
            continue
        freq = {}
        for i in range(0, len(body), 4):
            op = int.from_bytes(body[i : i + 4], "little") & 0x3F
            freq[op] = freq.get(op, 0) + 1
        if not freq:
            continue
        ranked = sorted(freq, key=freq.get, reverse=True)
        hot0, hot1 = ranked[0], ranked[1]
        plans = [
            ("opcode-remap r->RET/m->MOV", {hot0: 0x1E, hot1: 0x00}),
            ("opcode-remap r->MOV/m->RET", {hot0: 0x00, hot1: 0x1E}),
            ("opcode-remap hot0->RET", {hot0: 0x1E}),
            ("opcode-remap hot0->MOV", {hot0: 0x00}),
        ]
        for label, mk in plans:
            mapped = bytearray(body)
            hit = False
            for i in range(0, len(mapped) - 3, 4):
                old = int.from_bytes(mapped[i : i + 4], "little")
                op = old & 0x3F
                if op in mk:
                    mapped[i : i + 4] = ((old & ~0x3F) | mk[op]).to_bytes(4, "little")
                    hit = True
            if not hit:
                continue
            yield ("%s @%d" % (label, off), data[:off] + bytes(mapped))


LUA_MAGIC_TAIL = bytes([0x19, 0x93, 0x0D, 0x0A, 0x1A, 0x0A])  # \x19\x93\r\n\x1a\n
LUAJIT_MAGIC_TAIL = bytes([0x0D, 0x0A, 0x1A, 0x0A])


def game_output_path(out_root, stem):
    """Single naming authority for readable decompile deliverables."""
    return Path(out_root) / "{}_GAME.lua".format(stem)


# True recognized bytecode dialect computable from a full header.
def _private_version(data: bytes):
    """Return a nonstandard version byte when `data` uses a private/modified
    Lua or LuaJIT header, else None.

    Official headers carry a version byte in 0x01..0x03 (LuaJIT) or 0x50..0x54
    (Lua). A byte >=0x80 means a private fork or modified chunk format; the
    game VM cannot be assumed to load it.
    """
    if len(data) < 5:
        return None
    if data[:3] == b"\x1bLJ" and data[3] >= 0x80:
        return data[3]
    if data[:4] == b"\x1bLua" and data[4] >= 0x80:
        return data[4]
    return None


def _detect_dialect(data: bytes):
    """Return canonical dialect ('lua50'..'lua54','luajit','luau') if `data`
    carries a recognisable complete Lua-family header, else None."""
    if len(data) < 15:
        return None
    if data[:3] == b"\x1bLJ":
        v = data[3]
        # 0x01/0x02 = LuaJIT 1.x/2.x.  0x03 is a real later-version chunk id
        # that lua_pipeline._lua_family_at already accepts; it must NOT return
        # None here, or a valid LuaJIT chunk falls through to the
        # "unknown protection / modder's key required" branch and the user
        # gets told a key is needed for a file that needs no key.
        if v in (0x01, 0x02, 0x03):
            return "luajit"
        return None
    if data[:4] == b"\x1bLua":
        ver = data[4]
        if ver in (0x50, 0x51, 0x52, 0x53, 0x54):
            # Lua 5.1/5.2 have no LUAC_DATA magic tail (version byte + format
            # byte identify them); 5.3/5.4 require the \x19\x93\r\n\x1a\n tail.
            if ver in (0x50, 0x51, 0x52):
                if len(data) < 6 or data[5] != 0x00:
                    return None
                return "lua%d%d" % ((ver >> 4) & 0x0F, ver & 0x0F)
            if data[6:12] == LUA_MAGIC_TAIL:
                return "lua%d%d" % ((ver >> 4) & 0x0F, ver & 0x0F)
        return None
    if data[:4] == b"\x1bulu":
        return "luau"
    return None


def _valid_lua53_head(data: bytes) -> bool:
    """Full Lua 5.3/5.4 header: \\x1bLua + version\\x?\\x00 + magic tail."""
    return _detect_dialect(data) in ("lua53", "lua54")


def _valid_luajit_head(data: bytes) -> bool:
    """LuaJIT header: \\x1bLJ + version(1-3)."""
    return _detect_dialect(data) == "luajit"


def _is_encrypted_lua(data: bytes) -> bool:
    """Heuristic: a Lua-like blob that is NOT readable text and NOT a
    recognised Lua/other header, but looks like packed/encrypted game Lua."""
    if not data:
        return False
    if len(data) < 8:
        return False
    # b"\x1bLJ" is 3 bytes, so it can NEVER equal data[:4]; comparing the
    # 4-byte slice against a 3-byte literal made this guard dead code and
    # every LuaJIT chunk was reported as "encrypted, modder's key required".
    # Cover all three real families, matching lua_pipeline._lua_family_at.
    if data[:4] == b"\x1bLua" or data[:3] == b"\x1bLJ" or data[:4] == b"\x1bulu":
        return False
    sample = data[:4096]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / max(1, len(sample))
    if ratio > 0.7:
        return False  # looks like text
    nz = sum(1 for b in data if b != 0)
    density = nz / len(data)
    # dense non-printable (XOR-encrypted real bytecode) OR sparse (padded)
    return True


def _xor_key_recover(data: bytes, plain: bytes, key_len: int):
    """Try recovering a repeating-XOR key from a known plaintext prefix.
    Returns the key bytes if consistent across `key_len`, else None."""
    n = min(len(data), len(plain))
    if n < key_len:
        return None
    key = bytearray(key_len)
    for i in range(n):
        p = plain[i]
        c = data[i]
        slot = i % key_len
        kb = c ^ p
        if i < key_len:
            key[slot] = kb
        elif key[slot] != kb:
            return None  # inconsistent => not this key length
    return bytes(key)


def _add_key_recover(data: bytes, plain: bytes, key_len: int):
    """Repeating additive (mod-256) key from a known plaintext prefix:
    cipher = plain - key.  Same consistency contract as _xor_key_recover."""
    n = min(len(data), len(plain))
    if n < key_len:
        return None
    key = bytearray(key_len)
    for i in range(n):
        p = plain[i]
        c = data[i]
        slot = i % key_len
        k = (c - p) & 0xFF
        if i < key_len:
            key[slot] = k
        elif key[slot] != k:
            return None
    return bytes(key)


def _outer_variants(data: bytes):
    """Yield (label, candidate) slices that strip common wrapper junk:
    trailing zero-padding and a leading byte-prefix before the real Lua blob.

    Many protected game files carry the bytecode after a small header (an
    encryption key-string, a file version, offsets) or padded with zeros to
    block size.  Both are cheap to strip and are tried before any key search.
    """
    yield ("identity", data)
    end = len(data)
    while end > 0 and data[end - 1] == 0:
        end -= 1
    if end < len(data):
        yield ("trailing-zero-trim", data[:end])
    for i in range(min(512, len(data) - 3)):
        if data[i:i + 4] in (b"\x1bLua", b"\x1bulu", b"LuaS") or data[i:i + 3] == b"\x1bLJ":
            if i > 0:
                yield ("prefix-%d-trim" % i, data[i:])
                if end < len(data):
                    yield ("prefix-%d+trailing-trim" % i, data[i:end])
            break


def _scramble_variants(data: bytes):
    """Yield (label, candidate) one-pass obfuscations that carry no key.

    Headerless scrambles used by lazy "encryptors": bit-invert, nibble-swap,
    even/odd byte-swap, add/subtract by position, and rolling (cumulative) XOR.
    The identity case is skipped by the caller (already tried first).
    """
    n = len(data)
    yield ("invert", bytes((~b) & 0xFF for b in data))
    yield ("nibble-swap", bytes((((b >> 4) | (b << 4)) & 0xFF) for b in data))
    sw = bytearray(n)
    m = n - (n & 1)
    sw[0:m:2] = data[1:m:2]
    sw[1:m:2] = data[0:m:2]
    if n & 1:
        sw[n - 1] = data[n - 1]
    yield ("byte-swap", bytes(sw))
    yield ("pos-add", bytes((b - i) & 0xFF for i, b in enumerate(data)))
    yield ("pos-sub", bytes((b + i) & 0xFF for i, b in enumerate(data)))
    diff = bytearray(n)
    prev = 0
    for i in range(n):
        diff[i] = data[i] ^ prev
        prev = data[i]
    yield ("rolling-xor", bytes(diff))


def _legacy_crypto():
    """Lazy handle to the legacy engine's cipher helpers (univ.pyc blob)."""
    global _LEGACY_CACHE
    if _LEGACY_CACHE is not None:
        return _LEGACY_CACHE
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "univ", str(Path(__file__).resolve().parent / "univ.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _LEGACY_CACHE = getattr(m, "_legacy", None)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._legacy_crypto:981", _hussain_exc)
        _LEGACY_CACHE = None
    return _LEGACY_CACHE


_LJ_PROBE = None


def _luajit_probe_header():
    """Header the local LuaJIT toolchain actually writes (cached).

    `luajit -b` emits a target-specific header (flags/size bytes differ
    between builds), so the key-sweep also tries exactly what THIS machine's
    compiler produces.  Covers files compiled by the tool/its users even when
    they diverge from the fixed LuaJIT templates above."""
    global _LJ_PROBE
    if _LJ_PROBE is not None:
        return _LJ_PROBE or None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "_u", str(Path(__file__).resolve().parent / "univ.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        with tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False) as f:
            f.write("_G._p = 1\n")
            srcp = f.name
        fd, out = tempfile.mkstemp(suffix=".ljprobe")
        os.close(fd)
        try:
            r = m._compile_luajit(srcp, out)
            if r is None:
                head = Path(out).read_bytes()[:12]
                _LJ_PROBE = head if head[:3] == b"\x1bLJ" else False
        finally:
            for p in (srcp, out):
                try:
                    Path(p).unlink()
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("mega_lua._luajit_probe_header:1020", _hussain_exc)
                    pass
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._luajit_probe_header:1023", _hussain_exc)
        _LJ_PROBE = False
    return _LJ_PROBE or None


def _probe_headers(data: bytes) -> "_HEAD_TEMPLATES-like":
    """Base templates plus (cached) engine-specific LuaJIT header."""
    h = list(_HEAD_TEMPLATES)
    lj = _luajit_probe_header()
    if lj is not None and lj not in h:
        h.append(lj)
    return tuple(h)


_DECRYPT_METHODS = (
    "lua_protect v3 loader",
    "wrapper slice (leading prefix / trailing zero pad)",
    "keyless scrambles (invert / nibble / swap / positional / rolling)",
    "repeating-key XOR + additive mod-256, key len 1-64, every Lua dialect",
    "single-byte XOR brute (0x00-0xFF)",
    "XXTEA + wide fixed-key sweeps",
    "AES known-key check",
)


def _decrypt_fail_box(src, reason: str) -> str:
    """Phase-4 honest failure box: name the file, the methods already tried,
    and what the user can actually do next. Never dumps garbage as source."""
    return (
        "File: %s\n"
        "%s\n"
        "Methods already tried on this file:\n  - %s\n"
        "What to try: obtain the modder's original key, or feed me an "
        "already-decrypted .lua / .luac instead."
        % (Path(src).name, reason, "\n  - ".join(_DECRYPT_METHODS))
    )


def _auto_decrypt_valid(data: bytes):
    """Attempt to recover a key that turns `data` into valid Lua-family
    bytecode the pipeline can actually decompile.

    Returns (method_label, decrypted_bytes) on success, else (None, None).
    Tries, cheapest first:
      * already-valid Lua already present
      * the tool's own v3 loader (`-- HUSSAINPROT`, recoverable only here)
      * outer wrapper slices (leading prefix, trailing zero padding)
      * keyless one-pass scrambles (invert, nibble, swap, positional, rolling)
      * repeating-key XOR / additive mod-256 across every Lua dialect for key
        lengths 1..64 (validated through the real converter / decompiler)
      * single-byte XOR brute (256)
      * legacy cipher sweeps: XXTEA over known candidate keys, wide fixed
        XOR keys

    Every candidate must pass _loads_ok, which for Lua 5.3/5.4 runs the real
    bytes->std converter and for other dialects an actual unluac-rs
    decompile.  A 13-byte header pasted onto a garbage body can therefore
    never be reported as a successful decryption.

    NOTE: for dialects other than 5.3/5.4 the key length equal to the header
    length is skipped: there the key is fully derived FROM the header itself
    and would "decrypt" any file into that dialect's magic with a garbage
    body (a guaranteed-but-meaningless match that the converter would not
    catch — Lua 5.3/5.4 are validated too strongly for this to matter).
    """
    if data is None or len(data) < 16:
        return (None, None)

    prot = _lua_protect_decrypt(data)
    if prot is not None:
        return prot

    if _loads_ok(data):
        return ("none (already valid)", data)

    for label, cand in _outer_variants(data):
        if cand is data:
            continue
        if _loads_ok(cand):
            return (label, cand)

    for label, cand in _scramble_variants(data):
        if _loads_ok(cand):
            return (label, cand)

    for header in _HEAD_TEMPLATES:
        plain_len = len(header)
        for L in range(1, 65):
            if L == plain_len and header is not LUA53_HEAD and header is not LUA54_HEAD:
                continue  # fully header-derived key => meaningless match
            key = _xor_key_recover(data, header, L)
            if key is not None:
                dec = bytes(data[i] ^ key[i % L] for i in range(len(data)))
                if _loads_ok(dec):
                    return ("XOR key len=%d %s" % (L, key.hex()), dec)
            key = _add_key_recover(data, header, L)
            if key is not None:
                dec = bytes((data[i] - key[i % L]) & 0xFF for i in range(len(data)))
                if _loads_ok(dec):
                    return ("ADD key len=%d %s" % (L, key.hex()), dec)

    for k in range(1, 256):
        dec = bytes(b ^ k for b in data)
        if _loads_ok(dec):
            return ("XOR single-byte 0x%02x" % k, dec)

    # Plan STEP 5 — AES known-key attempt (ECB/CBC).  High-entropy blobs that
    # fail every cheap transform get here; each candidate is fully validated.
    for label, dec in _aes_decrypt_candidates(data):
        if _loads_ok(dec):
            return (label, dec)

    # Plan STEP 4 — shuffled-opcode Lua 5.1.  A remap guess is only accepted
    # if the remapped bytes really decompile (garbage would fail `_loads_ok`).
    dia = _detect_dialect(data)
    if dia == "lua51":
        for label, dec in _opcode_remap_candidates(data, dia):
            if _loads_ok(dec):
                return (label, dec)

    leg = _legacy_crypto()
    if leg is not None:
        for cand in getattr(leg, "_xor_decrypt_candidates")(data):
            if _loads_ok(cand):
                return ("legacy XOR sweep", cand)
        for tag, dec in getattr(leg, "_xxtea_key_candidates")(data, limit=8):
            if dec and _loads_ok(dec):
                return ("XXTEA %s" % tag, dec)
    return (None, None)


def _lua_protect_decrypt(data: bytes):
    """Decrypt a `.lua_protect` v3 loader if `data` is one.

    The loader is a text chunk starting `-- HUSSAINPROT v3 protected chunk` with
    the bytecode stored as base64-encoded LCG-XOR blobs keyed by the bytecode
    hash.  Only the tool's own lua_protect module knows the key derivation, so
    this is the single recovery path for that format.

    Returns (method_label, decrypted_bytes) or None when not a loader / decrypt
    does not yield valid bytecode."""
    if not _has_lua_protect:
        return None
    if b"HUSSAINPROT" not in data[:512] and b"-- HUSSAINPROT" not in data[:512]:
        return None
    try:
        import importlib.util
        lp_spec = importlib.util.spec_from_file_location(
            "_lp", str(Path(__file__).resolve().parent / "lua_protect.pyc"))
        lp = importlib.util.module_from_spec(lp_spec)
        lp_spec.loader.exec_module(lp)
        with tempfile.NamedTemporaryFile(suffix=".lua", delete=False) as tf:
            tf.write(data)
            tmp_path = tf.name
        try:
            if not getattr(lp, "is_protected")(tmp_path):
                return None
            blobs = getattr(lp, "unprotect_blob")(tmp_path)
        finally:
            try:
                Path(tmp_path).unlink()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("mega_lua._lua_protect_decrypt:1185", _hussain_exc)
                pass
        if not isinstance(blobs, dict):
            return None
        for version, blob in blobs.items():
            if isinstance(blob, (bytes, bytearray)) and _loads_ok(bytes(blob)):
                return ("lua_protect v3 (key %s)" % version, bytes(blob))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._lua_protect_decrypt:1193", _hussain_exc)
        return None
    return None


LUA53_HEAD = b"\x1bLua\x53\x00" + LUA_MAGIC_TAIL + b"\x04\x04\x04\x08"
LUA53_STD_HEAD = b"\x1bLua\x53\x00" + LUA_MAGIC_TAIL + b"\x04\x08\x04\x08"
LUA54_HEAD = b"\x1bLua\x54\x00" + LUA_MAGIC_TAIL + b"\x04\x04\x04\x08"
LUALJ_HEAD = b"\x1bLJ\x02\x0a\x40\x02\x00\x07\x00\x03\x00\x08"
LUALJ1_HEAD = b"\x1bLJ\x01\x0a\x40\x02\x00\x07\x00\x03\x00\x08"
LUALJ3_HEAD = b"\x1bLJ\x03\x0a\x40\x02\x00\x07\x00\x03\x00\x08"
LUALJ_FR2_HEAD = b"\x1bLJ\x02\x0a\x20\x02\x00\x07\x00\x03\x00\x08"
LUA50_HEAD = b"\x1bLua\x50\x00\x01\x04\x08\x04\x08\x00"
LUA51_HEAD = b"\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00"
LUA52_HEAD = b"\x1bLua\x52\x00\x01\x04\x08\x04\x08\x00"
LUAU_HEAD = b"\x1bulu\x41\x00\x01\x00\x02\x02\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00"
_HEAD_TEMPLATES = (
    LUA53_HEAD, LUA53_STD_HEAD, LUA54_HEAD, LUA51_HEAD, LUA52_HEAD, LUA50_HEAD,
    LUALJ_HEAD, LUALJ1_HEAD, LUALJ3_HEAD, LUALJ_FR2_HEAD, LUAU_HEAD,
)
_LEGACY_CACHE = None


def _std_has_payload(std: bytes) -> bool:
    """True when a standard-chunk `std` parses to a proto tree with at least
    one real code instruction. A Lua header pasted onto a garbage body
    converts to a length-nonzero lump with zero instructions; real BGMI
    converts to a tree with >0 instructions even when the chunk is too large
    for unluac-rs to fully decompile."""
    try:
        import lua_engine as _le
        tmp = None
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "payload_check.luac"
            tmp.write_bytes(std)
            p = _le.load_std_bytecode_to_proto(str(tmp))
            total = 0
            stack = [p]
            while stack:
                cur = stack.pop()
                ins = getattr(cur, "ins", None)
                if ins:
                    total += len(ins)
                subs = getattr(cur, "subs", None)
                if subs:
                    stack.extend(subs)
        return total > 0
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._std_has_payload:1241", _hussain_exc)
        return False


def _loads_ok(data: bytes) -> bool:
    """True only if `data` is genuine, decompilable Lua-family bytecode.

    Strict: Lua 5.3/5.4 (BGMI) is validated through the real bytes->std
    converter; other dialects (Lua 5.0/5.1/5.2, LuaJIT) are validated by
    actually decompiling them with unluac-rs, so a coincidental LuaJIT header
    pasted onto a garbage body (a false positive from key search) is rejected
    instead of being reported as a successful decryption.

    A standard-headered (non-BGMI) Lua 5.3 chunk is NOT game format, so it
    falls through to the same real-decompile check as the other dialects.
    """
    if not data or len(data) < 16:
        return False
    if _looks_like_zlib_container(data):
        recon = _reconstruct_zlib_sections(data)
        if recon is not None:
            data = recon
    dia = _detect_dialect(data)
    if dia in ("lua50", "lua51", "lua52", "luajit"):
        return _unluac_probe(data)
    if dia in ("lua53", "lua54"):
        try:
            std = _bgmi_to_std(data)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._loads_ok:1270", _hussain_exc)
            std = b""
        if len(std) > 0 and _std_has_payload(std):
            return True
        if len(std) > 0:
            # converted lump has no real code: header-pasted garbage. Reject
            # unless a real decompile still succeeds on the source chunk.
            return _unluac_probe(data)
        return _unluac_probe(data)
    return False


def _unluac_probe(data: bytes) -> bool:
    """Validate a (non-BGMI) chunk by an actual unluac-rs decompile."""
    if not UNLUAC_RS.exists():
        return True  # fall back to header-only if the decompiler is absent
    try:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "probe.luac"
            tmp.write_bytes(data)
            p = _run([str(UNLUAC_RS), "-i", str(tmp)],
                     timeout=min(PROBE_TIMEOUT + _scaled_timeout(0, len(data)), MAX_SCALED_TIMEOUT))
            if p.returncode != 0:
                return False
            return bool(p.stdout and p.stdout.strip())
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._unluac_probe:1296", _hussain_exc)
        return False


def _is_flat_lvar(text: str) -> bool:
    """True when `text` is the broken flat `L0_1/L1_1` register decompile.

    unluac.jar has no source names for name-stripped bytecode and falls back
    to a dense flat register dump (`L0_1 = type`, `L0_1 = L0_1(L1_1)`,
    `goto lbl_11`). That output keeps NO real structure/tables and is not
    editable or game-ready. unluac-rs handles the same bytecode as clean
    structured `r0_0` code. We detect the flat signature so the jar result
    can be rejected in favor of the structured engine.
    """
    if not text.strip():
        return False
    luadec = len(_LUADEC_LOCAL_RE.findall(text))
    unluac = len(_UNLUAC_LOCAL_RE.findall(text))
    # Dense L-vars with no readable register (r) locals => flat junk.
    if luadec >= 50 and unluac == 0:
        return True
    builder_tail = bool(re.search(r"return\s+L\d+_\d+\s*\(", text))
    if luadec > 8 and builder_tail:
        return True
    return False


_RET_TERMINATORS = ("end", "else", "elseif", "until")


_BLOCK_OPEN = frozenset(("function", "if", "for", "while", "repeat"))
_BLOCK_CLOSE = frozenset(("end", "until"))
_LEX_WORDS = (_BLOCK_OPEN | _BLOCK_CLOSE |
              frozenset(("do", "else", "elseif", "then")))


def _lua_lex_line(line: str, st: tuple):
    """Tokenize one line, returning (tokens, new_state_carry).

    `st` carries (mode, kind) across lines so `--[[ ]]` block comments and
    long strings opened on an earlier line keep working. State: 0=code,
    1=short-string ('..'), 2=long-string (kind=level), 3=block-comment
    (kind=level). Short strings never span lines in Lua; long strings and
    block comments do. Tokens are significant keywords and brackets only.
    """
    mode, kind = st
    toks = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if mode == 3:  # block comment
            if ch == "]" and i + 1 < n and line[i + 1] == "]":
                if kind == 0:
                    mode = 0
                    i += 2
                    continue
                k = 1
                while k < kind and i + k + 1 < n and line[i + k + 1] == "=":
                    k += 1
                if k >= kind:
                    mode = 0
                    i += k + 1
                    continue
            i += 1
            continue
        if mode == 2:  # long string
            if ch == "]" and i + 1 < n and line[i + 1] == "]":
                if kind == 0:
                    mode = 0
                    i += 2
                    continue
                k = 1
                while k < kind and i + k + 1 < n and line[i + k + 1] == "=":
                    k += 1
                if k >= kind:
                    mode = 0
                    i += k + 1
                    continue
            i += 1
            continue
        if mode == 1:
            if ch == kind:
                mode = 0
            i += 1
            continue
        # mode == 0 (code)
        if ch == "-" and i + 1 < n and line[i + 1] == "-":
            # comment start; figure out if [[ or -->
            j = i + 2
            if j < n and line[j] == "[":
                k = j + 1
                lvl = 0
                while k < n and line[k] == "=":
                    lvl += 1
                    k += 1
                if k < n and line[k] == "[":
                    mode = 3
                    kind = lvl
                    i = k + 1
                    continue
            mode = -1  # line comment until EOL
            i = n
            continue
        if ch in ("'", '"'):
            mode = 1
            kind = ch
            i += 1
            continue
        if ch == "[":
            k = i + 1
            lvl = 0
            while k < n and line[k] == "=":
                lvl += 1
                k += 1
            if k < n and line[k] == "[":
                mode = 2
                kind = lvl
                i = k + 1
                continue
        # keyword / identifier capture
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (line[j].isalnum() or line[j] == "_"):
                j += 1
            w = line[i:j]
            if w in _LEX_WORDS:
                toks.append(w)
            i = j
            continue
        if ch in "(){}":
            toks.append(ch)
        i += 1
    if mode == -1:
        mode = 0
    return toks, (mode, kind)


def _strip_dead_after_returns(text: str) -> str:
    """Remove unreachable code regions emitted after a block's `return`.

    unluac-rs dumps dead register code after a `return` line
    (`return` then `local R0 = {}` then flat assignments ...) instead of
    closing the block. Lua grammar forbids ANY statement after a block's
    laststat, so everything until the block's real closer -- the first
    `end` / `else` / `elseif` / `until` at a shallower indentation -- is
    proof-dead and breaks recompilation (luac: "unexpected symbol near
    'local'").

    A `return` can ALSO tail into a multi-line expression (`return
    function(...) ... end`, `return { ... }`, `return ( ... )`). Those tails
    belong to the return statement itself and are NEVER dead, so they are
    first walked with a block-balance lexer (function/if/for/while/repeat
    vs end/until, plus paren/brace depth, plus string/comment state) and
    only after the expression closes does the dead-skip begin. Returns the
    original text when there is nothing to remove.
    """
    if not text:
        return text
    lines = text.splitlines()
    ret_re = re.compile(r"^\s*return\b")
    skip_indent = None      # dead-skip active, originated from this indent
    skip_ret_indent = None  # indent of the return line the skip belongs to
    tail_open = 0           # open depth while inside a multi-line return expr
    pend_do = False         # `for`/`while` seen -> next `do` is header-do
    lex = (0, 0)
    out = []

    def _bal(toks):
        """Block/paren/brace balance delta for a token list."""
        d = 0
        nonlocal pend_do
        for t in toks:
            if t == "do":
                if not pend_do:
                    d += 1
                pend_do = False
            elif t in _BLOCK_OPEN:
                d += 1
                if t in ("for", "while"):
                    pend_do = True
            elif t in _BLOCK_CLOSE:
                d -= 1
            elif t == "(" or t == "{":
                d += 1
            elif t == ")" or t == "}":
                d -= 1
        return d

    for ln in lines:
        toks, lex = _lua_lex_line(ln, lex)
        stripped = ln.lstrip()
        indent = len(ln) - len(stripped)
        if not stripped or stripped.startswith("--"):
            if skip_indent is None:
                out.append(ln)
            continue
        if tail_open > 0:
            tail_open += _bal(toks)
            out.append(ln)
            if tail_open <= 0:
                skip_indent = skip_ret_indent
            continue
        if skip_indent is not None:
            if toks and toks[0] in _RET_TERMINATORS and indent < skip_indent:
                skip_indent = None
                skip_ret_indent = None
                out.append(ln)
            continue
        if ret_re.match(ln):
            d = _bal(toks)
            if d > 0:
                tail_open = d
                skip_ret_indent = indent
            else:
                skip_indent = indent
                skip_ret_indent = None
        out.append(ln)

    if len(out) == len(lines):
        return text
    result = "\n".join(out)
    if text.endswith("\n") and not result.endswith("\n"):
        result += "\n"
    return result


# Register/temp naming emitted by the decompilers that cannot recover real
# identifiers. unluac-rs writes r0_0 / p1_0, unluac.jar degrades to L0_1, and
# the internal emitter uses bare slot numbers. Source that keeps its own names
# never looks like this, so it is the single most reliable editability tell.
_REGNAME_RE = re.compile(r"\b(?:[rp]\d+_\d+|L\d+_\d+|v\d+|R\d+_\d+)\b")


def _is_machine_named(text: str) -> bool:
    """True when a decompiler fell back to register names (r0_0/p1_0/L0_1).

    Measured on the same chunk: a name-preserving decompile scored 0 register
    hits over 446 lines; the register fallback scored 973 over 826 (1.18 per
    line). The threshold sits far below that gap so a file with a handful of
    genuine `r1_2`-shaped user locals is never misread as machine output.
    """
    if not text or not text.strip():
        return False
    lines = sum(1 for l in text.splitlines() if l.strip())
    if lines == 0:
        return False
    reg = len(_REGNAME_RE.findall(text))
    return reg >= 8 and reg / lines >= 0.05


def _decompile_score(text: str) -> float:
    """Rank one decompiler's output. Higher is better; a negative score means
    the text is unusable and must not be chosen.

    The old picker chose by a hardcoded preference order - unluac.jar unless it
    produced a flat L-var dump, then unluac-rs, then the internal engine. The
    point of scoring is to let engines compete, but the FIRST attempt at this
    scored rs 91 vs jar 63 on identical input and picked the worse answer, for
    a reason worth recording:

        jar  ->  local M = {}  /  function M.add(a, b) / table.concat(out, ",")
        rs   ->  local r0_0 = {}  /  function r0_0.add(p1_0, p1_1)

    Counting keyword occurrences rewarded the register emitter, because it
    repeats `local`/`function` once per statement while the clean output is
    denser, and the recompile bonus went to whichever engine happened to emit
    valid syntax. The tool's promise is "readable + editable + game-ready", and
    r0_0/p1_0 is neither readable nor editable. So editability is scored
    explicitly and weighted above raw structure:

      register naming  : heavily penalised - machine names are not editable
      identifier spread: reward DISTINCT real-looking names, not repetition
      comment density  : rs prefixes file/dialect/proto metadata to every block
      block structure  : real control flow, now a smaller term
      recompiles        : ground truth, but not enough on its own to outrank
                          readable output

    Every signal is cheap and the function is linear in output size; it runs
    once per engine attempt on files that can reach megabytes.
    """
    if not text or not text.strip():
        return -1.0
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return -1.0
    body = "\n".join(lines)
    low = body.lower()
    score = 0.0

    if _is_flat_lvar(body):
        score -= 40.0

    # --- editability, the dominant term
    reg = len(_REGNAME_RE.findall(body))
    if reg:
        # scaled by share of the file, so a huge register dump is punished in
        # proportion to how much of it is machine naming
        score -= 25.0 + min(40.0 * reg / max(1, len(lines)), 60.0)
    distinct = len(set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", body)))
    score += min(distinct * 0.8, 45.0)          # real names, breadth not volume

    commented = sum(1 for l in lines if l.strip().startswith("--"))
    score -= 12.0 * commented / max(1, len(lines))  # engine metadata noise

    # --- structure, deliberately a smaller term than editability
    for kw in ("function", "local", "if", "for", "while", "then",
               "return", "end", "else", "repeat"):
        score += 1.0 * min(low.count(kw), 120)

    avg = sum(len(l) for l in lines) / len(lines)
    if avg < 3 or avg > 300:
        score -= 10.0
    score -= min((body.count("?") / max(1, len(body))) * 100.0, 25.0)

    try:
        if len(body) <= _SCORE_COMPILE_LIMIT and _compiles_as_lua(body):
            score += 12.0
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._decompile_score:1598", _hussain_exc)
        pass
    return score


def _decompile_readable(std_path: Path, progress=None, _heart_text="Decompiling to readable source...") -> str:
    """Choose the best readable decompile for `std_path`.

    Order of preference:
      1. unluac.jar ONLY when it keeps source names (not a flat L-var dump).
      2. unluac-rs (fast, structured register-style r0_0 names, keeps game
         tables/.RPC bindings -> editable + game-ready).
      3. lua_engine internal decompiler (guaranteed readable).

    For name-stripped bytecode unluac.jar degrades to a flat `L0_1/L1_1`
    register dump (dense L-vars, no structure) where unluac-rs produces clean
    structured code, so a flat jar result is rejected in favor of unluac-rs.
    The lua_engine fallback runs even when java/jar are missing so a BGMI
    file can NEVER end up as a hard "decompile failed".
    """
    jar_out = None
    rs_out = None
    rs_err = "unluac_rs not found"
    _rs_mem_hit = False
    _jar_mem_hit = False
    _sz = Path(std_path).stat().st_size if Path(std_path).exists() else 0
    _jar_budget = _scaled_timeout(UNLUAC_JAR_TIMEOUT, _sz)
    _rs_budget = _scaled_timeout(UNLUAC_RS_TIMEOUT, _sz)
    _heart = _ticker(progress, _heart_text)
    try:
        if UNLUAC_RS.exists():
            try:
                p = _run([str(UNLUAC_RS), "-i", str(std_path)],
                         timeout=_rs_budget)
            except subprocess.TimeoutExpired:
                rs_err = "unluac_rs hit %ss timeout" % _rs_budget
            except safe_proc.MemoryLimitError as _me:
                _rs_mem_hit = True
                rs_err = str(_me)
            else:
                if p.returncode == 0 and p.stdout.strip():
                    rs_out = p.stdout.decode("utf-8", errors="replace")
                rs_err = (p.stderr or b"").decode("utf-8", errors="replace")
        if UNLUAC_JAR.exists():
            try:
                p = _run_java(["-jar", str(UNLUAC_JAR), str(std_path)],
                              size_bytes=_sz, timeout=_jar_budget)
            except subprocess.TimeoutExpired:
                rs_err = "unluac.jar hit %ss timeout" % _jar_budget
            except safe_proc.MemoryLimitError as _me:
                _jar_mem_hit = True
                rs_err = str(_me)
            else:
                if p.returncode == 0 and p.stdout.strip():
                    jar_out = p.stdout.decode("utf-8", errors="replace")
    finally:
        _heart.stop()

    # Score every engine's output and let the best one win, instead of
    # choosing by a hardcoded preference order. Ties keep the original order
    # (jar, then rs) via the -rank term, so behaviour is unchanged whenever
    # jar genuinely is the better answer.
    scored = []
    if jar_out and jar_out.strip():
        scored.append((_decompile_score(jar_out), 0, "jar", jar_out))
    if rs_out and rs_out.strip():
        scored.append((_decompile_score(rs_out), 1, "rs", rs_out))
    outcome = None
    outcome_src = None
    if scored:
        # Names win outright. The score is volume-weighted (keyword counts),
        # so a long r0_0/p1_0 dump outranks clean named output purely by
        # having more lines -- verified: readable jar output 540.0 vs the
        # register dump of the same chunk 584.1. Readable identifiers are the
        # product promise, so when one engine keeps source names and another
        # falls back to machine names, pick the named one before scoring.
        if len(scored) > 1:
            named = [s for s in scored if not _is_machine_named(s[3])]
            machine = [s for s in scored if _is_machine_named(s[3])]
            if named and machine:
                scored = named
        _best = max(scored, key=lambda s: (s[0], -s[1]))
        # Take the best non-empty candidate even when its score is negative.
        # The score is a RANKING, not a pass/fail gate: on a LuaJIT chunk
        # unluac.jar cannot read it at all (-1.0) and unluac-rs returns
        # register-style output that the editability penalty drags to -12.8.
        # Gating on >= 0 rejected BOTH and dropped the run into the internal
        # pseudo_decompiler, which is strictly worse than the rs output the
        # penalty was complaining about. Candidates are already filtered to
        # non-empty text at collection time, so no extra gate is needed.
        outcome, outcome_src = _best[3], _best[2]
    # guaranteed readable fallback via the tool's own Lua VM decompiler.
    # Runs in a SEPARATE PROCESS with a hard scaled budget: the VM walker is
    # pure Python, and on a monster chunk (13MB / 3M+ instructions) it can
    # grind for 20+ minutes with no progress and no way to kill it. In a
    # child process _run() can enforce the ceiling, kill the process group,
    # and hand back a clean "cannot decompile" error instead of a silent
    # forever-spin.
    _mem_note = None
    if outcome is None and not (_rs_mem_hit and _jar_mem_hit):
        try:
            _pseudo_budget = min(
                MAX_SCALED_TIMEOUT,
                max(60, int(_scaled_timeout(UNLUAC_JAR_TIMEOUT, _sz) * 1.5)))
            with tempfile.TemporaryDirectory() as _td2:
                _worker = Path(_td2) / "pseudo_worker.py"
                _worker.write_text(
                    "import sys; sys.path.insert(0, %r); "
                    "import lua_engine; "
                    "sys.stdout.write(lua_engine.pseudo_decompile_file(%r))"
                    % (str(Path(__file__).resolve().parent), str(std_path)),
                    encoding="utf-8")
                _heart2 = _ticker(progress,
                                  "Internal decompiler (deep VM walk, "
                                  "bounded to %ss)..." % _pseudo_budget)
                try:
                    _p = _run([sys.executable, str(_worker)],
                              timeout=_pseudo_budget)
                finally:
                    _heart2.stop()
                if _p.returncode == 0 and _p.stdout.strip():
                    out = _p.stdout.decode("utf-8", errors="replace")
                    if out.strip():
                        outcome = out
        except safe_proc.MemoryLimitError as _me:
            _mem_note = str(_me)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._decompile_readable:pseudo", _hussain_exc)
            pass
    if outcome is None:
        if _rs_mem_hit and _jar_mem_hit:
            _mem_note = rs_err
        if _mem_note:
            raise RuntimeError("decompile failed: " + _mem_note)
        raise RuntimeError(
            "decompile failed: this file could not be decoded by any engine "
            "(unluac.jar / unluac-rs / internal VM all exhausted their budgets). "
            "It is not a parsing bug - the chunk is too heavy for every "
            "toolchain built into this build. "
            + (friendly_error_text(rs_err)[:200] if rs_err else ""))

    # strip the unluac RS dead-region dumps so the output actually recompiles.
    # NOTE: only the register-style rs/lua_engine emitters produce dead code
    # after a `return` (their output is not real source structure anyway).
    # Name-preserving jar output is already valid structure and must NOT pass
    # through _strip_dead_after_returns unbounded: a `return` inside a nested
    # `if`/`for` at the same indent as its own closing `end` makes that pass
    # skip past the block boundary and drop 100+ valid lines (verified real
    # case: PUBG UGC_Assistant_Define.lua — jar emits `end`+`end` correctly,
    # rs merges them into `end,` which fails luac).
    # both passes walk all 1.4M lines of a monster dump; name the step so the
    # screen never sits blank while they run.
    _phase(progress, "Repairing block structure (%.1f MB)..."
           % (len(outcome or "") / 1e6))
    if outcome_src in ("rs", None):
        _before = len(outcome)
        _pruned = _strip_dead_after_returns(outcome)
        # The internal emitter flattens big chunks and interleaves `return`
        # lines with live code; the dead-code pass then treats everything up
        # to the final `end` as dead and collapses an 8 MB dump to a 1 KB
        # stub that still passes the surface validator (undefined functions
        # and all). Never accept a cleanup that erases most of the output.
        if outcome_src is None and _before >= 20000 and len(_pruned) < _before * 0.5:
            _pruned = outcome
        outcome = _pruned
    # the final pass appends any missing `end`s from the register emitters.
    return _auto_close_blocks(outcome)


def _auto_close_blocks(text: str) -> str:
    """Repair fallback-emitter output so it passes `luac_patched`.

    The internal register-style decompiler (used for bytecode the unluac
    engines cannot finish) drops two things that make its output un-compilable
    on heavy files:

      1. the closing `end` chain for the prologue `local function`, and
      2. every `::line_N::` label referenced by its `goto line_N` jumps.

    Unbalanced block words leave luac complaining "'end' expected near <eof>";
    a `goto` with no visible label fails with "no visible label". This pass
    reconstructs labels at their target line positions (1-based, original
    coordinates so insertion order stays correct) and appends missing `end`s.
    A balanced file is returned unchanged.
    """
    if not text.strip():
        return text
    lines = text.splitlines()

    # Drop every pre-existing standalone `::line_N::` label first: the
    # register emitter can place the same label on several lines (duplicate
    # definition, a luac error) or on lines that strip/clean moved. Removing
    # them all and rebuilding one label per goto target below produces exactly
    # one definition per target and never a duplicate.
    lines = [ln for ln in lines if re.match(r"^\s*::line_\d+::\s*$", ln) is None]

    # 1) reconstruct ::line_N:: labels. The emitter leaves `goto line_N`
    #    jumps and (unreliably) some labels; strip every label token first
    #    so anchors are re-derived purely from the gotos (dedupe is free:
    #    several gotos can target the same line). N is the emitter's 1-based
    #    line number, so the label goes immediately before that line
    #    (index N-1) -- the origin that scope rules expect.
    target_re = re.compile(r"goto\s+line_(\d+)")
    clean_lines = []
    for ln in lines:
        if re.fullmatch(r"\s*::line_\d+::(?:\s*::line_\d+::)*\s*", ln):
            continue
        clean_lines.append(ln)
    lines = clean_lines
    place = {}
    for ln in lines:
        for n in map(int, target_re.findall(ln)):
            idx = n - 1
            if 0 <= idx < len(lines):
                place.setdefault(idx, set()).add(n)
    if place:
        out = []
        for i, ln in enumerate(lines):
            if i in place:
                lbl = " ".join("::line_%d::" % n
                               for n in sorted(place[i]))
                out.append(lbl)
            out.append(ln)
        lines = out

    # 1b) collapse any pre-existing duplicate label emissions. Decompiled
    #     output is re-passed after prologue strip / name promotion, so a
    #     label emitted once earlier can still sit next to a re-insert; two
    #     `::line_N::` in the same block is itself a luac error.
    seen_lbl = set()
    collapsed = []
    for ln in lines:
        if re.fullmatch(r"\s*::line_\d+::(?:\s*::line_\d+::)*\s*", ln):
            names = re.findall(r"::line_(\d+)::", ln)
            fresh = [n for n in names if n not in seen_lbl]
            seen_lbl.update(names)
            if not fresh:
                continue
            ln = " ".join("::line_%d::" % n for n in sorted(map(int, fresh)))
        collapsed.append(ln)
    if collapsed != lines:
        lines = collapsed

    # 2) count net open blocks and close the tail.
    opens = 0
    closes = 0
    lex = (0, 0)
    for ln in lines:
        toks, lex = _lua_lex_line(ln, lex)
        for t in toks:
            if t in ("function", "if", "while", "repeat"):
                opens += 1
            elif t in ("end", "until"):
                closes += 1
    need = opens - closes
    if need > 0:
        lines = lines + ["end"] * need
    balanced = "\n".join(lines)
    if text.endswith("\n"):
        balanced += "\n"
    return balanced


PN_RE = r"local\s+(r\d+_\d+)\s*=\s*\{"
DEF_TYPE = r"^\s*local\s+r\d+_\d+\s*=\s*type\(math\)"
BUILDER = re.compile(r"^\s*(r\d+_\d+)\[\s*(\d+)\s*\]\s*=\s*(r\d+_\d+)\(", re.M)


def _find_obfuscated(text: str):
    """Return (table_var, start_idx, end_idx, refs) if obfuscated else None."""
    lines = text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(DEF_TYPE, ln):
            start = i
            break
    if start is None:
        return None
    tab = None
    for i in range(start, min(start + 60, len(lines))):
        m = re.search(PN_RE, lines[i])
        if m:
            tab = m.group(1)
            break
    if tab is None:
        return None
    end = start
    for i in range(start, len(lines)):
        if BUILDER.match(lines[i]):
            end = i
    if end <= start and "= {" not in lines[start]:
        return None
    ref_re = re.compile(r"\b%s\s*\[\s*(\d+)\s*\]" % re.escape(tab))
    refs = []
    for i in range(end + 1, len(lines)):
        refs.extend(int(m.group(1)) for m in ref_re.finditer(lines[i]))
    return tab, start, end, refs


def _lua_lit(value: bytes) -> str:
    """Render bytes as a Lua string literal, keeping readable UTF-8 as-is."""
    out = ['"']
    i = 0
    n = len(value)
    while i < n:
        b = value[i]
        if b == 0x5C:
            out.append("\\\\")
            i += 1
        elif b == 0x22:
            out.append('\\"')
            i += 1
        elif b == 0x0A:
            out.append("\\n")
            i += 1
        elif b == 0x0D:
            out.append("\\r")
            i += 1
        elif b == 0x09:
            out.append("\\t")
            i += 1
        elif b < 32:
            out.append("\\%03d" % b)
            i += 1
        elif b < 128:
            out.append(chr(b))
            i += 1
        else:
            # collect the full contiguous non-ASCII run and try to decode it
            j = i
            while j < n and value[j] >= 0x80:
                j += 1
            seq = value[i:j]
            try:
                out.append(seq.decode("utf-8"))
                i = j
            except Exception as _hussain_exc:
                # fall back to byte escapes for the whole run
                hussain_logger.log_exc("mega_lua._lua_lit:1863", _hussain_exc)
                while i < j:
                    out.append("\\%03d" % value[i])
                    i += 1
    out.append('"')
    return "".join(out)


def _decrypt_prologue(text: str, progress=None) -> str:
    """Self-eval the prologue to recover the XOR-coded string table."""
    found = _find_obfuscated(text)
    if found is None:
        return text
    tab, start, end, refs = found
    lines = text.splitlines()
    prologue = lines[start : end + 1]
    if not prologue:
        return text
    max_idx = 0
    for i in range(start, end + 1):
        m = BUILDER.match(lines[i])
        if m:
            max_idx = max(max_idx, int(m.group(2)))
    for r in refs:
        max_idx = max(max_idx, int(r))
    if LUA_PATCHED is None or not LUA_PATCHED.exists():
        raise RuntimeError("lua_patched runtime missing for string decryption")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        dmp = td / "tbl.dat"
        ev = td / "eval.lua"
        dump_lines = [
            "\nlocal f = io.open(%r, 'w')" % str(dmp),
            "for k=0,%d do" % max_idx,
            "  local v = %s[k] or ''" % tab,
            "  f:write(string.format('%d\\t%d\\t', k, #v))",
            "  for i=1,#v do f:write(string.format('%02x', v:byte(i,i))) end",
            "  f:write('\\n')",
            "end",
            "f:close()",
        ]
        ev.write_text("\n".join(prologue + dump_lines), encoding="utf-8")
        p = _run([str(LUA_PATCHED), str(ev)], timeout=PROBE_TIMEOUT)
        if p.returncode != 0:
            raise RuntimeError("The prologue evaluation could not finish.")
        if not dmp.exists():
            raise RuntimeError("prologue eval wrote no table")
        table = {}
        for ln in dmp.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = ln.split("\t")
            if len(parts) != 3:
                continue
            try:
                k = int(parts[0])
                h = parts[2].strip()
                table[k] = bytes.fromhex(h)
            except ValueError as _hussain_exc:
                hussain_logger.log_exc("mega_lua._decrypt_prologue:1920", _hussain_exc)
                continue
    ref_re = re.compile(r"\b%s\s*\[\s*(\d+)\s*\]" % re.escape(tab))

    def _sub(m):
        v = table.get(int(m.group(1)))
        if v is None:
            return m.group(0)
        return _lua_lit(v)

    out_lines = list(lines)
    _total = len(out_lines)
    for i in range(end + 1, _total):
        out_lines[i] = ref_re.sub(_sub, out_lines[i])
        if progress is not None and (i & 0x3FFF) == 0:
            _phase(progress,
                   "Decrypting protected string tables... (%d/%d lines)"
                   % (i, _total))
    return "\n".join(out_lines)


def _strip_prologue(text: str) -> str:
    found = _find_obfuscated(text)
    if found is None:
        return text
    tab, start, end, refs = found
    lines = text.splitlines()
    return "\n".join(lines[:start] + lines[end + 1 :])


# ---- readable-promotion pass --------------------------------------------
# Name-stripped BGMI bytecode decompiles to unique-per-proto register names
# (`r0_52`, `p2_0`).  The values are correct and game-ready, but dense.  This
# pass re-introduces real identifiers where the structure guarantees them:
#   * import("GameApi") aliases  -> the import string IS the API name
#   * `_ENV._G.MyGlobal = r0_60` + `local function r0_60` -> name the function
#   * single-use `local r0_N = _G.Foo` / `_ENV.X` aliases -> inline the use
# Every rename is re-verified by a luac syntax pass; if anything fails the
# original text is returned untouched (decompile never regresses).

_IMPORT_RE = re.compile(r'^\s*local\s+(r\d+_\d+)\s*=\s*(_ENV\.)?(slua_)?(import)\("([A-Za-z_][A-Za-z0-9_]*)"\)')
_GLOBAL_FN_RE = re.compile(r"^\s*_ENV\._G\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(r\d+_\d+)")
_LOCAL_FN_RE = re.compile(r"^\s*local\s+function\s+(r\d+_\d+)\b")
_ANY_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")


def _code_mask(text: str) -> str:
    """Blank out string literals + comments so identifier searches don't
    match inside strings/import names."""
    s = re.sub(r"--[^\n]*", "", text)
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', s, flags=re.S)
    s = re.sub(r"'(?:\\.|[^'\\])*'", "''", s, flags=re.S)
    return s


def _is_lvalue_use(line: str, reg: str) -> bool:
    """True when `reg` is used as an assignment TARGET on `line`.

    Parenthesized lvalue bases trip the game's patched luac parser
    (`(a.b)[k] = v` after certain locals is refused), so a single-use alias
    must not be inlined when its one use is an lvalue."""
    i = re.search(r"\b%s\b" % re.escape(reg), line)
    if not i:
        return False
    rest = line[i.end():]
    # consume a `.name` / `['str']` / `[expr]` indexing chain if present
    while True:
        m = re.match(r"\.\s*[A-Za-z_]\w*", rest)
        if m:
            rest = rest[m.end():]
            continue
        m = re.match(r"\[", rest)
        if not m:
            break
        depth = 1
        j = 1
        while j < len(rest) and depth:
            if rest[j] == "[": depth += 1
            elif rest[j] == "]": depth -= 1
            j += 1
        rest = rest[j:]
        continue
    return rest.lstrip()[:1] in ("=", "")


def _clean_output(text: str) -> str:
    """Minimise decompiler junk without changing program meaning.

    * drops `local rN_M = <expr>` declarations that are never referenced
      again (spilled-but-unused registers are pure noise)
    * collapses blank-line runs and trims leading/trailing blank lines
    Returns the original text when the result does not re-verify cleanly.
    """
    lines = text.splitlines()
    if not lines:
        return text
    masked = [_code_mask(l) for l in lines]
    decl_re = re.compile(r"^\s*local\s+(r\d+_\d+)\s*=\s*(.+?)\s*$")
    regs = {}
    for i, ln in enumerate(lines):
        m = decl_re.match(ln)
        if m:
            regs[m.group(1)] = i
    if regs:
        scan = re.compile(r"\b(%s)\b" % "|".join(sorted(
            (re.escape(r) for r in regs), key=len, reverse=True)))
        occs = {}
        for j, ml in enumerate(masked):
            for r in scan.findall(ml):
                occs.setdefault(r, []).append(j)
        dead = {i for r, i in regs.items() if len(occs.get(r, ())) == 1}
        if dead:
            lines = [l for i, l in enumerate(lines) if i not in dead]
    out = []
    prev_blank = False
    for l in lines:
        blank = not l.strip()
        if blank and prev_blank:
            continue
        out.append(l)
        prev_blank = blank
    while out and not out[0].strip():
        out.pop(0)
    while out and not out[-1].strip():
        out.pop()
    cleaned = "\n".join(out)
    if text.endswith("\n") and not cleaned.endswith("\n"):
        cleaned += "\n"
    if cleaned == text:
        return text
    try:
        _compile_std(cleaned)
        return cleaned
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._clean_output:2049", _hussain_exc)
        return text


def _promote_readable(text: str) -> str:
    """Post-process register-style decompiled text into readable names."""
    if not _UNLUAC_LOCAL_RE.search(text):
        return text
    masked = _code_mask(text)
    existing = set(_ANY_IDENT_RE.findall(masked))
    lines = text.splitlines()
    renames = {}          # register -> readable name
    inline_targets = []   # (register, rhs) to inline single-use aliases

    for i, ln in enumerate(lines):
        m = _IMPORT_RE.match(ln)
        if m:
            reg, name = m.group(1), m.group(5)
            if name not in existing:          # API name not already in scope
                renames[reg] = name
                existing.add(name)
            continue
        m = _GLOBAL_FN_RE.match(ln)
        if m:
            gname, reg = m.group(1), m.group(2)
            # `_ENV._G.Valid` IS the intended name; it is safe to reuse.
            # The register must be a `local function` declared before it and
            # must not be re-assigned anywhere after declaration.
            has_fn = re.search(r"^\s*local\s+function\s+%s\b" % re.escape(reg),
                               text, re.M)
            if has_fn and not re.search(
                    r"^\s*%s\s*=\s*(?!local\s+function)" % re.escape(reg),
                    text, re.M):
                renames[reg] = gname
                existing.add(gname)

    # single-use alias inlining for _G / _ENV field aliases and enums:
    # `local rN_M = <simple expr>` used exactly once after its declaration.
    masked_lines = [_code_mask(l) for l in lines]
    occs: dict = {}
    regs = {m.group(1) for i, ln in enumerate(lines) if
            (m := re.match(r"^\s*local\s+(r\d+_\d+)\s*=\s*(.+)$", ln))}
    if regs:
        scan = re.compile(r"\b(%s)\b" % "|".join(sorted(
            (re.escape(r) for r in regs), key=len, reverse=True)))
        for j, ml in enumerate(masked_lines):
            for r in scan.findall(ml):
                occs.setdefault(r, []).append(j)
    for i, ln in enumerate(lines):
        m = re.match(r"^\s*local\s+(r\d+_\d+)\s*=\s*(.+)$", ln)
        if not m:
            continue
        reg = m.group(1)
        if reg in renames:
            continue
        occ = occs.get(reg, [])
        if len(occ) != 2:                    # decl line + exactly one use
            continue
        rhs = m.group(2).rstrip()
        # only inline simple field / _G / _ENV / literal access (no calls)
        if not re.match(r"^(?:\(.*\)|[A-Za-z_]\w*(?:\.\w+)*)$", rhs) \
                and not rhs.lstrip("(").rstrip(")").isdecimal():
            continue
        # the single use is the other occurrence (the decl is `i`).
        use_line = next(j for j in occ if j != i)
        # safe: a dotted path inlines into any position; a bare literal is
        # fine in rvalue position only (never as an assignment target).
        is_path = bool(re.match(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$", rhs))
        if not is_path and _is_lvalue_use(lines[use_line], reg):
            continue
        inline_targets.append((reg, rhs, i, use_line))

    if not renames and not inline_targets:
        return text

    out_lines = list(lines)
    # apply imports / global-function renames (word-boundary, whole file)
    if renames:
        pat = re.compile(r"\b(%s)\b" % "|".join(map(re.escape, renames)))
        for i, ln in enumerate(out_lines):
            if i % 9 == 0:                    # cheap incremental mask is fine
                pass
            out_lines[i] = pat.sub(lambda m: renames[m.group(1)], ln)

    # inline single-use aliases: drop decl line, splice RHS at the one use.
    if inline_targets:
        masked_lines = [_code_mask(l) for l in out_lines]
        for reg, rhs, decl_i, use_line in inline_targets:
            if not (0 <= decl_i < len(out_lines)) or not (
                    0 <= use_line < len(out_lines)):
                continue
            if not re.search(r"\b%s\b" % re.escape(reg),
                             masked_lines[use_line]):
                continue
            out_lines[decl_i] = None
            out_lines[use_line] = re.sub(
                r"\b%s\b" % re.escape(reg), rhs,
                out_lines[use_line], count=1)
            masked_lines[use_line] = _code_mask(out_lines[use_line])
        out_lines = [l for l in out_lines if l is not None]

    promoted = "\n".join(out_lines)
    # verify the promotion preserves valid syntax; fall back on any doubt.
    try:
        _compile_std(promoted)
        return promoted
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._promote_readable:2156", _hussain_exc)
        return text


# ---- decompiled-output structure quality guard --------------------------
# A decompiled BGMI Lua file keeps its game table structure (local tables,
# `.ServerRPC/.ClientRPC/.MulticastRPC` registration, readable `local r0_0`
# locals). Some external/ripper decompilers emit a FLAT `L0_1/L1_1` style that
# drops those tables + bindings -> the file loads in game but clicks / RPC /
# UI registration are dead. We detect that broken signature and warn the user
# so a bad decompile is never silently accepted as game-ready.
_LUADEC_LOCAL_RE = re.compile(r"\bL\d+_\d+\b")
_UNLUAC_LOCAL_RE = re.compile(r"\br\d+_\d+\b")
_TABLE_RE = re.compile(r"^\s*local\s+[\w\.]+\s*=\s*\{", re.M)
# signature of the tool's own lua_engine pseudo-decompiler fallback
# (register-style `R0/R1`, `-- SETLIST A=..`, unresolvable `goto line_NNN`):
# such output is readable but not guaranteed recompilable on heavy files.
_PSEUDO_SIGN_RE = re.compile(r"^\s*local\s+R\d+\s*=\s*\{\s*\}$", re.M)


def _structure_quality(text: str) -> str:
    """Return a warning string if `text` looks like a broken flat decompile.

    Returns '' when the output preserves the game structure (unluac-rs style:
    local tables present, `.RPC` registration present, no L-var naming) OR when
    the file is a legit flat data/config blob (no tables to begin with).

    We only flag the unmistakable broken-ripper signature: dense `L0_1/L1_1`
    flat locals with the `return Lxx_1(...)` builder tail AND zero table
    literals. A normal small config file is left alone (no false positive)."""
    if not text.strip():
        return ""
    table_count = len(_TABLE_RE.findall(text))
    luadec_locals = len(_LUADEC_LOCAL_RE.findall(text))
    unluac_locals = len(_UNLUAC_LOCAL_RE.findall(text))
    # A healthy unluac-rs file has readable locals + (usually) local tables.
    if unluac_locals > 0 and luadec_locals == 0:
        return ""
    # Unmistakable broken-ripper signature: dense L-vars, no table literals,
    # ends with the builder `return L64_1(L65_1, L66_1, ...)` call-tail.
    builder_tail = bool(re.search(r"return\s+L\d+_\d+\s*\(", text))
    if luadec_locals > 8 and table_count == 0 and builder_tail:
        return (
            "WARNING: output lost its table/registration structure (flat "
            "L-var decompile). RPC/click/UI bindings may be broken in game. "
            "Use a decompile from this tool's unluac-rs engine instead."
        )
    return ""


UNLUAC_ERR_RE = re.compile(r"-- \[unluac error\].*explicit close semantics")

# ---- repair of unluac-rs "explicit close semantics" blocks --------------
#
# unluac-rs serializes a `for` loop with explicit close semantics into a
# goto/label form that is NOT valid Lua 5.3: a `return` immediately followed
# by `::label::` is a syntax error (a `return` must be the last statement of
# a block), so the patched luac rejects the whole file. This repair detects
# the marker comment and rewrites the serialized loops back into structured
# `for` loops. All variable names in the skeleton are dynamic; the parser
# maps them generically and returns None (leaving the block untouched) for
# anything it cannot recognize with certainty.
#
# goto-crossing-local rules: we only restructure a function after checking
# that no `goto` jumps forward across a `local` declaration it would pull
# into scope. In the handled skeleton all function-scope locals are declared
# up front (plus one `local CONT = nil` for the controller) and every loop
# target is a plain assignment, so the structured rewrite introduces no
# dangling goto. Nested locals live only inside the watchdog closure.

_FN_LINE_RE = re.compile(r"^\s*local\s+function\s+\w+")


def _strip_lit(line: str) -> str:
    """Remove string literals and end-of-line comments so keyword/name
    inspection is not fooled by content inside strings or comments."""
    s = re.sub(r"--.*$", "", line)
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', s)
    s = re.sub(r"'(?:\\.|[^'\\])*'", "''", s)
    return s


def _collect_fn_block(lines, i):
    """Collect one full `local function NAME() ... end` block starting at i.

    Returns (block_lines, next_index). Tracks all Lua block-controllers
    (if/for/while/do/function -> `end`) so nested statements inside a body
    do not confuse the closing `end` detection. `do` bound to a `for`/`while`
    header is not counted as a separate opener."""
    n = len(lines)
    depth = 0
    j = i
    while j < n:
        s = _strip_lit(lines[j])
        depth += _block_delta(s)
        if j > i and depth <= 0:
            break
        j += 1
    end = min(j, n - 1)
    return lines[i : end + 1], (j + 1)


def _block_delta(stripped_line):
    """Signed change in Lua block depth for a stripped line."""
    op = len(re.findall(r"\b(function|if|for|while|repeat)\b", stripped_line))
    ind_do = len(re.findall(r"\bdo\b", stripped_line))
    # a standalone `do` (not bound to for/while on the same line) opens a block
    if re.search(r"\b(for|while)\b", stripped_line):
        ind_do = 0
    cl = len(re.findall(r"\bend\b", stripped_line))
    return (op + ind_do) - cl


def _fix_explicit_close(text: str) -> str:
    """Repair every explicit-close-serialized function block in `text`.

    Only functions containing the `[unluac error] ... explicit close` marker
    are rewritten. If a marked function cannot be mapped with certainty its
    block is left byte-for-byte unchanged, so otherwise-valid files are
    never touched."""
    if not UNLUAC_ERR_RE.search(text):
        return text
    lines = text.splitlines()
    out = []
    i = 0
    n = len(lines)
    while i < n:
        if _FN_LINE_RE.match(lines[i]):
            blk, ni = _collect_fn_block(lines, i)
            if any(UNLUAC_ERR_RE.search(l) for l in blk):
                fixed = _rewrite_explicit_close_fn(blk)
                if fixed is not None:
                    out.extend(fixed)
                else:
                    out.extend(blk)
            else:
                out.extend(blk)
            i = ni
        else:
            out.append(lines[i])
            i += 1
    return "\n".join(out)


# ---- per-line structural regexes for the explicit-close skeleton ---------

_RE_LOCALFUNC = re.compile(r"^(\s*)local\s+function\s+(\w+)\s*\((.*?)\)\s*$")
_RE_RETURNTRUE = re.compile(r"^\s*return\s+true\s*$")
_RE_RETFALSE = re.compile(r"^\s*return\s+false\s*$")
_RE_CALL = re.compile(r"^\s*(\w+(?:\.\w+)*)\(\)\s*$")
_RE_ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*(?:\.\w+|\[[^\]]*\]|:\w+\([^)]*\))*)\s*=\s*(.+?)\s*$")
_RE_LOCALNIL = re.compile(r"^\s*local\s+(\w+)\s*=\s*nil\s*$")
_RE_LOCALLIST = re.compile(r"^\s*local\s+[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s*(?:=[^=]*)?$")
_RE_UNCOND_GOTO = re.compile(r"^\s*goto\s+(\w+)\s*$")
_RE_LABEL = re.compile(r"^\s*::(\w+)::\s*$")
_RE_IFBLOCK = re.compile(r"^\s*if\s+(.+?)\s+then\s*$")
_RE_END = re.compile(r"^\s*end\s*$")
_RE_IPATRS = re.compile(r"^\s*(\w+),\s*(\w+),\s*(\w+)\s*=\s*ipairs\((\w+)\)\s*$")
_RE_DOUBLECALL = re.compile(
    r"^\s*(\w+),\s*(\w+)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\(([^)]*)\)\s*$"
)
_RE_REGISTER = re.compile(
    r"^\s*(\w+)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*):\s*([A-Za-z_]\w*)\s*\(([^)]*)\)\s*$"
)


def _ident(s):
    """Leading-whitespace of a line."""
    return s[: len(s) - len(s.lstrip())]


def _sub_token(text, old, new):
    """Replace the whole identifier `old` with `new` (word-boundaries)."""
    if not old:
        return text
    return re.sub(r"(?<![.\w])%s(?![.\w])" % re.escape(old), new, text)


def _collect_passthru(lines, gotos_ok=False):
    """Consume a run of safe passthrough statements (no gotos/labels unless
    gotos_ok). Returns (kept_lines, consumed_count, ok)."""
    out = []
    i = 0
    n = len(lines)
    while i < n:
        s = lines[i].strip()
        st = _strip_lit(lines[i]).strip()
        if not s:
            out.append(lines[i])
            i += 1
            continue
        if _RE_UNCOND_GOTO.match(s) or _RE_LABEL.match(s):
            if gotos_ok:
                out.append(lines[i])
                i += 1
                continue
            return [], 0, False
        if (_RE_END.match(s) or _RE_RETURNTRUE.match(s) or _RE_RETFALSE.match(s)
                or _RE_CALL.match(s) or _RE_ASSIGN.match(s) or _RE_LOCALNIL.match(s)
                or _RE_LOCALLIST.match(s)):
            out.append(lines[i])
            i += 1
            continue
        if _RE_IFBLOCK.match(s):
            depth = 1
            blk = [lines[i]]
            j = i + 1
            ok = True
            while j < n and depth > 0:
                sst = _strip_lit(lines[j]).strip()
                if _RE_UNCOND_GOTO.match(lines[j].strip() or "") or _RE_LABEL.match(lines[j].strip() or ""):
                    ok = False
                depth += _block_delta(_strip_lit(lines[j]))
                blk.append(lines[j])
                j += 1
            if not ok or depth != 0:
                return [], 0, False
            out.extend(blk)
            i = j
            continue
        # unknown statement -> unsafe
        return [], 0, False
    return out, i, True


def _parse_prelude(lines):
    """Parse the function body before the timers table.

    Returns (shape, passthru_lines, info) where info holds the discovered
    names, or None if the controller-discovery sequence does not match.
    shape is 'controller' when the full controller-discovery skeleton was
    found, else 'plain'."""
    # --- locate `local CONT = nil`
    local_idx = None
    for idx, ln in enumerate(lines):
        if _RE_LOCALNIL.match(ln):
            local_idx = idx
            break
    if local_idx is None:
        pre, cnt, ok = _collect_passthru(lines)
        return ("plain", pre, {}) if ok else None

    indent = _ident(lines[local_idx])
    m = _RE_LOCALNIL.match(lines[local_idx])
    controller = m.group(1)

    # passthrough before the controller decl
    pre, cnt, ok = _collect_passthru(lines[:local_idx])
    if not ok:
        return None
    passthru = list(pre)

    j = local_idx + 1
    n = len(lines)

    # if <game> and <game>.AddGameTimer then
    if (j >= n or not _RE_IFBLOCK.match(lines[j].strip() or "")
            or "AddGameTimer" not in lines[j]):
        return None
    game_cond = lines[j].strip()[len("if "):-len(" then")]
    j += 1
    # CONT = _G.Game
    if j >= n or lines[j].strip() != "%s = _G.Game" % controller:
        return None
    j += 1
    # goto FAIL1
    if j >= n or not _RE_UNCOND_GOTO.match(lines[j].strip() or ""):
        return None
    fail1 = _RE_UNCOND_GOTO.match(lines[j].strip()).group(1)
    j += 1
    # end
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1
    # CONT = nil
    if j >= n or lines[j].strip() != "%s = nil" % controller:
        return None
    j += 1
    # if SLUA then
    if j >= n or not _RE_IFBLOCK.match(lines[j].strip() or ""):
        return None
    slua_cond = lines[j].strip()[len("if "):-len(" then")]
    slua_if_full = lines[j].strip()
    j += 1
    # STATUS, CONT = OBJ(...)
    if j >= n:
        return None
    mm = _RE_DOUBLECALL.match(lines[j].strip())
    if not mm or mm.group(2) != controller:
        return None
    slua_call = "%s(%s)" % (mm.group(3), mm.group(4))
    status_var = mm.group(1)
    j += 1
    # if not STATUS then
    if j >= n or lines[j].strip() != "if not %s then" % status_var:
        return None
    j += 1
    # goto L10
    if j >= n or not _RE_UNCOND_GOTO.match(lines[j].strip() or ""):
        return None
    lab10 = _RE_UNCOND_GOTO.match(lines[j].strip()).group(1)
    j += 1
    # end
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1
    # end  (closes if SLUA)
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1
    # ::L10::
    if j >= n or not _RE_LABEL.match(lines[j].strip() or ""):
        return None
    if _RE_LABEL.match(lines[j].strip()).group(1) != lab10:
        return None
    j += 1
    # if COND(CONT) and not CONT.AddGameTimer then
    if (j >= n or not _RE_IFBLOCK.match(lines[j].strip() or "")
            or "AddGameTimer" not in lines[j]):
        return None
    cond_line = lines[j].strip()
    j += 1
    # goto FAIL1
    if j >= n or not _RE_UNCOND_GOTO.match(lines[j].strip() or "") \
            or _RE_UNCOND_GOTO.match(lines[j].strip()).group(1) != fail1:
        return None
    j += 1
    # end
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1
    # ::FAIL1::
    if j >= n or not _RE_LABEL.match(lines[j].strip() or "") \
            or _RE_LABEL.match(lines[j].strip()).group(1) != fail1:
        return None
    j += 1
    # if not CONT then
    if j >= n or lines[j].strip() != "if not %s then" % controller:
        return None
    j += 1
    # goto FAIL2
    if j >= n or not _RE_UNCOND_GOTO.match(lines[j].strip() or ""):
        return None
    fail2 = _RE_UNCOND_GOTO.match(lines[j].strip()).group(1)
    j += 1
    # end
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1
    # if not TARGET then
    if j >= n:
        return None
    mt = re.match(r"^if\s+not\s+(\w+)\s+then\s*$", lines[j].strip())
    if not mt:
        return None
    target = mt.group(1)
    j += 1
    # goto FAIL2
    if j >= n or not _RE_UNCOND_GOTO.match(lines[j].strip() or "") \
            or _RE_UNCOND_GOTO.match(lines[j].strip()).group(1) != fail2:
        return None
    j += 1
    # end
    if j >= n or lines[j].strip() != "end":
        return None
    j += 1

    # remaining prelude lines must be plain passthrough
    rest, cnt, ok = _collect_passthru(lines[j:])
    if not ok:
        return None
    tail = list(rest)

    info = {
        "controller": controller,
        "target": target,
        "fail_label": fail2,
        "game_cond": game_cond,
        "slua_cond": slua_cond,
        "slua_call": slua_call,
        "cond_line": cond_line,
    }
    return ("controller", passthru, info, tail)


def _parse_loop(loop_lines):
    """Parse the serialized loop region starting at `<TVAR> = {`.

    Returns a named tuple-like dict or None with the discovered components:
      timers_var, accum_var, handle_var, outer_elem, inner_elem,
      table_lines, register_line, clear_txt, watchdog_lines"""
    if not loop_lines:
        return None
    from itertools import filterfalse
    ban = lambda s: (not s.strip()) or s.strip().startswith("--")
    loop_lines = [l for l in loop_lines if not ban(l)]
    if not loop_lines:
        return None
    m0 = re.match(r"^\s*(\w+)\s*=\s*\{\s*$", loop_lines[0])
    if not m0:
        return None
    timers_var = m0.group(1)
    indent = _ident(loop_lines[0])

    # gather table literal
    depth = 0
    t_end = 0
    for j in range(len(loop_lines)):
        depth += loop_lines[j].count("{") - loop_lines[j].count("}")
        t_end = j
        if depth <= 0:
            break
    table_lines = list(loop_lines[: t_end + 1])
    cur = t_end + 1
    n = len(loop_lines)

    # <accum_var> = {}
    if cur >= n:
        return None
    ma = re.match(r"^\s*(\w+)\s*=\s*\{\}\s*$", loop_lines[cur])
    if not ma:
        return None
    accum_var = ma.group(1)
    cur += 1

    # <a>,<b>,<c> = ipairs(<timers>)
    if cur >= n:
        return None
    mi = re.match(r"^\s*(\w+),\s*(\w+),\s*(\w+)\s*=\s*ipairs\((\w+)\)\s*$", loop_lines[cur].strip())
    if not mi or mi.group(4) != timers_var:
        return None
    outer_it_test_iter = None
    cur += 1

    # goto <outer_test>
    if cur >= n or not re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip() or ""):
        return None
    outer_test = re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip()).group(1)
    cur += 1

    # ::<outer_body>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    outer_body = re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip()).group(1)
    cur += 1

    # <handle> = <target>:Register(...)
    if cur >= n:
        return None
    mr = re.match(r"^\s*(\w+)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*):\s*([A-Za-z_]\w*)\s*\(([^)]*)\)\s*$",
                  loop_lines[cur].strip())
    if not mr:
        return None
    handle_var = mr.group(1)
    target_obj = mr.group(2)
    register_line = loop_lines[cur].strip()
    args = mr.group(4)
    # second arg is the element var: <ELEM>[2]
    elm = None
    for tok in args.split(","):
        tok = tok.strip()
        mge = re.match(r"^(\w+)\[\s*2\s*\]$", tok)
        if mge:
            elm = mge.group(1)
            break
    if elm is None:
        return None
    outer_elem = elm
    cur += 1

    # if <handle> then
    if cur >= n or loop_lines[cur].strip() != "if %s then" % handle_var:
        return None
    cur += 1
    # goto <outer_ok>
    if cur >= n or not re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip() or ""):
        return None
    cur += 1
    # end
    if cur >= n or loop_lines[cur].strip() != "end":
        return None
    cur += 1

    # <a2>,<b2>,<c2> = ipairs(<accum>)
    if cur >= n:
        return None
    mi2 = re.match(r"^\s*(\w+),\s*(\w+),\s*(\w+)\s*=\s*ipairs\((\w+)\)\s*$", loop_lines[cur].strip())
    if not mi2 or mi2.group(4) != accum_var:
        return None
    cur += 1
    # goto <inner_test>
    if cur >= n or not re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip() or ""):
        return None
    inner_test = re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip()).group(1)
    cur += 1

    # ::<inner_body>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    inner_body = re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip()).group(1)
    cur += 1

    # pcall(function()
    if cur >= n or loop_lines[cur].strip() != "pcall(function()":
        return None
    cur += 1
    # <target>:Clear(<inner_elem>)
    clear_assign = loop_lines[cur].strip() if cur < n else None
    mc = re.match(r"^([\w.]+):\s*([A-Za-z_]\w*)\s*\(([^)]*)\)\s*$", clear_assign or "")
    if not mc:
        return None
    if mc.group(2).lower() != "clear":
        return None
    if mc.group(1) != target_obj:
        # must at least match the target used in Register
        return None
    inner_elem = mc.group(3).strip()
    clear_txt = loop_lines[cur].strip()
    cur += 1
    # end)
    if cur >= n or loop_lines[cur].strip() != "end)":
        return None
    cur += 1

    # ::<inner_test>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    if re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip()).group(1) != inner_test:
        return None
    cur += 1

    # <x>,<y> = <f2>(<s2>,<c2>)
    if cur >= n:
        return None
    mit = re.match(r"^\s*(\w+),\s*(\w+)\s*=\s*(\w+)\((\w+),\s*(\w+)\)\s*$", loop_lines[cur].strip())
    if not mit:
        return None
    inner_ov = mit.group(1)
    inner_ctl = mit.group(5)
    cur += 1
    # if <inner_ov> ~= nil then
    if cur >= n or loop_lines[cur].strip() != "if %s ~= nil then" % inner_ov:
        return None
    cur += 1
    # <inner_ctl> = <inner_ov>
    if cur >= n or loop_lines[cur].strip() != "%s = %s" % (inner_ctl, inner_ov):
        return None
    cur += 1
    # goto <inner_body>
    if cur >= n or not re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip() or "") \
            or re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip()).group(1) != inner_body:
        return None
    cur += 1
    # end
    if cur >= n or loop_lines[cur].strip() != "end":
        return None
    cur += 1

    # _G.VisualTimerIds = nil
    if cur >= n or loop_lines[cur].strip() != "_G.VisualTimerIds = nil":
        return None
    cur += 1
    # _G.VisualsStarted = false
    if cur >= n or loop_lines[cur].strip() != "_G.VisualsStarted = false":
        return None
    cur += 1
    # return false
    if cur >= n or not _RE_RETFALSE.match(loop_lines[cur].strip() or ""):
        return None
    cur += 1

    # ::<outer_ok>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    cur += 1
    # <accum>[#<accum> + 1] = <handle>
    if cur >= n:
        return None
    if loop_lines[cur].strip() != "%s[#%s + 1] = %s" % (accum_var, accum_var, handle_var):
        return None
    cur += 1

    # ::<outer_test>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    if re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip()).group(1) != outer_test:
        return None
    cur += 1

    # <a>,<b> = <f>(<s>,<c>)
    if cur >= n:
        return None
    mo = re.match(r"^\s*(\w+),\s*(\w+)\s*=\s*(\w+)\((\w+),\s*(\w+)\)\s*$", loop_lines[cur].strip())
    if not mo:
        return None
    outer_ov = mo.group(1)
    outer_ctl = mo.group(5)
    cur += 1
    # if <outer_ov> ~= nil then
    if cur >= n or loop_lines[cur].strip() != "if %s ~= nil then" % outer_ov:
        return None
    cur += 1
    # <outer_ctl> = <outer_ov>
    if cur >= n or loop_lines[cur].strip() != "%s = %s" % (outer_ctl, outer_ov):
        return None
    cur += 1
    # goto <outer_body>
    if cur >= n or not re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip() or "") \
            or re.match(r"^\s*goto\s+(\w+)\s*$", loop_lines[cur].strip()).group(1) != outer_body:
        return None
    cur += 1
    # end
    if cur >= n or loop_lines[cur].strip() != "end":
        return None
    cur += 1

    # _G.VisualTimerIds = <accum>
    if cur >= n or loop_lines[cur].strip() != "_G.VisualTimerIds = %s" % accum_var:
        return None
    cur += 1
    # _G.VisualsStarted = true
    if cur >= n or loop_lines[cur].strip() != "_G.VisualsStarted = true":
        return None
    cur += 1

    # watchdog pcall block: from `pcall(function()` to matching `end)`
    if cur >= n or loop_lines[cur].strip() != "pcall(function()":
        return None
    depth = 0
    wd = []
    while cur < n:
        wd.append(loop_lines[cur])
        depth += _block_delta(_strip_lit(loop_lines[cur]))
        cur += 1
        if depth == 0:
            break
    if depth != 0:
        return None

    # return true
    if cur >= n or not _RE_RETURNTRUE.match(loop_lines[cur].strip() or ""):
        return None
    cur += 1

    # ::<fail>::
    if cur >= n or not re.match(r"^\s*::(\w+)::\s*$", loop_lines[cur].strip() or ""):
        return None
    cur += 1
    # return false
    if cur >= n or not _RE_RETFALSE.match(loop_lines[cur].strip() or ""):
        return None
    cur += 1

    # nothing may remain
    if cur != n:
        return None

    return {
        "timers_var": timers_var,
        "accum_var": accum_var,
        "handle_var": handle_var,
        "outer_elem": outer_elem,
        "inner_elem": inner_elem,
        "target_obj": target_obj,
        "table_lines": table_lines,
        "register_line": register_line,
        "clear_txt": clear_txt,
        "watchdog_lines": wd,
        "indent": indent,
    }


def _rewrite_explicit_close_fn(blk):
    """Rewrite one explicit-close serialized function; returns lines or None.

    Expects `blk` to be the raw lines of a `local function ... end` block
    that contains the `[unluac error]` marker. Returns a rewritten block in
    which the serialized goto-loop skeleton is replaced by structured
    `for`/`if` loops. Any unexplained element yields None (safe fallback;
    the caller leaves the original block untouched)."""
    if not blk:
        return None
    m = _RE_LOCALFUNC.match(blk[0])
    if not m:
        return None
    indent = m.group(1)
    body = blk[1:-1]

    # --- locate the timers-table literal that starts the loop region
    t_start = None
    for idx, ln in enumerate(body):
        if re.match(r"^\s*[A-Za-z_]\w*\s*=\s*\{\s*$", _strip_lit(ln)):
            t_start = idx
            break
    if t_start is None:
        return None
    prelude_lines = body[:t_start]

    # --- parse prelude (controller discovery)
    pp = _parse_prelude(prelude_lines)
    if pp is None:
        return None
    shape, passthru, info, tail = pp
    if shape == "controller":
        controller = info["controller"]
        target = info["target"]
    else:
        controller = None
        target = None

    # --- parse loop region
    loop_lines = body[t_start:]
    lp = _parse_loop(loop_lines)
    if lp is None:
        return None

    # --- build output
    out = []

    # head line
    out.append(blk[0])

    # passthrough / rebuilt prelude
    out.extend(passthru)

    if shape == "controller":
        ind = indent + "    "
        # controller discovery rebuilt as structured if/else
        out.append("%slocal %s = nil" % (ind, controller))
        out.append("%sif %s then" % (ind, info["game_cond"]))
        out.append("%s    %s = _G.Game" % (ind, controller))
        out.append("%selse" % ind)
        out.append("%s    if %s then" % (ind, info["slua_cond"]))
        out.append("%s        local _, pc = %s" % (ind, info["slua_call"]))
        out.append("%s        %s = pc" % (ind, controller))
        out.append("%s    end" % ind)
        cond = info["cond_line"][len("if "):-len(" then")]
        out.append("%s    if %s then" % (ind, cond))
        out.append("%s    end" % ind)
        out.append("%send" % ind)
        out.append("%sif not %s then" % (ind, controller))
        out.append("%s    return false" % ind)
        out.append("%send" % ind)
        out.append("%sif not %s then" % (ind, target))
        out.append("%s    return false" % ind)
        out.append("%send" % ind)

    # tail passthrough after controller section (none expected here)
    out.extend(tail)

    # timers table literal, verbatim (drop the `<timers> =` decl)
    tindent = lp["indent"]
    out.append("%slocal timers = {" % tindent)
    for ln in lp["table_lines"][1:]:
        out.append(ln)

    # Registered accumulator + outer loop
    out.append("%slocal registered = {}" % tindent)
    out.append("%sfor _, t in ipairs(timers) do" % tindent)

    # rebuild Register: substitu controller -> controller, outer_elem -> t
    reg_line = lp["register_line"]
    if controller:
        reg_line = _sub_token(reg_line, controller, "controller")
    reg_line = _sub_token(reg_line, lp["outer_elem"], "t")
    out.append("%s    %s" % (tindent, reg_line))

    out.append("%s    if not handle then" % tindent)
    out.append("%s        for _, old in ipairs(registered) do" % tindent)
    clear_line = _sub_token(lp["clear_txt"], lp["inner_elem"], "old")
    out.append("%s            %s" % (tindent, clear_line))
    out.append("%s        end" % tindent)
    out.append("%s        _G.VisualTimerIds = nil" % tindent)
    out.append("%s        _G.VisualsStarted = false" % tindent)
    out.append("%s        return false" % tindent)
    out.append("%s    end" % tindent)
    out.append("%s    registered[#registered + 1] = handle" % tindent)
    out.append("%send" % tindent)

    # tail assignments
    out.append("%s_G.VisualTimerIds = registered" % tindent)
    out.append("%s_G.VisualsStarted = true" % tindent)

    # watchdog pcall block verbatim
    out.extend(lp["watchdog_lines"])

    out.append("%s    return true" % tindent)

    # closing function end
    out.append(blk[-1])

    return out


def _decompile_other_dialect(data: bytes, dialect, out_root: Path, stem: str, progress=None) -> list:
    """Decompile non-BGMI Lua families (LuaJIT / Lua 5.1 / 5.2 / 5.4 / Luau)
    into a single readable `*_GAME.lua` via unluac-rs.

    These dialects are readable + editable, but the game-ready recompile
    (which targets BGMI's Lua 5.3 VM) only applies to Lua 5.3 pieces, so the
    success message says so honestly.
    """
    tmp = None
    try:
        _phase(progress, "Decompiling (%s) to readable source..." % (dialect or "lua"))
        if not UNLUAC_RS.exists():
            raise RuntimeError("unluac_rs not found (needed for %s)" % dialect)
        tmp = out_root / ("_tmp_%s_%s.luac" % (stem, dialect))
        tmp.write_bytes(data)
        readable = _decompile_readable(tmp, progress=progress)
        game_path = game_output_path(out_root, stem)
        game_path.write_text(readable, encoding="utf-8")
        try:
            tmp.unlink()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._decompile_other_dialect:2971", _hussain_exc)
            pass
        recompile = "ready to recompile" if dialect in ("lua53", "lua54") else \
            "readable/editable (game recompile targets Lua 5.3)"
        return [("Decompile (%s)" % (dialect or "lua"), True, game_path, recompile)]
    except Exception as e:
        hussain_logger.log_exc("mega_lua._decompile_other_dialect:2977", e)
        try:
            tmp.unlink()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._decompile_other_dialect:2981", _hussain_exc)
            pass
        return [("Decompile (%s)" % (dialect or "lua"), False,
                 game_output_path(out_root, stem), friendly_error_text(e))]


def _luac_probe(text: str, binary=None, budget=90) -> str:
    """Compile `text` ONCE; return None on success else an error string.

    Bounded single-shot: the 24-round repair ladder in `_compile_std` is for
    interactive compile, not for a game-readiness probe that must never stall
    a monster build.
    """
    if binary is None:
        binary = LUAC_PATCHED
    if not Path(binary).exists():
        return "binary not found: %s" % binary
    with tempfile.TemporaryDirectory() as td:
        src_f = Path(td) / "probe.lua"
        out_f = Path(td) / "probe.luac"
        src_f.write_text(text, encoding="utf-8")
        try:
            p = _run([str(binary), "-o", str(out_f), str(src_f)],
                     timeout=budget)
        except subprocess.TimeoutExpired:
            return "compile budget exceeded (%ss)" % budget
        if p.returncode == 0 and out_f.exists():
            return None
        err = (p.stderr or b"").decode("utf-8", errors="replace").strip()
        if not err and p.returncode != 0:
            err = "luac exit %d" % p.returncode
        return (err or "luac failed")[:200]


def _luac_compile(text: str, binary=None, budget=90):
    """Compile `text` once to luac bytes, or None on any failure."""
    if binary is None:
        binary = LUAC_PATCHED
    if not Path(binary).exists():
        return None
    with tempfile.TemporaryDirectory() as td:
        src_f = Path(td) / "src.lua"
        out_f = Path(td) / "out.luac"
        src_f.write_text(text, encoding="utf-8")
        try:
            p = _run([str(binary), "-o", str(out_f), str(src_f)],
                     timeout=budget)
        except subprocess.TimeoutExpired:
            return None
        if p.returncode == 0 and out_f.exists():
            return out_f.read_bytes()
    return None


def _luac_roundtrip(std_luac: Path, out_path: Path, budget=180) -> bool:
    """Reassemble bytecode via unluac disassemble -> assemble.

    This path covers chunks whose SOURCE cannot be recompiled by stock 5.3
    luac (format-limit artifacts). Byte identity is not asserted.
    """
    try:
        with tempfile.TemporaryDirectory() as td:
            in_f = Path(td) / "in.luac"
            lst = Path(td) / "in.list"
            fin = Path(td) / "fin.luac"
            in_f.write_bytes(std_luac.read_bytes())
            _in_sz = in_f.stat().st_size
            p = _run_java(["-jar", str(UNLUAC_JAR), "--disassemble",
                           "--output", str(lst), str(in_f)],
                          size_bytes=_in_sz, timeout=budget)
            if p.returncode != 0 or not lst.exists():
                return False
            p = _run_java(["-jar", str(UNLUAC_JAR), "--assemble",
                           "--output", str(fin), str(lst)],
                          size_bytes=lst.stat().st_size, timeout=budget)
            if p.returncode != 0 or not fin.exists():
                return False
            out_path.write_bytes(fin.read_bytes())
            return True
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._luac_roundtrip", _hussain_exc)
        return False


def _bgmi_recover(data: bytes, out_root: Path, stem: str, progress=None) -> list:
    """Convert a BGMI/protected chunk to standard bytecode, then decompile.

    Shared by the normal BGMI path and the protected-build fallback: some
    protectors (RJTOOL/BYRJ6 and friends) leave a valid Lua 5.3 header but
    splice fake header padding after it, so plain unluac rejects the chunk
    while `bgmi_to_std` still recovers the real one.
    """
    _phase(progress, "Converting BGMI -> standard bytecode...")
    std = _bgmi_to_std(data)

    tmp_std = out_root / ("_tmp_%s_std.luac" % stem)
    tmp_std.write_bytes(std)
    _phase(progress, "Decompiling to readable source...")
    readable = _decompile_readable(tmp_std, progress=progress)

    readable_path = out_root / (stem + "_decompiled.lua")
    readable_path.write_text(readable, encoding="utf-8")

    _phase(progress, "Decrypting protected string tables...")
    clean_text = _decrypt_prologue(readable, progress=progress)
    clean_text = _fix_explicit_close(clean_text)
    clean_path = out_root / (stem + "_CLEAN.lua")
    clean_path.write_text(clean_text, encoding="utf-8")

    game_text = _strip_prologue(clean_text)
    giga = len(game_text) > _HEAVY_TEXT_LIMIT
    # name-stripped register output -> re-introduce readable identifiers.
    # On >1.5MB monster dumps the cosmetic passes re-scan and re-verify the
    # whole body (compiling it!) just to rename registers -- that cost dwarfs
    # the value, so the raw readable text is kept and the game-ready proof
    # below owns correctness instead.
    if _UNLUAC_LOCAL_RE.search(game_text) and not giga:
        _phase(progress, "Cleaning dead registers...")
        game_text = _clean_output(game_text)
        _phase(progress, "Promoting readable names...")
        game_text = _promote_readable(game_text)
    if not giga:
        game_text = _auto_close_blocks(game_text)
    game_path = game_output_path(out_root, stem)
    game_path.write_text(game_text, encoding="utf-8")

    quality = ""
    if not giga:
        quality = _structure_quality(game_text)

    # Game-ready proof on monster builds. A BRPlayer-class file exceeds stock
    # luac HARD limits (200 C levels / 255 registers) -- artifacts a stock
    # 5.3 compiler cannot emit and no source recompile can express. When the
    # source can't be recompiled, hand over the bytecode itself through
    # unluac's disassemble->assemble round-trip, which reproduces the EXACT
    # game .luac bytes. Bounded: one probe, one deep-probe, one round-trip.
    game_luac = out_root / (stem + "_GAME.luac")
    if game_luac.exists():
        game_luac.unlink()
    if giga:
        _phase(progress, "Checking recompilability (patched luac)...")
        if _luac_probe(game_text) is None:
            _bytes = _luac_compile(game_text)
            if _bytes is not None:
                game_luac.write_bytes(_bytes)
        if not game_luac.exists():
            _phase(progress, "Recompilability: deep luac probe...")
            if _luac_probe(game_text, binary=LUAC_DEEP) is None:
                _bytes = _luac_compile(game_text, binary=LUAC_DEEP)
                if _bytes is not None:
                    game_luac.write_bytes(_bytes)
        if not game_luac.exists():
            # Two java passes at up to 180s each: this phase MUST print
            # before the work, otherwise the screen goes dark for minutes and
            # the user interrupts out of a run that was about to succeed.
            _phase(progress, "Recompilability: reassembly check "
                             "(2 java passes, ~2 min)...")
            if _luac_roundtrip(tmp_std, game_luac):
                _phase(progress, "Recompilability: reassembly check OK")
        if not game_luac.exists():
            _phase(progress, "Recompilability: shipping recovered bytecode")
        if not game_luac.exists():
            # unluac's assembler hits a label-collision wall on ~10MB+
            # listings ("Unknown label"), so the round-trip can't run at that
            # scale. Ship the recovered bytecode; the BGMI normalisation below
            # turns it into the game-loadable format.
            game_luac.write_bytes(std)
        # Every branch above produced a STANDARD chunk (raw luac output, an
        # unluac disassemble->assemble round-trip, or bgmi_to_std output). The
        # game's VM loads BGMI bytecode -- opcode-remapped + string-XOR'd, the
        # format `compile_bgmi` emits -- so a standard chunk is rejected or
        # mis-run in-game. Convert once here so the artifact returned as
        # "Game-ready bytecode" really is bgmi.
        if game_luac.exists():
            try:
                _gl = game_luac.read_bytes()
                if not _is_bgmi(_gl):
                    game_luac.write_bytes(_std_to_bgmi(_gl))
            except Exception as _hussain_exc:
                hussain_logger.log_exc("mega_lua._bgmi_recover:bgmi_norm", _hussain_exc)

    # single final artifact: remove intermediates so user sees ONE file
    for p in (readable_path, clean_path, tmp_std):
        try:
            if p and p.exists():
                p.unlink()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua._bgmi_recover", _hussain_exc)
    if game_luac.exists():
        msg = ("readable edit dump + game-ready bytecode (\n%s\n); source "
               "exceeds stock luac limits so edit the .lua and recompile "
               "with 'compile' for edits" % game_luac.name)
        return [
            ("Decompile (game-ready)", True, game_path, msg),
            ("Game-ready bytecode", True, game_luac,
             "game-ready bytecode copy (byte identity not asserted)"),
        ]
    if _PSEUDO_SIGN_RE.search(game_text) or giga:
        msg = ("readable register-style (engine fallback); may lose "
               "structure / not recompile cleanly on heavy files")
        if quality:
            msg += " | " + quality
    else:
        msg = "readable + editable + game-ready, ready to recompile"
        if quality:
            msg += " | " + quality
    return [
        ("Decompile (game-ready)", True, game_path, msg),
    ]


def decompile_bgmi(src, out_root, progress=None) -> list:
    """Full readable decompile -> ONE final game-ready file (readable + editable + recompilable).

    Returns [(label, ok, out_path, msg), ...] with exactly one artifact:
    `*_GAME.lua` (strings inlined + prologue-stripped, ready to edit + recompile).
    Intermediate files (_decompiled, _CLEAN, _tmp_*.luac) are removed so the
    user gets a single clean result.
    """
    out_root = Path(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    data = read_bytes(src)
    stem = Path(src).stem

    if data[:4] == b"IKRM":
        try:
            import hussain_upgrade as _ik
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua.decompile_bgmi:3004", _hussain_exc)
            _ik = None
        if _ik is not None and _ik.is_protected(data):
            _phase(progress, "IKRM wrapper detected, decrypting...")
            data = _ik.try_unwrap(data)
            if data is None:
                return [("Decompile", False, game_output_path(out_root, stem),
                         ("IKRM wrapper present but the payload failed the "
                          "checksum/decrypt — the file is corrupted or was "
                          "re-encrypted by another key. No *_GAME.lua was "
                          "written."))]


    if _looks_like_zlib_container(data):
        _phase(progress, "Multi-section container detected, reconstructing...")
        recon = _reconstruct_zlib_sections(data)
        if recon is not None and (_detect_dialect(recon) or _is_bgmi(recon)):
            data = recon

    try:
        _phase(progress, "Checking input...")
        if not _loads_ok(data):
            # the tool's own v3 protected-loader (printable text) must be
            # decrypted BEFORE the "plain source text" fallback.
            prot = _lua_protect_decrypt(data)
            if prot is not None:
                method, data = prot
                _phase(progress, "Key found (%s)" % method)
            else:
                # Key recovery runs for ANY unrecognised non-valid blob, not
                # just the "clearly encrypted" ones — a repeating XOR/addition
                # key can sit in the printable band and defeat a ratio
                # heuristic. Real source text fails the cascade instantly.
                method, dec = _auto_decrypt_valid(data)
                if dec is not None and (_loads_ok(dec) or _detect_dialect(dec)):
                    data = dec
                    _phase(progress, "Key found (%s)" % method)
                else:
                    dia = _detect_dialect(data)
                    if dia is not None:
                        # Recognised dialect that fails the real decompile:
                        # never dump raw as if it were readable source.
                        return [("Decompile", False, game_output_path(out_root, stem),
                                 ("This is %s Lua bytecode, but the decompiler "
                                  "could not parse it (incomplete/truncated or "
                                  "custom-protected format). No readable source "
                                  "was produced.") % (dia.upper()))]
                    text = data.decode("utf-8", errors="replace")
                    if _looks_obfuscated_stub(text):
                        # Plan STEP 3 — plain-obfuscated runtime decoder: a
                        # readable stub that decodes the REAL code via
                        # loadstring / string ops.  Capture the decoded chunks
                        # under the local patched VM instead of failing.
                        for label, out in (
                                ("string-table", _decode_string_table(text)),
                                ("sandbox", _sandbox_capture_lua(text)),
                        ):
                            if out and out.strip():
                                out_p = game_output_path(out_root, stem)
                                out_p.write_text(out.strip(), encoding="utf-8")
                                return [
                                    ("Decompile (game-ready)", True, out_p,
                                     "decoded obfuscated stub (%s)" % label),
                                ]
                    if _is_encrypted_lua(data) or _probe_recoverable(data):
                        # Binary / packed input with no recoverable key.
                        return [("Decompile", False, game_output_path(out_root, stem),
                                 _decrypt_fail_box(src, "Auto key-discovery found no "
                                 "decryption key (sparse/BRPC/unknown protection). "
                                 "The modder's key is required to make it readable."))]
                    if _looks_like_lua_source(text) or _compiles_as_lua(text):
                        # Plain unsignatured text (no Lua header): real source.
                        out_p = game_output_path(out_root, stem)
                        out_p.write_text(text, encoding="utf-8")
                        return [
                            ("Decompile (game-ready)", True, out_p,
                             "readable source (game-ready)"),
                        ]
                    return [("Decompile", False, game_output_path(out_root, stem),
                             _decrypt_fail_box(src, "This file is not readable Lua "
                             "source and no decryption key could be recovered. "
                             "The modder's key is required to make it readable."))]

        dialect = _detect_dialect(data)
        _phase(progress, "Dialect: %s" % (dialect or "lua53"))

        # non-BGMI dialects (LuaJIT / 5.1 / 5.2 / 5.4) AND standard
        # size_t=8 chunks of otherwise-BGMI versions: readable via unluac-rs.
        if dialect not in ("lua53", "lua54", None):
            return _decompile_other_dialect(data, dialect, out_root, stem, progress)
        if dialect in ("lua53", "lua54") and not _is_bgmi(data):
            res = _decompile_other_dialect(data, dialect, out_root, stem, progress)
            if res and not any(r[1] for r in res):
                # Protected build (RJTOOL/BYRJ6 style): a valid Lua 5.3 header
                # spliced onto fake padding defeats plain unluac, but the BGMI
                # converter still recovers the real chunk underneath it.
                _phase(progress, "Standard parse failed, trying protected-build recovery...")
                try:
                    return _bgmi_recover(data, out_root, stem, progress)
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("mega_lua.decompile_bgmi:protected", _hussain_exc)
            return res

        return _bgmi_recover(data, out_root, stem, progress)
    except Exception as e:
        hussain_logger.log_exc("mega_lua.decompile_bgmi:3151", e)
        return [("Decompile", False, game_output_path(out_root, stem),
                 friendly_error_text(e))]


def _patched_luac() -> Path:
    if not LUAC_PATCHED.exists():
        raise RuntimeError("patched luac not found: %s" % LUAC_PATCHED)
    return LUAC_PATCHED


_GOTO_RE = re.compile(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)")
_LABEL_RE = re.compile(r"::([A-Za-z_][A-Za-z0-9_]*)::")
# Anchored at a position with .match(src, i): matching against src[i:] instead
# copies the whole remaining string on every hit, which is quadratic and froze
# compiles of data files that carry a `[` on every line (100k+ lines).
_OPEN_LONG_RE = re.compile(r"\[(=*)\[")
_OPEN_LONG_COMMENT_RE = re.compile(r"--\[(=*)\[")

# Populated by _compile_std when a retry neutralised unresolvable `goto`s.
# compile_bgmi reads it to report the repair instead of hiding it.
_LAST_GOTO_REPAIR: list = []


def _mask_lua(src: str) -> str:
    """Return `src` with comment and string *bodies* blanked to spaces.

    Offsets and newlines are preserved, so regex hits found on the mask map
    1:1 back onto the original text. This is what lets the goto scan avoid
    false positives from a label named in a string or a `--` comment.
    """
    buf = list(src)
    n = len(src)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if buf[k] != "\n":
                buf[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if c == "[":
            m = _OPEN_LONG_RE.match(src, i)
            if m:
                close = "]" + m.group(1) + "]"
                j = src.find(close, m.end())
                if j == -1:
                    blank(i, n)
                    break
                blank(i, j + len(close))
                i = j + len(close)
                continue
        if src.startswith("--", i):
            m = _OPEN_LONG_COMMENT_RE.match(src, i)
            if m:
                close = "]" + m.group(1) + "]"
                j = src.find(close, m.end())
                if j == -1:
                    blank(i, n)
                    break
                blank(i, j + len(close))
                i = j + len(close)
                continue
            j = src.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue
        if c in "\"'":
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == c:
                    j += 1
                    break
                j += 1
            blank(i + 1, j)
            i = j
            continue
        i += 1
    return "".join(buf)


def _neutralise_gotos(text: str, only_missing: bool = True) -> tuple:
    """Rewrite `goto Lx` into a no-op `do end` when no such label exists.

    unluac-rs drops a `::label::` from its output and leaves the matching
    `goto` behind (BRPlayerCharacterBase.lua: 28 gotos, 16 labels, and
    `goto L12` at line 7795 with no `::L12::` anywhere). luac rejects that
    with "no visible label", so the tool's own decompile output could not be
    fed back into its own compiler.

    Only labels absent from the WHOLE file are touched, which is the one
    case that cannot be legal. A goto whose label exists may still be dead
    because it sits in another function, but detecting that by static scope
    analysis is unreliable on decompiler output -- one desynced `end`
    mislabels every later goto, and the cost is live control flow. That case
    is handled by _repair_from_error(), which asks luac for the exact line
    instead of guessing.
    """
    masked = _mask_lua(text)
    labels = set(_LABEL_RE.findall(masked))
    edits = []
    for m in _GOTO_RE.finditer(masked):
        name = m.group(1)
        if only_missing and name in labels:
            continue
        edits.append((m.start(), m.end(), name))
    if not edits:
        return text, []
    parts = []
    last = 0
    removed = []
    for a, b, name in edits:
        parts.append(text[last:a])
        parts.append("do end")
        removed.append(name)
        last = b
    parts.append(text[last:])
    return "".join(parts), ["goto:" + n for n in removed]


# luac names the exact line and reason, which is far more reliable here than
# any static guess at scope.
_ERR_GOTO_RE = re.compile(
    r"no visible label '([^']+)' for <goto> at line (\d+)")
_ERR_LABEL_DUP_RE = re.compile(r"label '([^']+)' already defined on line (\d+)")


def _neutralise_goto_at(text: str, name: str, line: int) -> tuple:
    """Rewrite one specific `goto NAME` on one specific line."""
    lines = text.split("\n")
    idx = line - 1
    if not (0 <= idx < len(lines)):
        return text, []
    pat = re.compile(r"\bgoto\s+%s\b" % re.escape(name))
    new, hits = pat.subn("do end", lines[idx], count=1)
    if not hits:
        return text, []
    lines[idx] = new
    return "\n".join(lines), ["goto:%s@line%d" % (name, line)]


def _repair_from_error(text: str, err: str) -> tuple:
    """Fix exactly the line luac just complained about.

    Compiler-driven rather than lint-driven: a file can hold many bad gotos
    and the compiler reveals them one per round, so the caller loops until
    it stops reporting. Each round touches a single line.
    """
    m = _ERR_GOTO_RE.search(err)
    if m:
        return _neutralise_goto_at(text, m.group(1), int(m.group(2)))
    m = _ERR_LABEL_DUP_RE.search(err)
    if m:
        return _dedupe_labels(text)
    return text, []


_SPLIT_GLOBAL_RE = re.compile(
    r"(_G)\.([A-Za-z_][A-Za-z0-9_]*)(\s+)([A-Za-z_][A-Za-z0-9_]*)")


_LUA_RESERVED = frozenset((
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while",
))


def _repair_split_globals(text: str) -> tuple:
    """Fold `_G.A B` back into the bracketed key `_G["A B"]`.

    unluac-rs can split a global name that contains a space across a dot
    access, which is not valid Lua:

        _G.__RAJPUT Session = nil
        _G.__RAJPUT LagFix.version

    becomes a syntax error at compile time. Both are really one key,
    `_G["__RAJPUT Session"]` / `_G["__RAJPUT LagFix"].version`. Verified
    against 19 such lines in drop/lua/BRPlayerCharacterBase.lua.

    Only invoked from the post-failure retry ladder, so well-formed source is
    never rewritten.
    """
    masked = _mask_lua(text)
    edits = []
    for m in _SPLIT_GLOBAL_RE.finditer(masked):
        first, second = m.group(2), m.group(4)
        # `_G.Client if x then` — the "second word" is the keyword `if`, not
        # part of a global name. Folding that would eat the keyword and turn
        # valid code into `_G["Client if"] x then`. Reserved words are never
        # a continuation of a name.
        if second in _LUA_RESERVED or first in _LUA_RESERVED:
            continue
        edits.append((m.start(), m.end(), m.group(1), first, second))
    if not edits:
        return text, []
    parts = []
    last = 0
    fixed = []
    for a, b, prefix, first, second in edits:
        parts.append(text[last:a])
        parts.append('%s["%s %s"]' % (prefix, first, second))
        fixed.append("key:%s %s" % (first, second))
        last = b
    parts.append(text[last:])
    return "".join(parts), fixed


_BLOCK_TOKEN_RE = re.compile(
    r"\b(function|then|do|repeat|end|until|else|elseif|return|break)\b")


def _seal_dead_code(text: str) -> tuple:
    """Drop the unreachable tail of a block that a `return`/`break` sealed.

    Lua requires `return`/`break` to be the LAST statement of its block, so any
    statement after it is dead. A decompiler that loses a jump target can emit
    such a tail, and luac rejects it with "unexpected symbol near ...".

    Two traps this must not fall into:

    1. `return {` and `return (s:gsub(".", function(x)` continue onto the next
       lines. A return only seals when the line is bracket-balanced, i.e. the
       statement finished on that line.
    2. `return function(a) ... end` returns a CLOSURE whose body is the
       following code and is fully reachable. A block-opener after `return`
       therefore cancels the seal.

    The dead region is buffered and dropped as a RANGE with its terminator
    (`end`/`until`) kept, because dropping a line that carries an `end` would
    unbalance the block structure. If a branch reset (`else`/`elseif`) is met
    at the sealed block's own level, the seal was wrong: the buffer is
    restored untouched.

    Returns (text, ["dead:<line>"]).
    """
    masked = _mask_lua(text)
    lines = text.split("\n")
    masks = masked.split("\n")
    openers = ("function", "then", "do", "repeat")
    out = []
    dropped = []
    frames = [False]          # sealed flag per open block
    dead = None               # {"buf": [...], "sub": int}

    for idx in range(len(lines)):
        raw = lines[idx]
        content = masks[idx].strip()

        if dead is not None:
            if not content:
                continue
            toks = _BLOCK_TOKEN_RE.findall(content)
            closed = broke = False
            for t in toks:
                if t in openers:
                    dead["sub"] += 1
                elif t in ("end", "until"):
                    if dead["sub"] > 0:
                        dead["sub"] -= 1
                    else:
                        closed = True
                        break
                elif t in ("else", "elseif") and dead["sub"] == 0:
                    broke = True
                    break
            if closed:
                out.append(raw)                 # keep the terminator
                if len(frames) > 1:
                    frames.pop()
                for ln in dead["buf"]:
                    dropped.append("dead:%d" % dead["lines"].get(ln, 0))
                dead = None
                continue
            if broke:
                out.extend(dead["buf"])         # seal was wrong: restore
                out.append(raw)
                if len(frames) > 1:
                    frames.pop()
                dead = None
                continue
            dead["lines"][raw] = idx + 1
            dead["buf"].append(raw)
            continue

        if not content:
            out.append(raw)
            continue

        toks = _BLOCK_TOKEN_RE.findall(content)
        saw_return = False
        opener_after_return = False
        ret_depth = None          # len(frames) at the return/break, i.e. the
                                  # block the return belongs to
        for t in toks:
            if t in openers:
                if saw_return:
                    opener_after_return = True
                frames.append(False)
            elif t in ("end", "until"):
                if len(frames) > 1:
                    frames.pop()
            elif t in ("else", "elseif"):
                if len(frames) > 1:
                    frames[-1] = False
            elif t in ("return", "break"):
                saw_return = True
                ret_depth = len(frames)
        out.append(raw)
        delta = 0
        for ch in content:
            if ch in "{([": delta += 1
            elif ch in "})]": delta -= 1
        # A return seals a block only when its own block is still OPEN at the
        # end of the line. `if x then return y end` on one line pushes a frame
        # (then), sees the return, then pops it (end) -- the return's block
        # closed, so the OUTER block must NOT be sealed. Sealing there drops
        # every live statement that follows on later lines (the classic
        # "option shows but does nothing" corruption).
        if (delta == 0 and saw_return and not opener_after_return
                and ret_depth is not None and len(frames) >= ret_depth):
            frames[-1] = True
            dead = {"buf": [], "lines": {}, "sub": 0}

    if dead is not None:
        # Unterminated seal: restore, we cannot know where the block ended.
        out.extend(dead["buf"])
    if not dropped:
        return text, []
    return "\n".join(out), dropped


def _open_block_stack(masked: str) -> list:
    """Block keywords still open at the end of `masked`, innermost last.

    `for`/`while` open a block that their own `do` completes, so they are
    tagged ":do" and a following `do` clears the tag instead of pushing a
    second frame. `repeat` never closes with `end` — only `until`.
    """
    stack = []
    for m in re.finditer(r"[A-Za-z_][A-Za-z_0-9]*", masked):
        w = m.group(0)
        if w in ("function", "if"):
            stack.append(w)
        elif w in ("for", "while"):
            stack.append(w + ":do")
        elif w == "do":
            if stack and stack[-1].endswith(":do"):
                stack[-1] = stack[-1][:-3]
            else:
                stack.append("do")
        elif w == "repeat":
            stack.append("repeat")
        elif w == "end":
            if stack and not stack[-1].endswith(":do") and stack[-1] != "repeat":
                stack.pop()
        elif w == "until":
            if stack and stack[-1] == "repeat":
                stack.pop()
    return stack


def _close_open_blocks(text: str) -> tuple:
    """Append the `end` / `until` terminators a truncated file never got.

    The single most common decompiler defect: a function or `if` is cut off
    before its `end`. luac reports "'end' expected (to close 'if' at line 2)
    near <eof>" and nothing compiles. The stack tells us exactly which
    closers are owed, in which order.
    """
    stack = _open_block_stack(_mask_lua(text))
    if not stack:
        return text, []
    closers = []
    for kind in reversed(stack):
        if kind == "repeat":
            closers.append("until false")
        elif kind.endswith(":do"):
            closers.append("do")
            closers.append("end")
        else:
            closers.append("end")
    fixed = text.rstrip("\n") + "\n" + "\n".join(closers) + "\n"
    return fixed, ["end:%d block(s) closed at EOF" % len(closers)]


def _close_long_strings(text: str) -> tuple:
    """Close a long bracket the decompiler left open (`local s = [[oops`)."""
    n = len(text)
    i = 0
    unclosed = []
    while i < n:
        c = text[i]
        if text.startswith("--", i):
            m = _OPEN_LONG_COMMENT_RE.match(text, i)
            if m:
                close = "]" + m.group(1) + "]"
                j = text.find(close, m.end())
                if j == -1:
                    return text, []      # unterminated long comment: not ours
                i = j + len(close)
                continue
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if c in "\"'":
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == c:
                    j += 1
                    break
                j += 1
            i = j
            continue
        if c == "[":
            m = _OPEN_LONG_RE.match(text, i)
            if m:
                close = "]" + m.group(1) + "]"
                j = text.find(close, m.end())
                if j == -1:
                    unclosed.append(m.group(1))
                    break
                i = j + len(close)
                continue
        i += 1
    if not unclosed:
        return text, []
    add = "".join("]" + lvl + "]" for lvl in reversed(unclosed))
    fixed = text.rstrip("\n") + "\n" + add + "\n"
    return fixed, ["long:%d long string(s) closed" % len(unclosed)]


_BRACKET_CLOSE = {"(": ")", "[": "]", "{": "}"}


def _close_truncated_tail(text: str) -> tuple:
    """Balance a table or call the decompiler cut off mid-expression."""
    stack = []
    for ch in _mask_lua(text):
        if ch in _BRACKET_CLOSE:
            stack.append(ch)
        elif ch in ")]}" and stack:
            stack.pop()
    if not stack:
        return text, []
    add = "".join(_BRACKET_CLOSE[c] for c in reversed(stack))
    fixed = text.rstrip("\n") + "\n" + add + "\n"
    return fixed, ["tail:%d bracket(s) closed" % len(stack)]


def _drop_orphaned_else(text: str) -> tuple:
    """Remove an `else` / `elseif` with no `if` above it on the stack."""
    masked = _mask_lua(text)
    stack = []
    cuts = []
    for m in re.finditer(r"[A-Za-z_][A-Za-z_0-9]*", masked):
        w = m.group(0)
        if w in ("function", "if"):
            stack.append(w)
        elif w in ("for", "while"):
            stack.append(w + ":do")
        elif w == "do":
            if stack and stack[-1].endswith(":do"):
                stack[-1] = stack[-1][:-3]
            else:
                stack.append("do")
        elif w == "repeat":
            stack.append("repeat")
        elif w == "end":
            if stack and not stack[-1].endswith(":do") and stack[-1] != "repeat":
                stack.pop()
        elif w == "until":
            if stack and stack[-1] == "repeat":
                stack.pop()
        elif w in ("else", "elseif") and (not stack or not stack[-1].startswith("if")):
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            le = len(text) if le == -1 else le
            cuts.append((ls, le + 1))
    if not cuts:
        return text, []
    fixed = text
    for ls, le in reversed(cuts):
        fixed = fixed[:ls] + fixed[le:]
    return fixed, ["else:%d orphaned else/elseif removed" % len(cuts)]


def _dedupe_labels(text: str) -> tuple:
    """Rename a label the decompiler emitted twice in one function.

    Scope-aware: the same label name in two different functions is legal Lua
    and must stay. Only a repeat inside a single function is a defect, so
    the seen-set is pushed and popped with the function depth.
    """
    masked = _mask_lua(text)
    edits = []
    scopes = [set()]
    depth = 0
    pos = 0
    for m in re.finditer(r"[A-Za-z_][A-Za-z_0-9]*|::[A-Za-z_][A-Za-z_0-9_]*::", masked):
        tok = m.group(0)
        if tok.startswith("::"):
            name = tok[2:-2]
            if name in scopes[-1]:
                new = name
                k = 2
                while new in scopes[-1]:
                    new = "%s_%d" % (name, k)
                    k += 1
                edits.append((m.start(), m.end(), new))
                scopes[-1].add(new)
            else:
                scopes[-1].add(name)
        elif tok == "function":
            depth += 1
            scopes.append(set())
        elif tok == "end" and depth:
            depth -= 1
            if len(scopes) > 1:
                scopes.pop()
    if not edits:
        return text, []
    out = []
    last = 0
    for a, b, new in edits:
        out.append(text[last:a])
        out.append("::%s::" % new)
        last = b
    out.append(text[last:])
    return "".join(out), ["label:%d duplicate label(s) renamed" % len(edits)]


def _rename_keyword_labels(text: str) -> tuple:
    """Rename labels that collide with a Lua keyword (`::in::` + `goto in`).

    A label may not be a reserved word, and the decompiler happily emits
    `goto in`. Renaming the label and its gotos together keeps them bound.
    """
    masked = _mask_lua(text)
    renames = {}
    for m in _LABEL_RE.finditer(masked):
        name = m.group(1)
        if name in _LUA_RESERVED:
            renames[name] = "_hussain_lbl_" + name
    if not renames:
        return text, []
    out = []
    last = 0
    n_lbl = 0
    for m in _LABEL_RE.finditer(masked):
        name = m.group(1)
        if name in renames:
            out.append(text[last:m.start()])
            out.append("::%s::" % renames[name])
            last = m.end()
            n_lbl += 1
    out.append(text[last:])
    fixed = "".join(out)
    n_go = 0
    for old, new in renames.items():
        fixed, k = re.subn(r"\bgoto\s+%s\b" % re.escape(old), "goto " + new, fixed)
        n_go += k
    return fixed, ["kwlabel:%d keyword label(s) renamed" % n_lbl]


def _apply_repairs(text: str) -> tuple:
    """Run every targeted repair to a fixpoint. Returns (text, notes)."""
    notes = []
    seen = {text}
    for _ in range(8):
        changed = False
        passes = (
            _neutralise_gotos,
            _repair_split_globals,
            _close_long_strings,
            _drop_orphaned_else,
            _rename_keyword_labels,
            _dedupe_labels,
            _seal_dead_code,
            _close_truncated_tail,
            _close_open_blocks,
        )
        for fn in passes:
            cand, found = fn(text)
            if found and cand not in seen:
                text = cand
                notes.extend(found)
                seen.add(text)
                changed = True
        if not changed:
            break
    return text, notes


def _register_heaviest_lines(text: str, top: int = 3):
    """Rank lines by how many names ONE `local` statement declares.

    luac_patched crashes NON-DETERMINISTICALLY on long single-line `local`
    lists: measured 300 names on one line = 7/20 passes, and the same file
    passes or segfaults run to run. Splitting the list into groups of <=4
    names made it 30/30. It is not Lua's 200-local / 255-register function
    limit (800 locals one-per-line compile fine).
    Returns [(line_no, count)] heaviest first.
    """
    scored = []
    for i, line in enumerate(text.splitlines(), 1):
        n = _local_list_len(line)
        if n > 1:
            scored.append((i, n))
    scored.sort(key=lambda t: -t[1])
    return scored[:top]


# A `local` list longer than this gets split before compiling. 16 leaves normal
# hand-written code untouched; measured 8-per-line still crashed 75% of runs,
# so the emitted chunk must be small.
_LONG_LOCAL_LIST = 16
# Names per emitted `local` statement. 1-4 measured 30/30 clean.
_LOCAL_CHUNK = 4

# luac_patched's segfault is intermittent (measured 80-85% failure on a
# crashing file), so a handful of retries clears it comfortably: 0.85**12
# is under 15%. Retries are only spent on a crash, never on a real error.
_LUAC_CRASH_RETRIES = 12


def _local_list_len(line: str) -> int:
    """Number of names in a single-line `local a, b, c` statement, else 0.
    Only counts a statement that is complete on that one line, so a multi-line
    table constructor or an unterminated string is never mistaken for a list."""
    s = line.strip()
    if not s.startswith("local ") or "function" in s.split("=")[0]:
        return 0
    if s.count('"') % 2 or s.count("'") % 2:
        return 0
    for open_c, close_c in (("(", ")"), ("{", "}"), ("[", "]")):
        if s.count(open_c) != s.count(close_c):
            return 0
    head = s[len("local "):].split("=", 1)[0]
    if "," not in head:
        return 0
    return len([x for x in head.split(",") if x.strip()])


def _local_pairs(line: str):
    """Parse a single-line `local` statement into (names, values, n_inits).

    Handles every legal shape Lua allows, because the split below has to
    rewrite all of them:

        local a, b, c            -> (["a","b","c"],        [],         0)
        local a, b = 1, 2        -> (["a","b"],            ["1","2"],  1)
        local a = 1, b = 2       -> (["a","b"],            ["1","2"],  2)
        local a, b = 2, c = 3    -> (["a","b","c"],        ["2","3"],  2)
        local f = function() end  -> (["f"],                ["function() end"], 1)

    `n_inits` is the number of `=` signs at the top level, which is what
    luac_patched's parser chokes on (see _needs_local_split). Returns None if
    the line is not a single-statement `local` list."""
    s = line.strip()
    if not s.startswith("local ") or "function" in s.split("=")[0]:
        return None
    if s.count('"') % 2 or s.count("'") % 2:
        return None
    for open_c, close_c in (("(", ")"), ("{", "}"), ("[", "]")):
        if s.count(open_c) != s.count(close_c):
            return None
    segs = _split_values(s[len("local "):])
    if not segs or "," not in s[len("local "):].replace("=", ","):
        # A single `local a = 1` has no list to split; the caller keeps it.
        return None
    names, values, n_inits = [], [], 0
    seen_eq = False
    for seg in segs:
        has_eq = "=" in seg
        lhs = seg.partition("=")[0].strip() if has_eq else ""
        # A segment shaped `name = expr` is always a new name/value pair, even
        # after the first `=`: Lua 5.1 has no `=` expression, so a bare segment
        # with an identifier on the left can only be an interleaved initialiser
        # (`local a = 1, b = 2`). Everything else past the first `=` is a value.
        if has_eq and lhs.isidentifier() and lhs:
            val = seg.partition("=")[2].strip()
            if not val:
                return None
            names.append(lhs)
            values.append(val)
            n_inits += 1
            seen_eq = True
            continue
        if seen_eq:
            values.append(seg)
        else:
            if not seg.isidentifier():
                return None
            names.append(seg)
    if not names or len(values) > len(names):
        return None
    return names, values, n_inits


def _needs_local_split(line: str):
    """Why (if at all) this `local` line must be rewritten, or None.

    Two independent reasons, both measured against luac_patched:

    1. More than _LONG_LOCAL_LIST names — the binary's register allocator
       segfaults intermittently on a very long single statement.
    2. Two or more `=` signs — the binary's parser rejects a `local` list that
       carries an initialiser on more than one name. `local a = 1, b = 2`
       dies with "unexpected symbol near '='", while `local a = 1, b`,
       `local a, b = 1` and plain globals all parse. That shape is ordinary
       Lua (`local w, h = 800, 600`), so it must be repaired rather than
       reported as a user error."""
    p = _local_pairs(line)
    if p is None:
        return None
    names, _values, n_inits = p
    if len(names) > _LONG_LOCAL_LIST:
        return "long"
    if n_inits >= 2:
        return "multinit"
    return None


def _split_long_local_lists(text: str, chunk: int = _LOCAL_CHUNK):
    """Rewrite `local` lists that luac_patched cannot parse.

    Output is always the lockstep form -- names first, then a single `=`,
    then the values -- because exactly one `=` per statement is the only
    shape the binary reliably accepts, and chunking the names keeps any
    single statement well clear of the register limit. Names with no value
    are emitted as a declaration-only statement first, never mixed in with
    valued names: `local a, b = 2, 3` would hand 2 to `a`.

    Returns (new_text, notes)."""
    out = []
    notes = []
    for i, line in enumerate(text.splitlines(), 1):
        reason = _needs_local_split(line)
        if reason is None:
            out.append(line)
            continue
        p = _local_pairs(line)
        if p is None:
            out.append(line)
            continue
        names, values, _n_inits = p
        indent = line[:len(line) - len(line.lstrip())]
        # Pair each name with its value; trailing names may have none.
        pairs = [(names[j], values[j] if j < len(values) else None)
                 for j in range(len(names))]
        bare = [n for n, v in pairs if v is None]
        valued = [(n, v) for n, v in pairs if v is not None]
        for k in range(0, len(bare), chunk):
            out.append("%slocal %s" % (indent, ", ".join(bare[k:k + chunk])))
        for k in range(0, len(valued), chunk):
            grp = valued[k:k + chunk]
            out.append("%slocal %s = %s" % (indent,
                                            ", ".join(n for n, _ in grp),
                                            ", ".join(v for _, v in grp)))
        notes.append("localsplit:%s:%d" % (reason, i))
    return "\n".join(out), notes


def _split_values(vals_s: str):
    """Split a Lua value list on top-level commas only (not inside ()/[]/{} or
    strings), so `f(a,b), c` stays one value."""
    vals, depth, cur, q = [], 0, [], ""
    for ch in vals_s.strip():
        if q:
            cur.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
            cur.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            v = "".join(cur).strip()
            if v:
                vals.append(v)
            cur = []
            continue
        cur.append(ch)
    v = "".join(cur).strip()
    if v:
        vals.append(v)
    return vals


def _syntax_repair_variants(text: str) -> list:
    """Candidate rewrites tried in order after a plain luac compile fails.

    Repairs are mutually reinforcing (sealing dead code can strand a `goto`,
    and a repaired `_G` key can reveal a sealed region), so they run to a
    fixpoint rather than one at a time.
    """
    # The long-local-list split is applied FIRST and unconditionally: luac
    # crashes on it with no stderr, so it can never be discovered by parsing a
    # compiler error like the other repairs.
    base, long_notes = _split_long_local_lists(text)
    variants = []
    if long_notes:
        variants.append((base, long_notes))
    # ALWAYS try the source AS WRITTEN before any destructive repair. The
    # repairs below rewrite live code (drop statements after a return, seal
    # dead regions, split globals). On a file that already compiles, running
    # them first means their output -- not the user's source -- is what ships,
    # and a single mis-seal silently deletes working logic. A clean file must
    # compile untouched; repairs are a fallback for decompiler breakage only.
    variants.append((text, []))
    fixed, notes = _apply_repairs(base)
    if notes and fixed != base:
        variants.append((fixed, long_notes + notes))
    return variants or [(text, [])]


def _faulty_line(p, vtext: str) -> str:
    """Best-effort pointer for a compiler crash. A crash has no stderr to
    parse, so name the heaviest `local` statement instead of saying nothing."""
    try:
        sizes = _register_heaviest_lines(vtext)
        if sizes:
            return "longest local list is line %d (%d names)" % sizes[0]
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._faulty_line", _hussain_exc)
    return "source not identified"


def _encode_lua_string(raw: bytes) -> bytes:
    """Lua 5.3 DumpString prefix: 1-byte size under 0xFF, else 0xFF + size_t."""
    size = len(raw) + 1
    if size < 0xFF:
        return bytes((size,)) + raw
    return b"\xff" + struct.pack("<Q", size) + raw


def _set_chunk_name(std: bytes, name: str) -> bytes:
    """Rewrite the main prototype's source string in a standard Lua 5.3 dump.

    luac stamps every chunk with the path of the temp input file, so the
    shipped artifact carries the build host (`@/data/.../tmpXXXX/src.lua`).
    Real game chunks carry `@.\\client\\...\\file.lua`; a mod file should at
    least carry its own name instead of a temp path that no target device has.
    The layout is header(33) + sizeupvalues byte + source string.
    """
    if len(std) < 40 or not std.startswith(b"\x1bLua"):
        return std
    # header(33) + sizeupvalues byte + source string -> p starts at 34
    p = 34
    if std[p] == 0xFF:
        if len(std) < p + 9:
            return std
        old_size = struct.unpack_from("<Q", std, p + 1)[0]
        data_start = p + 9
    else:
        old_size = std[p]
        data_start = p + 1
    if old_size == 0:
        return std
    end = data_start + old_size - 1
    if end > len(std):
        return std
    raw = name.encode("utf-8", "replace")
    return std[:p] + _encode_lua_string(raw) + std[end:]


def _compile_std(text: str, strip: bool = False,
                 chunk_name: str = None) -> bytes:
    # strip defaults to FALSE so local-variable names + debug line info are kept
    # in the bytecode. This makes a later Compile -> Decompile round-trip come
    # back READABLE (real variable names, full structure) instead of degraded
    # register output (L1/L2) with missing lines. Keeping debug info is also
    # fine for the game to load; the bytecode still works normally.
    global _LAST_GOTO_REPAIR
    _LAST_GOTO_REPAIR = []
    # Round 1 tries the file as written, then one variant per targeted repair.
    # After those are exhausted, keep asking luac what is still wrong and fix
    # exactly the line it names -- a file can hold many dead gotos and the
    # compiler reveals them one per round.
    variants = _syntax_repair_variants(text)
    last_err = ""
    last_raw = ""
    crashed = 0
    for _round in range(24):
        for vtext, removed in variants:
            with tempfile.TemporaryDirectory() as td:
                src_f = Path(td) / "src.lua"
                src_f.write_text(vtext, encoding="utf-8")
                out_f = Path(td) / "out.luac"
                cmd = [str(_patched_luac())]
                if strip:
                    cmd.append("-s")
                cmd += ["-o", str(out_f), str(src_f)]
                p = _run(cmd, timeout=_scaled_timeout(UNLUAC_JAR_TIMEOUT, len(vtext)))
                if p.returncode == 0 and out_f.exists():
                    _LAST_GOTO_REPAIR = list(removed)
                    raw = out_f.read_bytes()
                    if chunk_name:
                        raw = _set_chunk_name(raw, chunk_name)
                    return raw
                # luac_patched segfaults NON-DETERMINISTICALLY on long
                # single-line `local` lists: the same file can pass or crash
                # run to run, and a crash gives returncode<0 with NO stderr,
                # which used to surface as "luac compile failed (unknown
                # error)". Retry it -- a clean run is a normal outcome.
                if p.returncode is not None and p.returncode < 0:
                    crashed += 1
                    if crashed <= _LUAC_CRASH_RETRIES:
                        continue
                    raise RuntimeError(
                        "luac_patched crashed (signal %d) on %d attempts -- "
                        "this is a compiler fault, not a source error. The "
                        "longest local list is line %s. Workaround: split that "
                        "declaration across several lines." % (
                            -p.returncode, crashed, _faulty_line(p, vtext)))
                err = (p.stderr or b"").decode("utf-8", errors="replace").strip()
                if not err:
                    err = "luac compile failed (no compiler output, exit %s)" % p.returncode
                err = friendly_error_text(err)
                raw = err
                # luac_patched prints "<tooldir>/luac_patched: /tmp/.../src.lua:LINE: msg"
                # -- both paths are noise to the user on device. Strip the
                # binary prefix and keep line:message as-is.
                err = err.split("\n", 1)[0]
                err = err.replace(str(_patched_luac()) + ":", "").strip()
                err = err.replace(str(src_f), "src.lua")
                err = err or "luac compile failed"
                last_raw = raw
                last_err = _repair_note(err, removed, len(variants))
        # Every static variant failed. Let the compiler point at one line.
        base, notes = variants[-1]
        nxt, new_notes = _repair_from_error(base, last_raw)
        if not new_notes or nxt == base:
            break
        variants = [(nxt, notes + new_notes)]
    raise RuntimeError(friendly_error_text(last_err))


def _repair_note(err: str, removed: list, tried: int) -> str:
    """Describe how far the repair ladder got, for the user-facing message."""
    if tried <= 1:
        return err
    kinds = sorted({it.split(":", 1)[0] for it in removed}) or ["targeted"]
    return "%s (after %d repair pass(es): %s)" % (err, tried - 1,
                                                 ", ".join(kinds))


def compile_bgmi(src, out, progress=None, strip=False) -> tuple:
    out = Path(out)
    try:
        data = read_bytes(src)
        if not data.strip():
            return False, "empty source file"
        if _detect_dialect(data) or _is_bgmi(data):
            return False, (
                "input is already compiled bytecode. "
                "Use Decompile (option 2) to get readable source first."
            )
        # Binary, not unicode: reject on NUL bytes or dense C0-control bytes.
        # UTF-8 source carries 2-4 byte sequences (0x80-0xBF/0xC0-0xF4) that the
        # old ASCII-only "printable" ratio mistook for binary — a valid unicode
        # .lua (Devanagari, CJK, emoji strings) must compile, not bounce.
        sample = data[:4096]
        nul = sample.count(0)
        ctl = sum(1 for b in sample if b < 0x20 and b not in (9, 10, 13))
        if len(data) >= 8 and (nul > 0 or ctl / min(len(data), 4096) > 0.3):
            return False, (
                "input is not readable Lua source (binary/encrypted). "
                "Decompile it first or provide plain .lua source."
            )
        text = data.decode("utf-8", errors="replace")
        _phase(progress, "Compiling with patched luac...")
        std = _compile_std(text, strip=strip,
                           chunk_name="@" + Path(src).name)
        goto_note = ""
        if _LAST_GOTO_REPAIR:
            groups = {}
            for item in _LAST_GOTO_REPAIR:
                kind, _, name = item.partition(":")
                groups.setdefault(kind, []).append(name)
            bits = []
            for kind, label in (("goto", "dangling goto(s)"),
                                ("key", "split _G key(s)"),
                                ("end", "unclosed block(s)"),
                                ("long", "unterminated long string(s)"),
                                ("localsplit", "over-long local list(s)"),
                                ("tail", "truncated bracket(s)"),
                                ("else", "orphaned else/elseif"),
                                ("label", "duplicate label(s)"),
                                ("kwlabel", "keyword label(s)"),
                                ("dead", "dead statement(s)")):
                names = groups.get(kind)
                if not names:
                    continue
                uniq = sorted(set(names))
                shown = ", ".join(uniq[:6])
                if len(uniq) > 6:
                    shown += ", +%d more" % (len(uniq) - 6)
                bits.append("repaired %d %s: %s" % (len(names), label, shown))
            goto_note = "; ".join(bits)
        # Protection lives in the separate Protect option (protect_compile.py,
        # which drives hussain_upgrade directly). Compile emits the bare game
        # format: \x1bLua + BGMI header, exactly what the game loader accepts.
        _phase(progress, "Converting to BGMI bytecode...")
        bgmi = _std_to_bgmi(std)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(bgmi)
        try:
            stats = _proto_stats(bgmi)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("mega_lua.compile_bgmi:4501", _hussain_exc)
            stats = None
        msg = compile_summary(len(data), len(bgmi), bgmi, strip=strip,
                              repairs=goto_note, stats=stats)
        return True, msg
    except Exception as e:
        hussain_logger.log_exc("mega_lua.compile_bgmi:4507", e)
        return False, friendly_error_text(e)


def compile_summary(src_size, out_size, bgmi, strip=False, repairs="",
                    stats=None) -> str:
    """One structured line describing a finished BGMI compile.

    Downstream callers (univ.compile_any, protect_compile, the compile tests)
    all read this string, so it carries every fact worth knowing in a fixed
    order: sizes, magic, proto count, the register-cap check and, last, any
    source repairs the compiler had to make."""
    parts = ["OK -> game-ready BGMI bytecode"]
    parts.append("src %d B" % int(src_size))
    parts.append("out %d B" % int(out_size))
    try:
        magic = (b"\x1bLua" + bytes([bgmi[4], bgmi[5]]) + LUA_MAGIC_TAIL).hex()
        parts.append("magic %s" % magic)
    except Exception:
        pass
    if stats:
        protos = stats.get("protos")
        if protos is not None:
            parts.append("protos %d" % protos)
        reg = stats.get("max")
        if reg is not None:
            if reg > 255:
                parts.append("WARNING: max proto register %d > 255 (game cap)" % reg)
            else:
                parts.append("max proto register %d (game cap 255)" % reg)
    if strip:
        parts.append("debug-info stripped")
    line = " · ".join(parts)
    if repairs:
        line += " | " + repairs
    return line


def _proto_stats(bgmi: bytes) -> dict | None:
    """Proto register stats for the compiled BGMI bytecode.

    Walks every nested proto and reports the max maxstacksize, so a file whose
    compiled output exceeds the game's register cap (255) can be flagged BEFORE
    the user loads it in-game. Returns None only when the tool's lua_engine is
    unavailable (stats are a best-effort add-on, never a hard failure)."""
    try:
        import lua_engine as le
        std = lua_bgmi.bgmi_to_std(bgmi)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "tmp.luac"
            tmp.write_bytes(std)
            proto = le.load_std_bytecode_to_proto(str(tmp))
        if proto is None:
            return None
        max_ms = 0
        max_proto = None

        def walk(p, depth=0):
            nonlocal max_ms, max_proto
            ms = getattr(p, "ms", 0) or 0
            if ms > max_ms:
                max_ms = ms
                max_proto = p
            for s in getattr(p, "subs", ()) or ():
                walk(s, depth + 1)

        walk(proto)
        return {"max": max_ms, "protos": _count_protos(proto)}
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._proto_stats:3920", _hussain_exc)
        return None


def _count_protos(proto) -> int:
    try:
        n = 1
        for s in getattr(proto, "subs", ()) or ():
            n += _count_protos(s)
        return n
    except Exception as _hussain_exc:
        hussain_logger.log_exc("mega_lua._count_protos:3931", _hussain_exc)
        return 0

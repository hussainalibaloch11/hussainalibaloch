"""Shared SKUY VIP bridge — used by engine_menu (manual pick) and
lua_pipeline (AUTO cascade). One subprocess wrapper, one JSON contract.

The SKUY core is a Cython module inside a custom CPython 3.14 interpreter
hosted by `skuy_engine` (its own dlopen + PyImport_AppendInittab bootstrap).
It cannot be imported in a normal python3, so every caller talks to it
through this one subprocess and parses the `SKUYRESULT:` line on stdout.
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path

import hussain_logger
import safe_proc
import lua_compat
from friendly_errors import friendly as friendly_error_text

_ENG_DIR = Path(__file__).resolve().parent
_HOST = _ENG_DIR / "skuy_engine" / "skuy_engine"
_DRIVER = _ENG_DIR / "skuy_engine" / "skuy_decompile.py"
# The SKUY host is a Linux ELF bootstrap (dlopen + PyImport_AppendInittab);
# there is no Windows build, so the bridge reports itself unavailable there
# instead of letting Popen die with WinError 193.
_IS_WINDOWS = os.name == "nt"

# luadec writes this line to stdout before the chunk. It is a diagnostic, not
# source, and leaving it in made an otherwise valid decompile fail validation.
_TEXT_NOISE = (
    "No pubg_map.properties found. Using standard map.",
)


def _strip_tool_noise(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip() not in _TEXT_NOISE]
    return "\n".join(lines) + ("\n" if lines and text.endswith("\n") else "")


def available() -> bool:
    if _IS_WINDOWS:
        return False
    return _HOST.is_file() and _DRIVER.is_file()


def _ensure_exec() -> None:
    """Restrictive umasks (Termux 0077) leave unpacked binaries owner-only and
    non-executable; install.sh fixes this at install time, but a plain unzip of
    the kit (or a dev tree) skips that step. Re-apply exec bits at call time so
    the bridge never dies with 'Permission denied' on the host binary."""
    try:
        for _bin in (_HOST, _ENG_DIR / "skuy_engine" / "luadec",
                     _ENG_DIR / "skuy_engine" / "luac"):
            if _bin.is_file() and not os.access(str(_bin), os.X_OK):
                _bin.chmod(_bin.stat().st_mode | 0o111)
    except OSError as _hussain_exc:
        hussain_logger.log_exc("skuy_runner.ensure_exec", _hussain_exc)


def decompile(data: bytes, timeout: int = 900) -> dict:
    """Run SKUY VIP on chunk bytes. Returns dict:
        cross-engine "ok" (bool) + "text" / "error" / "via".
    Never raises on SKUY failure (returns error dict); raises on bad config.
    """
    if not available():
        return dict(ok=False, error="SKUY VIP engine is not installed")
    # SKUY's native luadec understands standard Lua 5.3 bytecode, not BGMI's
    # XOR'd strings / rotated opcodes / compressed lineinfo.  Normalise first
    # so the AUTO cascade's SKUY tier sees the same bytes as its other tiers.
    try:
        if lua_compat.is_bgmi(data):
            data = lua_compat.bgmi_to_std(data)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("skuy_runner.decompile:bgmi", _hussain_exc)
        return dict(ok=False, error="BGMI -> standard conversion failed",
                    detail=friendly_error_text(_hussain_exc)[:300])
    _ensure_exec()
    with tempfile.TemporaryDirectory(prefix="skuy_") as td:
        inp = Path(td) / "in.lua"
        out = Path(td) / "out.lua"
        inp.write_bytes(data)
        env = os.environ.copy()
        env["SKUY_SCRIPT"] = str(_DRIVER)
        env["SKUY_IN"] = str(inp)
        env["SKUY_OUT"] = str(out)
        env["SKUY_ENGINE"] = "auto"
        env["SKUY_TMP"] = str(td)
        # Keep the nested JVM inside the same device-safe budget the outer
        # run_capped watchdog enforces for this whole process tree. The old
        # driver hard-coded -Xmx6g, which only ever resulted in the whole
        # SKUY host being SIGKILLed on a phone.
        _budget = safe_proc.engine_budget_mb()
        if _budget:
            _heap = max(64, min(512, int(_budget * 0.55)))
            env["SKUY_JAVA_XMX"] = "%dm" % _heap
        try:
            p = safe_proc.run_capped(
                [str(_HOST)], env=env, timeout=timeout, max_output_mb=128)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("skuy_runner.decompile:run", _hussain_exc)
            return dict(ok=False, error="SKUY VIP failed to start")
        if p.memory_killed:
            return dict(
                ok=False,
                error="SKUY VIP stopped: memory cap (~%s MB) reached to "
                      "protect the device" % p.budget_mb)
        if p.timed_out:
            return dict(ok=False, error="SKUY VIP timed out ({}s)".format(timeout))
        if p.returncode != 0:
            _err = p.stderr or b""
            if isinstance(_err, bytes):
                _err = _err.decode("utf-8", "replace")
            _tail = friendly_error_text(
                "\n".join(str(_err).strip().splitlines()[-3:]))
            return dict(
                ok=False,
                error="SKUY VIP failed (rc=%d)" % p.returncode,
                detail=_tail[:300],
            )
        _rr = {}
        for _line in (p.stdout or b"").decode("utf-8", "replace").splitlines():
            if _line.startswith("SKUYRESULT:"):
                try:
                    _rr = json.loads(_line[len("SKUYRESULT:"):])
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("skuy_runner.decompile:parse", _hussain_exc)
                    _rr = {"error": "SKUYRESULT malformed"}
                break
        if not _rr:
            _tail = (p.stderr or b"").decode("utf-8", "replace").strip().splitlines()[-3:]
            return dict(ok=False, error="SKUY VIP engine produced no result",
                        detail=friendly_error_text("\n".join(_tail)))
        if not _rr.get("ok"):
            return dict(
                ok=False,
                error=friendly_error_text(
                    str(_rr.get("error") or "SKUY VIP failed")),
                detail=friendly_error_text(
                    str(_rr.get("detail") or ""))[:300],
            )
        if str(_rr.get("via", "")).endswith("native-disasm"):
            return dict(ok=True,
                        text=_strip_tool_noise(str(_rr.get("text") or "")),
                        via=str(_rr.get("via")), size=_rr.get("size"),
                        is_disassembly=True)
        try:
            result_path = Path(_rr.get("path") or out)
            if not result_path.resolve().is_relative_to(Path(td).resolve()):
                return dict(ok=False, error="SKUY VIP returned an unsafe output path")
            text = _strip_tool_noise(
                result_path.read_text(encoding="utf-8", errors="replace"))
        except Exception as _hussain_exc:
            hussain_logger.log_exc("skuy_runner.decompile:read", _hussain_exc)
            return dict(ok=False, error="SKUY VIP output unreadable")
        if not text.strip():
            return dict(ok=False, error="SKUY VIP produced empty output")
        return dict(
            ok=True,
            text=text,
            via=str(_rr.get("via") or "skuy-vip"),
            size=_rr.get("size"),
        )

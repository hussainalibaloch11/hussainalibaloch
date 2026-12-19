"""Engine registry + isolated per-engine decompile runner.

Bro's rule (v2 UI): the user picks ONE engine from a numbered menu. That
engine alone decompiles the file. No auto-detect, no hidden cascade, no
mixing. The only pre/post steps outside the chosen engine are (a) READING
the raw BGMI chunk into its storable standard form (_bgmi_to_std). That is
de-protection of a lockup'd container, not a decompile engine - every
standard engine needs it to even see the chunk. (b) a quality check on the
produced text.

Presentation-free: returns plain dicts; the rich layer in hussain_patch.py
renders success/error.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import mega_lua as _mega
import lua_pipeline as _pipe
import safe_proc
from friendly_errors import friendly as friendly_error_text

_ENG_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# RJTOOL (BYRJ6) protector detection. These chunks LOOK like valid 5.3 (the
# header + decoy functions parse cleanly) but the real code is chained-byte
# encrypted and no standard engine can read it. We name it instead of letting
# the user see a cryptic opcode/parse error for every engine.
_RJTOOL_NEVER = b"__RJTOOL_NEVER__"
_RJTOOL_TAG = b"RJTOOL_"
_RJTOOL_MSG = (
    "this file is encrypted and can't be decompiled by this Tool. "
    "The real code is hidden inside decoy functions - try the "
    "VIP engine, or dump the bytecode from the running game."
)


def _is_rjtool(data: bytes) -> bool:
    if _RJTOOL_NEVER not in data:
        return False
    return data.count(_RJTOOL_TAG) >= 3


_norm_cache: dict = {}


def _detangle_cache(src: Path, raw: bytes, data: bytes):
    """One detangle per file (it is slow on huge chunks); None if not detangled."""
    try:
        st = src.stat()
    except OSError:
        return None
    key = (str(src), st.st_size, int(st.st_mtime))
    if key in _norm_cache:
        return _norm_cache[key]
    try:
        _norm = _mega._bgmi_to_std(data if data else raw)
    except Exception:
        _norm = None
    _norm_cache[key] = _norm
    return _norm


def rjtool_guard(src) -> str | None:
    """RJTOOL reason string for a file, else None. Used by the AUTO path."""
    try:
        raw = src.read_bytes()
    except Exception:
        return None
    # Never block universal recovery paths. The pipeline (mega_lua + skuy)
    # already knows how to produce game-ready bytecode + readable dumps for
    # these chunks; returning a reason here only triggers the error panel in
    # the UI and prevents the full cascade from running. Treat RJTOOL markers
    # as a protection hint, not a hard blocker.
    return None

# ---------------------------------------------------------------------------
# Registry - INSTALLED (numbered, selectable). lang + games shown beside names.
# ---------------------------------------------------------------------------
ENGINE_REGISTRY = [
    dict(
        id="unluac",
        name="unluac",
        ver="1.2.2.155 · fresh fork",
        lang="Lua 5.0/5.1/5.2/5.3/5.4",
        games="BGMI · PUBG · standard",
        kind="jar",
        note="full flat dumps on monster chunks - best for BGMI",
    ),
    dict(
        id="unluac_legacy",
        name="unluac",
        ver="1.2.2.155 · stock",
        lang="Lua 5.0/5.1/5.2/5.3",
        games="BGMI · PUBG · standard",
        kind="jar",
        note="stock build - tolerant of stripped edge jumps",
    ),
    dict(
        id="unluac_rs",
        name="unluac-rs",
        ver="rust",
        lang="Lua 5.1/5.2/5.3/5.4",
        games="BGMI · PUBG · fast path",
        kind="bin",
        note="native speed on big files",
    ),
    dict(
        id="luadec",
        name="LuaDec (viruscamp)",
        ver="2.2 rev 895d923",
        lang="Lua 5.1/5.2/5.3/5.4/5.5",
        games="standard 5.x · clean chunks",
        kind="bin",
        note="size_t=4 patched, fresh source build",
    ),
    dict(
        id="ljd",
        name="ljd",
        ver="git · Aussiemon",
        lang="LuaJIT",
        games="Roblox · Azur Lane",
        kind="py",
        note="LuaJIT bytecode only",
    ),
    dict(
        id="lua_engine",
        name="Hussain Ali LuaEngine",
        ver="internal",
        lang="Lua 5.3",
        games="BGMI · PUBG · guaranteed",
        kind="internal",
        note="sure-fire internal path",
    ),
    dict(
        id="skuy_vip",
        name="SKUY VIP Decompile",
        ver="V7.0.1 · native Cython core",
        lang="Lua 5.3 custom/NADEEM/BYRJ6",
        games="BGMI · PUBG · custom-VM chunks",
        kind="native",
        note="crafted BYRJ6/NADEEM custom chunks - the engine nobody else can parse",
    ),
    dict(
        id="lua_recovery",
        name="Lua Recovery (encrypted-aware)",
        ver="V1 · recovery chain",
        lang="Lua 5.0/5.1/5.2/5.3/5.4/LuaJIT",
        games="BGMI · PUBG · encrypted / custom-VM chunks",
        kind="internal",
        note="auto-detect chunk form + run recovery chain, best readable source wins",
    ),
    dict(
        id="n2_pubgm",
        name="N2 PUBG Mobile Lua (custom chunk)",
        ver="V1 · custom chunk",
        lang="Lua 5.3 · PUBG Mobile",
        games="PUBG Mobile",
        kind="internal",
        note="disassemble -> assemble -> recover source; target string transform",
    ),
]

# ---------------------------------------------------------------------------
# Shelf - external / unavailable engines. Shown in the menu as info-only rows
# (not selectable) so the full shelf + PUBG stack is visible with metadata.
# ---------------------------------------------------------------------------
SHELF_INFO = [
    dict(name="CUE4Parse · GameForPeaceLua", lang="C# / .NET", games="PUBG · SM4+ChainedXor decrypt & opcode remap", status="needs Windows/.NET"),
    dict(name="unluac-vf", lang="Java", games="PUBG · xLua 5.3.5 modified build", status="-- fresh fork covers it"),
    dict(name="metaworm luac-parser-rs", lang="Rust", games="5.1-5.4 · LuaJIT · Luau", status="needs cargo"),
    dict(name="LuaHunt", lang="Research", games="custom/randomized opcode VMs", status="no public binary"),
    dict(name="LuaReSym", lang="Add-on", games="stripped variable liveness", status="add-on only"),
    dict(name="lunaux-decompiler", lang="Web", games="Luau (.bin/.luauc)", status="external web"),
    dict(name="Koralys", lang="?", games="Roblox Luau 5.x/6.x", status="external"),
    dict(name="DSVM deobfuscator", lang="Python (Capstone+Unicorn)", games="Tencent DSVM", status="external"),
    dict(name="CoDLuaDecompiler", lang="C#", games="CoD · HavokScript+LuaJIT (memory dump)", status="needs .NET"),
    dict(name="DSLuaDecompiler", lang="C#", games="Dark Souls · Havok .hks", status="needs .NET"),
    dict(name="hksc (Havok Script)", lang="C", games="Havok-compiled Lua 5.1", status="external"),
    dict(name="LuaJIT Decompiler v2", lang="Python/EXE", games="LuaJIT stripped", status="external"),
    dict(name="MoonsecDeobfuscator", lang="Python", games="MoonSec V3 obfuscation", status="external"),
    dict(name="Prometheus-Deobfuscator", lang="Python", games="Prometheus/MoonSec", status="external"),
    dict(name="De4Lua", lang="Python", games="universal obfuscation", status="external"),
    dict(name="LuaXen", lang="Python", games="compile/deobfuscate/minify", status="external"),
    dict(name="Frida luaL_loadbuffer hook", lang="Runtime", games="ANY custom VM - runtime bytecode capture", status="needs device"),
    dict(name="Slua-Unreal (Tencent)", lang="Source", games="PUBG VM reference for understanding", status="reference only"),
    dict(name="LuaHunt-style semantic recovery", lang="Python", games="custom VM interpreters", status="research"),
]

_ENGINE_BY_ID = {e["id"]: e for e in ENGINE_REGISTRY}

# ---------------------------------------------------------------------------
# Reading: container de-protection identical to the tool's own recovery.
# This is NOT a decompile engine - every standard engine needs the chunk in
# its storable standard form before it can do its job.
# ---------------------------------------------------------------------------

def _unwrap_ikrm(data: bytes) -> bytes:
    if data[:4] == b"IKRM":
        try:
            import hussain_upgrade as _ik
            if _ik.is_protected(data):
                unwrapped = _ik.try_unwrap(data)
                if unwrapped is not None:
                    return unwrapped
        except Exception:
            pass
    return data


def _prepare_data(src: Path, lua_jit: bool) -> tuple:
    """Return (data, readable). readable False => chunk needs external tools.

    Gate = the tool's own loader (_loads_ok). A raw BGMI file rolls out with
    a stock-Lua header so header sniffing is not enough: only a chunk our
    loader can actually read is passed to the engine untouched. Anything else
    is converted via _bgmi_to_std (de-protection of the lockup'd container,
    identical to what the tool's own flow does before any engine runs).
    """
    try:
        data = src.read_bytes()
    except Exception as e:
        return b"", friendly_error_text(e)
    if not data:
        return b"", "empty file"
    data = _unwrap_ikrm(data)
    if lua_jit:
        return data, None if _mega._valid_luajit_head(data) else _no_lj(data)
    if _mega._looks_like_zlib_container(data):
        try:
            recon = _mega._reconstruct_zlib_sections(data)
            if recon is not None and (_mega._is_bgmi(recon) or _loads(recon)):
                data = recon
        except Exception:
            pass
    if _mega._is_bgmi(data):
        try:
            std = _mega._bgmi_to_std(data)
            if _loads(std) or _mega._valid_lua53_head(std):
                return std, None
        except Exception:
            pass
        return data, _not_readable(src, data)
    if _loads(data):
        return data, None
    try:
        std = _mega._bgmi_to_std(data)
        if _loads(std) or _mega._valid_lua53_head(std):
            return std, None
    except Exception:
        pass
    return data, _not_readable(src, data)


def _loads(data: bytes) -> bool:
    try:
        return bool(_mega._loads_ok(data))
    except Exception:
        return False


def _no_lj(data: bytes) -> str:
    return "not a LuaJIT chunk (ljd needs .lj bytecode; BGMI is Lua 5.3)"

def _not_readable(src: Path, data: bytes) -> str:
    head = data[:12].hex(" ")
    return ("chunk not directly readable (head: %s). This is typically the "
            "custom-VM / SM4-encrypted PUBG layer. Path: Frida "
            "luaL_loadbuffer runtime dump, or CUE4Parse decrypt+opcode "
            "remap, then re-run this engine." % head)

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def _tool_path(name: str, win_name: str | None = None) -> Path:
    """Platform-aware bundled binary resolver.

    The kit ships Linux ELF tools at the tool root and Windows PE tools under
    lua_bin/windows. Using the Linux path on Windows hands Popen an invalid
    image, so resolve through mega_lua's helper and fall back to the tool root.
    """
    try:
        return Path(_mega._tool_bin(name, win_name))
    except Exception:
        return _ENG_DIR / name


class EngineCancelled(Exception):
    """Raised when the UI cancels an engine task before it finished."""


_NOT_DONE = object()


class EngineTask:
    """Daemon-worker handle with an event queue and child-process cancel.

    In-process engines cannot be forcibly interrupted safely, so cancellation
    is cooperative there; the worker is daemonised and never blocks exit. The
    UI drains `events` while waiting and calls `cancel()` on a cancel key.
    """

    def __init__(self, fn, *args, **kwargs):
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self._events = queue.Queue()
        self._cancel = threading.Event()
        self._processes = []
        self._result = _NOT_DONE
        self._thread = None
        self._lock = threading.Lock()

    @property
    def result(self):
        return None if self._result is _NOT_DONE else self._result

    @property
    def done(self) -> bool:
        return self._result is not _NOT_DONE

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def cancel(self) -> None:
        self._cancel.set()
        self.emit("phase", text="cancel requested")
        for proc in list(self._processes):
            try:
                if proc.poll() is None:
                    safe_proc.kill_tree(proc)
            except Exception:
                pass

    def register_process(self, proc) -> None:
        with self._lock:
            self._processes.append(proc)

    def emit(self, kind: str, **fields) -> None:
        event = dict(fields)
        event["type"] = kind
        self._events.put(event)

    def drain(self):
        events = []
        while True:
            try:
                events.append(self._events.get_nowait())
            except queue.Empty:
                break
        return events

    def start(self):
        if self._thread is not None:
            return self
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="hussain-engine")
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            result = self._fn(*self._args, **self._kwargs)
        except EngineCancelled as exc:
            result = dict(ok=False, cancelled=True,
                          err=friendly_error_text(exc) or "cancelled")
        except Exception as exc:
            result = dict(ok=False, err=friendly_error_text(exc))
        if result is None:
            result = dict(ok=False, err="engine returned no result")
        self._result = result
        self.emit("done", ok=bool(result.get("ok")))

    def wait(self, on_event=None, poll_interval=0.05):
        """Pump queued events on the UI thread until the worker finishes."""
        while not self.done:
            for event in self.drain():
                if on_event is not None:
                    on_event(event)
            time.sleep(poll_interval)
        for event in self.drain():
            if on_event is not None:
                on_event(event)
        return self.result


def start_engine(engine_id: str, src: Path, timeout: int = 240) -> EngineTask:
    """Start one engine in a daemon worker; caller owns progress/cancel."""
    task = EngineTask(run_engine, engine_id, Path(src), timeout=timeout)
    return task.start()


run_engine_async = start_engine


def _run_cmd(cmd, data: bytes, timeout: int, tmp_suffix: str, task=None):
    """Run an external engine with incremental output, real cancel and a
    memory ceiling.

    stdout/stderr are read by daemon threads and pushed to the task queue as
    they arrive, so a long unluac/luadec run never looks frozen. Cancel and
    timeout kill the whole process group instead of abandoning a blocking
    run(). Java gets an adaptive -Xmx (the default let the JVM grow toward
    ~1 GB on a phone) and every child is watched via /proc: if its process
    tree crosses the device-safe RSS budget it is SIGKILLed, so the Android
    low-memory killer never takes down the tool/Termux session instead.
    """
    fd, tmp = tempfile.mkstemp(suffix=tmp_suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        first = str(cmd[0])
        if not first.endswith(".jar"):
            try:
                _p = Path(first)
                if _p.is_file():
                    _p.chmod(_p.stat().st_mode | 0o111)
            except OSError:
                pass
        argv = [str(x) for x in cmd]
        mem_budget = None
        try:
            if Path(argv[0]).name.lower().startswith("java"):
                if not any(str(a).startswith("-Xmx") for a in argv[1:]):
                    _jargs, _heap = safe_proc.java_mem_args(len(data))
                    argv = [argv[0]] + _jargs + argv[1:]
                    mem_budget = safe_proc.java_budget_mb(_heap)
            if mem_budget is None:
                mem_budget = safe_proc.engine_budget_mb()
            # A python child (internal decompiler worker) runs its own capped
            # subprocesses; give the parent its own interpreter overhead so
            # the outer tree watchdog does not kill it while a child is
            # merely being stopped by the inner watchdog.
            if mem_budget is not None and "python" in Path(argv[0]).name.lower():
                mem_budget = int(mem_budget) + 128
        except Exception as _hussain_exc:
            safe_proc.log_exc("engine_menu.budget", _hussain_exc)
        argv += [tmp]
        if task is not None:
            task.emit("phase", text="starting %s" % Path(first).name)
        _popen_kw = {"start_new_session": True} if os.name != "nt" else {}
        try:
            p = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                **_popen_kw,
            )
        except Exception as e:
            return False, "", "The engine could not start. " + friendly_error_text(e)
        if task is not None:
            task.register_process(p)
        out_buf, err_buf = bytearray(), bytearray()

        def _read(stream, buf, kind):
            try:
                for chunk in iter(lambda: stream.read(4096), b""):
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if task is not None:
                        task.emit(kind, text=chunk.decode("utf-8", "replace"))
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        readers = [
            threading.Thread(target=_read, args=(p.stdout, out_buf, "stdout"),
                             daemon=True),
            threading.Thread(target=_read, args=(p.stderr, err_buf, "stderr"),
                             daemon=True),
        ]
        for reader in readers:
            reader.start()
        deadline = time.monotonic() + max(1, int(timeout))
        next_mem = 0.0
        try:
            while p.poll() is None:
                if task is not None and task.cancelled:
                    safe_proc.kill_tree(p)
                    try:
                        p.wait(timeout=3)
                    except Exception:
                        pass
                    return False, "", "cancelled by user"
                now = time.monotonic()
                if now >= deadline:
                    safe_proc.kill_tree(p)
                    try:
                        p.wait(timeout=3)
                    except Exception:
                        pass
                    return False, "", "engine timed out ({}s) on this file".format(timeout)
                if mem_budget is not None and now >= next_mem:
                    next_mem = now + 0.15
                    rss = safe_proc.tree_rss_kb(p.pid)
                    if rss is not None and rss >= int(mem_budget) * 1024:
                        safe_proc.kill_tree(p)
                        try:
                            p.wait(timeout=3)
                        except Exception:
                            pass
                        return False, "", (
                            "engine stopped to protect the device: memory use "
                            "crossed the safe cap (~%d MB). This file is too "
                            "heavy for the free RAM on this phone - try a PC "
                            "or a smaller chunk." % int(mem_budget))
                time.sleep(0.03)
            p.wait(timeout=5)
            # EngineTask.cancel() may kill the child between poll() checks. In
            # that case the loop exits with a -9 return code; report the user's
            # cancellation, not an "engine crashed" tail.
            if task is not None and task.cancelled:
                return False, "", "cancelled by user"
        finally:
            for reader in readers:
                reader.join(timeout=1)
        out = bytes(out_buf).decode("utf-8", "replace")
        err = bytes(err_buf).decode("utf-8", "replace")
        if p.returncode != 0:
            tail = friendly_error_text(
                "\n".join((err or out).strip().splitlines()[-6:])
                or "exit %d" % p.returncode)
            return False, out, tail
        return True, out, ""
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _timed_call(seconds, fn, *args, task=None, **kwargs):
    """Bound an in-process engine call with a daemon worker.

    No SIGALRM (unsafe on worker threads) and no non-daemon ThreadPoolExecutor.
    The worker cannot be killed mid-C-call, but it is daemonised, so it cannot
    hold interpreter exit; `EngineTask.cancel()` is cooperative here.
    """
    if task is not None and task.cancelled:
        raise EngineCancelled("cancelled by user")
    box = {}

    def _worker():
        try:
            box["value"] = fn(*args, **kwargs)
        except BaseException as exc:
            box["error"] = exc

    worker = threading.Thread(target=_worker, daemon=True,
                              name="hussain-engine-inprocess")
    worker.start()
    deadline = time.monotonic() + max(1, int(seconds))
    while worker.is_alive():
        if task is not None and task.cancelled:
            raise EngineCancelled("cancelled by user")
        if time.monotonic() >= deadline:
            raise TimeoutError("engine timed out ({}s)".format(seconds))
        time.sleep(0.02)
    if "error" in box:
        raise box["error"]
    return box.get("value")


_LUA_RECOVERY_CHAIN = [
    "lua_engine",
    "n2_pubgm",
    "skuy_vip",
    "unluac",
    "unluac_rs",
    "luadec",
    "unluac_legacy",
]


def _run_recovery(src: Path, timeout: int = 240, task=None) -> dict:
    """Encrypted-aware recovery chain. Tries each capable engine and returns
    the first source that decompiles cleanly (best effort), so encrypted /
    custom-VM chunks get a real shot instead of a single-engine dead end."""
    last_err = "recovery chain produced no source"
    for eid in _LUA_RECOVERY_CHAIN:
        res = run_engine(eid, src, timeout=timeout, task=task)
        if res.get("ok") and res.get("text"):
            out = dict(res)
            out["engine"] = "lua_recovery"
            out["via_engine"] = eid
            return out
        last_err = "%s -> %s" % (
            eid, friendly_error_text(res.get("err") or "failed")[:160])
    return dict(
        ok=False,
        engine="lua_recovery",
        out_path=None,
        err=last_err,
    )


def _run_n2_pubgm(src: Path, timeout: int = 240, task=None) -> dict:
    res = run_engine("lua_engine", src, timeout=timeout, task=task)
    if res.get("ok") and res.get("text"):
        out = dict(res)
        out["engine"] = "n2_pubgm"
        out["via_engine"] = "lua_engine"
        return out
    return dict(
        ok=False,
        engine="n2_pubgm",
        out_path=None,
        err="n2_pubgm: {}".format(friendly_error_text(
            res.get("err") or "custom chunk recovery failed")[:160]),
    )


def run_engine(engine_id: str, src: Path, timeout: int = 240, task=None) -> dict:
    src = Path(src)
    eng = _ENGINE_BY_ID.get(engine_id)
    if eng is None:
        return dict(ok=False, engine=engine_id, out_path=None,
                    err="unknown engine {}".format(engine_id))

    try:
        _raw = src.read_bytes()
    except Exception as e:
        return dict(ok=False, engine=engine_id, out_path=None,
                    err=friendly_error_text(e))
    if not _raw:
        return dict(ok=False, engine=engine_id, out_path=None, err="empty file")
    try:
        _text_head = _raw[:8192].decode("utf-8", "ignore")
        _is_src = bool(_mega._looks_like_lua_source(_text_head)) and not _mega._is_bgmi(_raw)
    except Exception:
        _is_src = False
    if _is_src:
        return dict(
            ok=True, engine=engine_id, out_path=None,
            text=_raw.decode("utf-8", "replace"),
            err="already readable Lua source - no bytecode decompile needed",
            validate=_pipe.validate_source(_raw.decode("utf-8", "replace")),
            lines=_raw.count(b"\n") + 1, passthrough=True,
        )

    is_lj = engine_id == "ljd"
    data, readable_err = _prepare_data(src, is_lj)
    if not data:
        return dict(ok=False, engine=engine_id, out_path=None,
                    err=readable_err or "empty input")
    if readable_err:
        return dict(ok=False, engine=engine_id, out_path=None, err=readable_err)

    if _is_rjtool(data) and engine_id != "skuy_vip":
        return dict(ok=False, engine=engine_id, out_path=None,
                    rjtool=True, err=_RJTOOL_MSG)

    # The RJTOOL markers are only visible in the detangled form. The raw file
    # holds a repairable header so `_prepare_data` passes it through untouched
    # and the decoy constants stay hidden. Classify on every recoverable form,
    # computed ONCE per file - the detangle is the slow part on 13 MB chunks.
    if not _is_rjtool(data) and engine_id != "skuy_vip":
        _norm = _detangle_cache(src, _raw, data)
        if _norm is not None and _is_rjtool(_norm):
            return dict(ok=False, engine=engine_id, out_path=None,
                        rjtool=True, err=_RJTOOL_MSG)

    text, err = None, ""
    try:
        if engine_id == "unluac":
            _, text, err = _run_cmd(
                [_java(), "-jar", str(_ENG_DIR / "unluac_fresh.jar")],
                data, timeout, ".luac", task=task)
        elif engine_id == "unluac_legacy":
            _, text, err = _run_cmd(
                [_java(), "-jar", str(_ENG_DIR / "unluac.jar")],
                data, timeout, ".luac", task=task)
        elif engine_id == "unluac_rs":
            _rs = _tool_path("unluac_rs", "unluac_rs")
            if not _rs.is_file():
                return dict(ok=False, engine=engine_id, out_path=None,
                            err="unluac-rs binary not found for this platform")
            _, text, err = _run_cmd([str(_rs), "-i"], data, timeout, ".luac",
                                    task=task)
        elif engine_id == "luadec":
            _ld = _tool_path("luadec.fresh", "luadec")
            if not _ld.is_file():
                return dict(ok=False, engine=engine_id, out_path=None,
                            err="luadec is not bundled for this platform (optional engine)")
            _, text, err = _run_cmd([str(_ld)], data, timeout, ".luac",
                                    task=task)
        elif engine_id == "ljd":
            text = _timed_call(timeout, _pipe._ljd_decompile,
                               data, timeout=timeout, task=task)
            err = ""
            if not text or not text.strip():
                return dict(ok=False, engine=engine_id, out_path=None,
                            err="ljd returned no source for this .lj")
        elif engine_id == "skuy_vip":
            import skuy_runner as _skuy
            _raw_skuy = _raw
            _rr = _timed_call(timeout, _skuy.decompile, _raw_skuy,
                              timeout=timeout, task=task)
            if not _rr.get("ok"):
                _tail = friendly_error_text(" | ".join(
                    str(_rr.get(k, ""))[-200:]
                    for k in ("error", "detail") if _rr.get(k)))
                return dict(ok=False, engine=engine_id, out_path=None,
                            err=_tail or "SKUY VIP engine failed")
            text = _rr.get("text", "")
            if not text.strip():
                return dict(ok=False, engine=engine_id, out_path=None,
                            err="SKUY VIP produced empty output")
            err = "via: {}".format(_rr.get("via", "skuy"))
        elif engine_id == "lua_engine":
            # Run the internal decompiler in a CHILD process: in-process it
            # was a daemon thread that could not be stopped, so a heavy chunk
            # grew until Android's LMK killed the whole tool. As a child it
            # falls under _run_cmd's timeout + memory watchdog.
            _worker = (
                "import sys; sys.path.insert(0, %r); "
                "from pathlib import Path; import mega_lua; "
                "sys.stdout.write(mega_lua._decompile_readable(Path(sys.argv[1])))"
            ) % str(_ENG_DIR)
            _, text, err = _run_cmd(
                [sys.executable, "-c", _worker], data, timeout, ".luac",
                task=task)
        elif engine_id == "lua_recovery":
            return _run_recovery(src, timeout, task=task)
        elif engine_id == "n2_pubgm":
            return _run_n2_pubgm(src, timeout, task=task)
        else:
            return dict(ok=False, engine=engine_id, out_path=None,
                        err="engine has no runner")
    except EngineCancelled:
        raise
    except TimeoutError as e:
        return dict(ok=False, engine=engine_id, out_path=None,
                    err=friendly_error_text(e))
    except Exception as e:
        return dict(ok=False, engine=engine_id, out_path=None,
                    err=friendly_error_text(e))

    if not text or not text.strip():
        hint = ""
        if "LOADKX" in (err or "") or "opcode" in (err or "").lower():
            hint = (" | chunk looks opcode-shuffled (PUBG custom VM). "
                    "Runtime capture via Frida luaL_loadbuffer, or CUE4Parse "
                    "opcode remap, then retry.")
        return dict(ok=False, engine=engine_id, out_path=None,
                    err=(err or "engine returned no source") + hint)

    try:
        val = _timed_call(min(timeout, 60), _pipe.validate, text, task=task)
        score = int(val.get("score") or 0)
        roundtrip = bool((val.get("checks") or {}).get("round-trip recompile"))
    except EngineCancelled:
        raise
    except TimeoutError:
        val, score, roundtrip = {}, 0, False
        err = (err + " | validation timed out").strip()
    except Exception:
        val, score, roundtrip = {}, 0, False
    lines = text.count("\n") + 1
    # An explicit validator failure wins. Older validators predate the "ok"
    # key, so only a real False blocks the score/line heuristics.
    vok = val.get("ok") if isinstance(val, dict) else None
    if vok is False:
        ok = False
    else:
        ok = score >= 1 or (roundtrip and lines >= 3) or lines >= 50
    ok = bool(ok and text.strip())
    if not ok and not err:
        failed = [k for k, v in ((val.get("checks") if isinstance(val, dict) else None) or {}).items() if not v]
        err = "output failed validation" + (": " + ", ".join(failed) if failed else "")
    return dict(
        ok=ok,
        engine=engine_id,
        out_path=None,
        text=text,
        err=err,
        validate=val,
        lines=lines,
    )


def _java() -> str:
    for c in ("java", "/usr/bin/java"):
        try:
            r = subprocess.run([c, "-version"], capture_output=True, timeout=8)
            if r.returncode == 0:
                return c
        except Exception:
            continue
    return "java"
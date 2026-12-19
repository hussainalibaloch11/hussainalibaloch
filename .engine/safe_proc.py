# -*- coding: utf-8 -*-
"""Memory-safe subprocess runner for the Lua engines.

Why this exists
---------------
On a phone (Termux/Android) there is no swap, and when a decompiler balloons
past free RAM the Android low-memory killer does not politely fail the one
child process: it kills the largest processes in the session, taking the whole
tool (and often the Termux session itself) down with it. A 2 MB Lua 5.3 chunk
is enough: `unluac_rs` passes 350 MB in 1.4 s and keeps climbing, and
`unluac.jar` happily grows toward a 1.5 GB heap.

`RLIMIT_AS` cannot be used to stop them here: bionic/scudo reserves a huge
virtual address range at startup, so even `timeout 5 echo hi` aborts under a
300 MB address-space limit on Android.

What this module does instead
-----------------------------
* Redirects stdout/stderr to temp files (no pipe deadlock, no unbounded RAM
  buffering of a multi-MB decompile dump).
* Runs the child in its own session/process group.
* Polls the RSS of the child and its descendants from /proc and SIGKILLs the
  whole group as soon as it crosses a budget derived from MemAvailable.
* Caps the JVM heap (`-Xmx`) with an adaptive value instead of a hard-coded
  1536 MB, so java fails internally with a clean OutOfMemoryError instead of
  pushing the device into the LMK.

On platforms without /proc (Windows) the watchdog is a no-op and behaviour is
the same as before.
"""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time

try:
    import hussain_logger
except Exception:  # pragma: no cover - logger ships in the same dir
    hussain_logger = None


class MemoryLimitError(RuntimeError):
    """Raised when a child was stopped because it crossed the memory budget."""

    def __init__(self, budget_mb, size_bytes=None, what="engine"):
        self.budget_mb = budget_mb
        self.size_bytes = size_bytes
        size = ""
        if size_bytes:
            size = " on this %.1f MB file" % (float(size_bytes) / 1048576.0)
        super().__init__(
            "%s was stopped%s: it needed more than the safe memory cap "
            "(~%d MB) and the device was protected from running out of RAM. "
            "This chunk is too heavy for the free memory on this device; "
            "try a PC or a smaller file." % (what, size, int(budget_mb)))


class Result:
    """Small CompletedProcess-alike with timeout/memory kill information."""

    __slots__ = ("cmd", "returncode", "stdout", "stderr", "timed_out",
                 "memory_killed", "budget_mb", "elapsed")

    def __init__(self, cmd, returncode, stdout, stderr, timed_out,
                 memory_killed, budget_mb, elapsed):
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.memory_killed = memory_killed
        self.budget_mb = budget_mb
        self.elapsed = elapsed


_PAGE_KB = 4
try:
    _PAGE_KB = max(1, int(os.sysconf("SC_PAGE_SIZE")) // 1024)
except Exception:
    pass


def mem_available_mb():
    """Free-ish RAM in MB from /proc/meminfo, or None when unavailable."""
    try:
        with open("/proc/meminfo", "r") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return None


def engine_budget_mb():
    """RSS budget for one engine child (None on platforms without /proc).

    Keeps roughly a third of MemAvailable for the engine and leaves the rest
    to Android, the shell and the tool itself. Hard-capped so a single engine
    never tries to own a multi-GB phone.
    """
    override = os.environ.get("HUSSAIN_ENGINE_MB")
    if override:
        try:
            return max(48, int(override))
        except ValueError:
            pass
    av = mem_available_mb()
    if av is None:
        return None
    if av < 400:
        return max(96, int(av * 0.25))
    return max(160, min(1400, int(av * 0.34)))


def java_mem_args(size_bytes=0, heap_mb=None):
    """Adaptive JVM heap cap. Returns (arg_list, heap_mb).

    The old code hard-coded -Xmx1536m, which lets the JVM grow past the free
    RAM of a typical phone before it throws OutOfMemoryError. The heap grows
    with the chunk so normal files keep plenty of room while giant chunks stay
    inside what the device can actually give.
    """
    if heap_mb is None:
        want = int(128 + max(0.0, float(size_bytes) / 1048576.0) * 512)
        heap = max(64, min(1536, want))
        av = mem_available_mb()
        if av is not None:
            heap = min(heap, max(64, int(av * 0.34)))
        heap_mb = heap
    args = [
        "-Xmx%dm" % int(heap_mb),
        "-Xms16m",
        "-Xss512k",
        "-XX:+UseSerialGC",
        "-XX:ReservedCodeCacheSize=32m",
        "-XX:MaxMetaspaceSize=64m",
        "-XX:CompressedClassSpaceSize=32m",
        "-XX:MaxDirectMemorySize=32m",
    ]
    return args, int(heap_mb)


def java_budget_mb(heap_mb):
    """RSS budget for a JVM child: heap + native overhead, capped to device."""
    budget = int(heap_mb) + 96
    av = mem_available_mb()
    if av is not None:
        budget = min(budget, max(128, int(av * 0.42)))
    return budget


def _proc_table():
    procs = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return procs
    for nm in names:
        if not nm.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % nm, "rb") as fh:
                data = fh.read()
            rp = data.rfind(b")")
            if rp < 0:
                continue
            f = data[rp + 2:].split()
            procs[int(nm)] = (int(f[1]), int(f[21]))
        except Exception:
            continue
    return procs


def tree_rss_kb(root_pid):
    """Total RSS (KB) of `root_pid` and all its descendants, or None."""
    if not os.path.isdir("/proc"):
        return None
    procs = _proc_table()
    total = 0
    stack = [int(root_pid)]
    seen = set()
    children = {}
    for pid, (ppid, _rss) in procs.items():
        children.setdefault(ppid, []).append(pid)
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(children.get(cur, ()))
        if cur in procs:
            total += procs[cur][1] * _PAGE_KB
    return total


def kill_tree(proc):
    """SIGKILL `proc` and its process group (POSIX) / plain kill elsewhere."""
    if os.name != "nt":
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            return
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def run_capped(cmd, timeout=None, input=None, env=None, cwd=None,
               max_rss_mb=None, poll=0.05, max_output_mb=256):
    """Run `cmd` with timeout + RSS watchdog. Never raises TimeoutExpired.

    Returns a `Result`. `timed_out` / `memory_killed` tell the caller why the
    child was stopped; `returncode` is then -9 (SIGKILL).
    """
    cmd = [str(c) for c in cmd]
    if max_rss_mb is None:
        max_rss_mb = engine_budget_mb()
    t0 = time.monotonic()
    fo = tempfile.TemporaryFile()
    fe = tempfile.TemporaryFile()
    fi = None
    try:
        stdin = subprocess.DEVNULL
        if input is not None:
            fi = tempfile.TemporaryFile()
            fi.write(input)
            fi.seek(0)
            stdin = fi
        kw = {}
        if os.name != "nt":
            kw["start_new_session"] = True
        p = subprocess.Popen(cmd, stdin=stdin, stdout=fo, stderr=fe,
                             env=env, cwd=cwd, **kw)
        timed_out = False
        memory_killed = False
        deadline = (t0 + timeout) if timeout else None
        while p.poll() is None:
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                timed_out = True
                kill_tree(p)
                break
            if max_rss_mb is not None:
                rss = tree_rss_kb(p.pid)
                if rss is not None and rss >= int(max_rss_mb) * 1024:
                    memory_killed = True
                    kill_tree(p)
                    break
            time.sleep(poll)
        if timed_out or memory_killed:
            # Reap and make sure no descendant kept running in the session.
            try:
                p.wait(timeout=8)
            except Exception:
                kill_tree(p)
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
            if os.name != "nt":
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except Exception:
                    pass
        else:
            try:
                p.wait(timeout=2)
            except Exception:
                pass
        fo.seek(0)
        fe.seek(0)
        cap = int(max_output_mb) * 1024 * 1024 if max_output_mb else 0
        out = fo.read(cap + 1) if cap else fo.read()
        if cap and len(out) > cap:
            out = out[:cap]
        err = fe.read(1024 * 1024)
        rc = p.returncode
        if rc is None:
            rc = -9
        return Result(cmd, rc, out, err, timed_out, memory_killed,
                      max_rss_mb, time.monotonic() - t0)
    finally:
        for fh in (fo, fe, fi):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass


def log_exc(where, exc):
    if hussain_logger is not None:
        try:
            hussain_logger.log_exc("safe_proc." + where, exc)
        except Exception:
            pass

"""HussainTool V130 — VIP shell.

Owns the screen: header, menu loops, submenus, folder status, prompts,
PROCEED box, progress frames, status boxes, invalid-input box, theme
switcher, clears, exit + terminal restore. Every menu option is dispatched
to a REAL handler in menus.py or lua_pipeline.py. Nothing on screen is
un-boxed; the only non-boxed line allowed anywhere is the Press-ENTER
`minimal` divider.

All user input funnels through `_ask()`, so tests can script whole flows
without a terminal.
"""

# Error log. Hard import on purpose: hussain_logger ships in this directory
# and its own entry points are non-raising by construction, so a missing
# logger is a broken install that must fail loudly at import -- not a
# silent no-op that would swallow every record of what went wrong.
import hussain_logger
import os
import re
import sys
import time
from pathlib import Path

from theme_engine import (
    Theme, DEFAULT_THEME, load_theme, save_theme, THEMES, is_tty, glyph, safe_text,
    strip_ansi, terminal_metrics, display_width, BOX_TOKENS, color_support,
    brand_text, unicode_glyphs,
)
from box_engine import BoxEngine, SEP, _BOXES, _truncate, _wrap_line
from friendly_errors import friendly as friendly_error_text
import paths
import startup
import premium_ui

# No module-level version constant. It shipped as "v120" for two releases while
# the VERSION file said V121, so the menu header lied on every launch.
# paths.read_version() reads the file install.sh writes; it cannot drift from
# what is installed.
BRAND = "HUSSAIN ALI"
C = "\x1b["
RESET = C + "0m"
CLS = C + "3J" + C + "2J" + C + "H" + C + "0m"


def safe_terminal_mode():
    """ABI shells that blank on ANSI clear or cursor-up use scroll text.

    The compiled splash calls `os.system("clear")`, and several screens repaint
    by moving the cursor upward. Android wrappers with partial terminfo swallowed
    both, so the key was accepted and the next screen stayed black. Opt in with
    HUSSAIN_SAFE_TERM=1; Android/Termux and dumb terminals get it automatically.
    Termux itself is handled separately: its terminal understands ANSI clear.
    """
    raw = os.environ.get("HUSSAIN_SAFE_TERM", "").strip().lower()
    if raw:
        return raw in ("1", "true", "yes", "on")
    if os.environ.get("TERMUX_VERSION") or os.environ.get("ANDROID_ROOT"):
        return True
    term = os.environ.get("TERM", "").strip().lower()
    if term in ("dumb", "unknown"):
        return True
    try:
        return os.path.isfile("/system/build.prop")
    except Exception:
        return False


def termux_mode():
    """True for real Termux sessions, even when safe mode is forced on."""
    if os.environ.get("TERMUX_VERSION", "").strip():
        return True
    try:
        path = os.environ.get("PATH", "")
        return any("/com.termux/" in part for part in path.split(os.pathsep))
    except Exception:
        return False


def ansi_screen_mode():
    """Termux can clear the viewport and home the cursor without blanking."""
    return is_tty() and termux_mode()


def repaint_mode():
    """Whether cursor-up repaint is safe on this stream."""
    return is_tty() and (ansi_screen_mode() or not safe_terminal_mode())


def prompt_cursor_mode():
    """Termux can place typed answers on the marker row; broken ABI cannot."""
    return is_tty() and (termux_mode() or not safe_terminal_mode())

CLEAR_PAK_DROP = "CLEAR DROP FOLDER"
CLEAR_RESULT = "CLEAR RESULT FOLDER"


def _w(text):
    sys.stdout.write(text)
    sys.stdout.flush()


def _markup(code: int) -> str:
    """Compiled engine markup colour `color(N)` from a theme palette code."""
    return "color(%d)" % code


# compiled hussain module attributes -> theme roles (A-to-Z theming)
_ATTR_ROLE = {
    "INP": "prompt", "ACCENT": "accent", "VIP": "accent", "VIP2": "secondary",
    "CYAN": "secondary", "MUTED": "dim", "SUCCESS": "success",
    "ERROR": "error", "ERROR_TITLE": "error", "WARN": "warn",
    "BORDER": "border", "BORDER_DARK": "border_dark", "LINE": "border",
    "TITLE": "title", "GOLD": "brand", "GOLD_BRIGHT": "brand",
    "MATRIX": "accent",
}


def _vip_num_cycle(pal, theme_name=DEFAULT_THEME):
    """Number colour cycle for the active theme (single source of truth)."""
    from theme_engine import Theme
    return Theme(theme_name).number_cycle()


def _sync_compiled_theme(vip):
    """Push the active theme into the compiled engine's global colour attrs,
    so the WHOLE tool — welcome, key screen, wizards, numbers, every menu —
    follows the chosen theme."""
    ik = vip.hussain
    if ik is None:
        return
    pal = vip.theme._pal
    for attr, role in _ATTR_ROLE.items():
        if hasattr(ik, attr):
            code = pal.get(role, 231)
            if role == "brand":
                setattr(ik, attr, "bold underline color(%d)" % code)
            else:
                setattr(ik, attr, _markup(code))
    cyc = _vip_num_cycle(pal, vip.theme.name)
    if hasattr(ik, "_vip"):
        codes = [cyc.get(str(d), cyc.get("5", 228)) for d in range(10)]
        ik._vip = lambda i, _c=codes: "bold color(%d)" % _c[
            (int(i) if str(i).lstrip("-").isdigit() else 0) % 10]
    if hasattr(ik, "_vip_num"):
        ik._vip_num = lambda n, _m=cyc: "bold color(%d)" % _m.get(
            str(n), _m.get("5", 228))


def _fmt_dur(seconds) -> str:
    """Compact duration: 8s / 1m 04s / 1h 02m."""
    try:
        s = int(round(float(seconds)))
    except Exception:
        return "-"
    if s < 60:
        return "%ds" % s
    m, sec = divmod(s, 60)
    if m < 60:
        return "%dm %02ds" % (m, sec)
    h, m2 = divmod(m, 60)
    return "%dh %02dm" % (h, m2)


def _speed_text(rate, bytes_mode=False):
    """Canonical speed text for the newer progress contract."""
    try:
        value = float(rate)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    if value < 1048576:
        return "%d KB/s" % max(1, int(round(value / 1024.0)))
    if value < 1073741824:
        scaled = value / 1048576.0
        return ("%.0f MB/s" % scaled) if scaled >= 10 else ("%.1f MB/s" % scaled)
    scaled = value / 1073741824.0
    return ("%.0f GB/s" % scaled) if scaled >= 10 else ("%.1f GB/s" % scaled)


def _eta_text(elapsed, done, total):
    """ETA string from elapsed time and progress, or None when it is not
    meaningful (nothing done yet, or already finished)."""
    try:
        elapsed = float(elapsed)
        done = int(done)
        total = int(total)
    except Exception:
        return None
    if done <= 0 or total <= 0 or done >= total or elapsed <= 0:
        return None
    per = elapsed / done
    return _fmt_dur(per * (total - done))


# Log producers use two stable shapes. The compiled pak unpacker emits
# "  name  (N bytes)"; asset processing emits "[i/N] rel/path  (N bytes)".
# The size group must start with a digit: "engine: hussain-custom (tencent)"
# is a phase line, not a file, and must never become a numbered row.
_SIZE_RE = r"(?P<size>\d[\d,.]*\s*(?i:bytes?|[kmgt]b)?)"
_FILE_LOG_PATTERNS = (
    re.compile(
        r"^\[(?P<index>\d+)/(?P<total>\d+)\]\s+(?P<name>.+?)"
        r"(?:\s{1,}\(" + _SIZE_RE + r"\))?$"
    ),
    re.compile(r"^(?P<name>.+?)\s{1,}\(" + _SIZE_RE + r"\)$"),
)
_MAX_COLLECTED_FILES = 100000

# Bright basic ANSI. 256-colour palettes went dim/purple on a few Termux
# builds; these are the plain bright slots every ANSI terminal honours.
LIVE_BOX_ROWS = 100
_FILE_NAMES = (92, 96, 93, 94, 91, 92, 96, 93, 94, 91)


def live_box_rows():
    """Rows per live file box. 100 keeps Termux smooth; env can raise it."""
    try:
        value = int(os.environ.get("HUSSAIN_LIVE_BOX_ROWS", LIVE_BOX_ROWS))
    except (OSError, TypeError, ValueError):
        return LIVE_BOX_ROWS
    if value <= 0:
        return LIVE_BOX_ROWS
    return max(20, min(500, value))


LIVE_MAX_ROWS = 500


def live_max_rows():
    """Cap rendered file rows on huge paks; counting never stops."""
    try:
        value = int(os.environ.get("HUSSAIN_LIVE_MAX_ROWS", LIVE_MAX_ROWS))
    except (OSError, TypeError, ValueError):
        return LIVE_MAX_ROWS
    if value <= 0:
        return LIVE_MAX_ROWS
    return max(100, min(50000, value))


_FILE_NUMBER = 93
_FILE_SIZE = 96


def basic_paint(text, code, bold=True):
    """One bright basic-ANSI slot, or plain text when colour is disabled."""
    if color_support() == 0:
        return safe_text(text)
    mode = "1;%d" % code if bold else str(code)
    return "\x1b[%sm%s%s" % (mode, safe_text(text), RESET)


def _size_text(value):
    text = safe_text(value).strip()
    if text.lower().endswith(" bytes"):
        text = text[:-6].strip()
    return text


def format_file_row(index, name, size="", offset=0):
    """One real file row: number, name, byte count. No dim or purple-only."""
    try:
        number = int(index)
    except Exception:
        number = int(offset) + 1
    col = _FILE_NAMES[(number - 1 + int(offset)) % len(_FILE_NAMES)]
    row = basic_paint("%6d" % number, _FILE_NUMBER) + "  " \
        + basic_paint(safe_text(name).strip(), col)
    text_size = _size_text(size)
    if text_size:
        row += "  " + basic_paint("(" + text_size + " bytes)", _FILE_SIZE)
    return row.rstrip()


def _split_width(text, width):
    chunks, current, used = [], "", 0
    for ch in str(text):
        cw = display_width(ch)
        if used + cw > width and current:
            chunks.append(current)
            current, used = "", 0
        current += ch
        used += cw
    if current:
        chunks.append(current)
    return chunks or [""]


def format_file_lines(index, name, size="", width=72, offset=0):
    """Numbered file entry wrapped to the real box width, never truncated."""
    try:
        number = int(index)
    except Exception:
        number = int(offset) + 1
    col = _FILE_NAMES[(number - 1 + int(offset)) % len(_FILE_NAMES)]
    available = max(20, int(width or 72))
    indent = " " * 8
    chunks = _split_width(safe_text(name).strip(), available - 8)
    lines = []
    for i, chunk in enumerate(chunks):
        prefix = basic_paint("%6d" % number, _FILE_NUMBER) + "  " if i == 0 \
            else indent
        lines.append(prefix + basic_paint(chunk, col))
    text_size = _size_text(size)
    if text_size:
        suffix = "(" + text_size + " bytes)"
        if display_width(strip_ansi(lines[-1])) + 2 + display_width(suffix) <= available:
            lines[-1] += "  " + basic_paint(suffix, _FILE_SIZE)
        else:
            lines.append(indent + basic_paint(suffix, _FILE_SIZE))
    return lines


def _match_file_log(text):
    """Return (name, size, index, total) for a known per-file log line."""
    raw = safe_text(text).strip()
    for pattern in _FILE_LOG_PATTERNS:
        match = pattern.match(raw)
        if not match:
            continue
        fields = match.groupdict()
        name = (fields.get("name") or "").strip()
        if not name:
            return None
        size = (fields.get("size") or "").strip() if fields.get("size") else ""
        if size.endswith(" bytes"):
            size = size[:-6]
        index = fields.get("index")
        total = fields.get("total")
        return name, size, int(index) if index else None, int(total) if total else None
    return None


class ProgressFrame:
    """Fixed-height progress box. TTY repaints in place; a pipe gets one box
    per redraw, never a raw `[frame N]` line. All state is monotonic so a
    clock change cannot freeze or run the spinner backwards."""

    REDRAW_INTERVAL = 0.1
    SAFE_REDRAW_INTERVAL = 0.1
    SAFE_PCT_STEP = 1.0

    def __init__(self, vip, title="Working...", total=None):
        self.vip = vip
        self.title = title
        self.total = total
        self._t0 = time.monotonic()
        self._last_paint = 0.0
        self._paints = 0
        self._h = 0
        self._finished = False
        self._started = False
        self._pct = 0.0
        self._done = 0
        self._total = total or 0
        self._count_done = 0
        self._count_total = 0
        self._count_label = "Files"
        self._cur = ""
        # `_bytes` selects the speed unit. The visible counter is always a
        # bounded file count supplied by on_file/on_total, never byte totals.
        self._bytes = bool(total and int(total) >= 1048576)
        self._painted_status = None
        self._painted_bucket = None

    def _elapsed(self):
        try:
            return max(0.0, time.monotonic() - self._t0)
        except Exception:
            return 0.0

    def elapsed(self):
        return self._elapsed()

    def show(self, pct=None, done=None, total=None, cur=None,
             speed=None, eta=None, status=None, spinner=None, force=False,
             count_done=None, count_total=None, count_label=None):
        if self._finished and not force:
            return
        now = self._elapsed()
        # Record every state update before the paint throttle. Skipping a
        # repaint must never drop the final percentage/count, or the forced
        # closing frame shows stale numbers.
        if pct is not None:
            self._pct = pct
        if done is not None:
            self._done = done
        if total is not None:
            self._total = total
        if count_done is not None:
            self._count_done = max(0, int(count_done))
        if count_total is not None:
            self._count_total = max(0, int(count_total))
        if count_label is not None:
            self._count_label = safe_text(count_label)
        if cur is not None:
            self._cur = cur
        try:
            if pct is not None and float(pct) > 0:
                self._started = True
            if done is not None and int(done) > 0:
                self._started = True
        except (TypeError, ValueError):
            pass
        # A phase/on_file message before the first real counter must not paint
        # a 0% frame. Record the text above, then wait for a measured update.
        if (not force and not self._started
                and pct is None and done is None and total is None):
            return
        safe = not repaint_mode()
        interval = self.SAFE_REDRAW_INTERVAL if safe else self.REDRAW_INTERVAL
        if not force and self._paints:
            if (now - self._last_paint) < interval:
                return
            if safe:
                # In append-only mode a phase label or a single file is not a
                # reason to emit another 11-line box. Only a status change or
                # a real percentage step is meaningful enough to scroll.
                status_key = str(status or "working")
                bucket = int(self._pct // self.SAFE_PCT_STEP)
                if (status_key == self._painted_status
                        and bucket == self._painted_bucket):
                    return
        box = self.vip.box.draw_progress_box(
            title=self.title, pct=self._pct, done=self._done, total=self._total,
            cur=self._cur, speed=speed, eta=eta, elapsed=_fmt_dur(now),
            status=status, spinner=spinner, bytes_mode=self._bytes,
            count_done=self._count_done, count_total=self._count_total,
            count_label=self._count_label)
        self.vip._paint_frame(box, prev_h=self._h, reset=self._paints == 0)
        self._h = box.count("\n") + 1
        self._paints += 1
        self._last_paint = now
        self._painted_status = str(status or "working")
        self._painted_bucket = int(self._pct // self.SAFE_PCT_STEP)

    def step(self, done, total, cur=None, bytes_mode=None):
        """Progress across N units. One adapter for tencent_pak, compiled
        `_ProgressUI` and savegames — (done, total, path)."""
        elapsed = self._elapsed()
        if bytes_mode is None:
            try:
                bytes_mode = bool(total and int(total) >= 1048576)
            except (TypeError, ValueError):
                bytes_mode = False
        if bytes_mode:
            self._bytes = True
        speed = None
        try:
            if done and elapsed > 0:
                speed = _speed_text(float(done) / elapsed, self._bytes)
        except Exception:
            speed = None
        pct = (100.0 * float(done) / float(total)) if total else 0.0
        self.show(pct=pct, done=done, total=total, cur=cur, speed=speed,
                  eta=_eta_text(elapsed, done, total), status="working",
                  spinner=glyph("spinner")[
                      self._paints % max(1, len(glyph("spinner")))])

    def phase(self, text):
        self.show(cur=text, status="working", spinner=glyph("spinner")[
            self._paints % max(1, len(glyph("spinner")))])

    def current(self, text):
        """Remember a per-file label without repainting. The final frame gets
        it; streaming file callbacks must not flood append-only scrollback."""
        self._cur = safe_text(text)
        if self._cur:
            self._started = True

    def close(self, cur=None):
        """Final frame. Keep the last real counters; never invent a value."""
        self.show(cur=cur, status="done", spinner=glyph("ok"), force=True)
        self._finished = True

    def handoff(self, result_box):
        """Erase the progress frame (TTY) and emit one result box once."""
        if not self._finished:
            self.close()
        if repaint_mode() and self._h:
            self.vip.write(C + "%dA" % self._h + C + "J")
        self.vip.write(result_box + "\n")

    def clear(self):
        """Erase the live frame without writing anything in its place."""
        if not self._finished:
            self.close()
        if repaint_mode() and self._h:
            self.vip.write(C + "%dA" % self._h + C + "J")
        self._h = 0


class _ProgressAdapter:
    """One callback object satisfying every progress convention in the tool.

    With `collect_files=True`, per-file log lines are buffered once instead of
    repainting the single `Current :` row. The caller prints the buffered rows
    in one result box and clears the live frame first, so nothing is shown
    twice. Default callbacks keep the old live behaviour for other flows.
    """

    def __init__(self, frame, collect_files=False):
        self.frame = frame
        self.collect_files = bool(collect_files)
        self.files = []
        self._seen = set()
        self._file_no = 0
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _record_file(self, text, index=None, total=None, repaint=False):
        if not self.collect_files or self._closed:
            return False
        parsed = _match_file_log(text)
        if parsed is None:
            return False
        name, size, parsed_index, parsed_total = parsed
        stored = name + ("  (%s bytes)" % size if size else "")
        key = stored.strip().casefold()
        if key in self._seen:
            return True
        self._seen.add(key)
        if len(self.files) < _MAX_COLLECTED_FILES:
            self.files.append(stored)
        use_index = index if index is not None else parsed_index
        use_total = total if total is not None else parsed_total
        if use_index is not None and use_total:
            self.frame.step(use_index, use_total)
        elif repaint:
            self.frame.phase(name)
        return True

    def progress(self, done, total, fp=None):
        if fp is not None and self._record_file(str(fp), repaint=False):
            return
        # on_file owns the Current row: it has the real byte size and a stable
        # number. A progress callback's fp is only a path hint and must not
        # replace that row with an unnumbered path.
        self.frame.step(done, total, None)

    def on_file(self, fp=None, size=None):
        if fp is None:
            return
        if isinstance(fp, (tuple, list)):
            name = str(fp[0]) if fp else ""
            size = size if size is not None else (
                fp[1] if len(fp) > 1 else None)
        else:
            name = str(fp)
        self._file_no += 1
        size_text = _size_text(str(size)) if size is not None else ""
        raw = safe_text(name).strip()
        record_text = raw + (("  (%s bytes)" % size_text) if size_text else "")
        text = "%6d  %s" % (self._file_no, raw)
        if size_text:
            text += "  (%s bytes)" % size_text
        self._record_file(record_text, repaint=False)
        # Multiple callbacks report the same file (on_file + progress + log).
        # Remember the newest label for the final frame, but never repaint per
        # file: append-only shells would emit one full box for every path.
        self.frame.current(safe_text(text))

    def step(self, done, total, cur=None):
        self.frame.step(done, total, cur)

    def phase(self, text):
        self.frame.phase(safe_text(text))

    def log(self, text):
        value = safe_text(text)
        if self._record_file(value, repaint=False):
            return
        self.frame.phase(value)

    def close(self, cur=None):
        if self._closed:
            return
        self._closed = True
        self.frame.close(cur)

    def handoff(self, result_box):
        self.frame.handoff(result_box)

    def clear(self):
        self.frame.clear()

    def elapsed(self):
        return self.frame.elapsed()


def _stat_size(root, name):
    """Real byte count for a direct path callback, never a guessed number."""
    raw = safe_text(name).strip()
    if not raw:
        return ""
    candidates = [Path(raw)]
    if root is not None:
        try:
            candidates.append(Path(root) / raw)
        except Exception:
            pass
    for candidate in candidates:
        try:
            if candidate.is_file():
                return str(candidate.stat().st_size)
        except OSError:
            continue
    return ""


class LiveFileBoxes:
    """One streaming box for a whole operation.

    The header and operation rows open once. Every reported file is appended
    immediately as a real numbered row. The footer closes the same box with the
    final count, so 5,000 paths and 100,000 files stay in one scrollable frame
    on PC and Termux. No repaint, no cursor-up, no throttled 0% frame.
    """

    def __init__(self, vip, title, per_box=None, root=None, context=None,
                 max_rows=None):
        self.vip = vip
        self.title = safe_text(title)
        self.per_box = max(1, int(per_box or live_box_rows()))
        self.max_rows = max(1, int(max_rows or live_max_rows()))
        self.context = [tuple(x) for x in (context or ()) if len(x) == 2]
        self.root = root
        self.rows = []
        self.count = 0
        self.total = 0
        self.files = []
        self._seen = set()
        self._closed = False
        self._t0 = time.monotonic()
        self._b = _BOXES["heavy"]
        self._inner_w = max(20, int(vip.box._resolve_width(None)) - 4)
        header = []
        for label, value in self.context:
            text = safe_text(value).strip()
            if text:
                header.append(basic_paint(safe_text(label) + " : ", 93)
                              + basic_paint(text, 96))
        header.append(basic_paint("OPER : " + self.title, 94)
                      + "   "
                      + basic_paint("STATUS : LIVE", 92))
        prefix = vip.box.draw_box(header, "heavy", title=self.title,
                                  color_role="accent").splitlines()
        self._bottom = prefix[-1]
        self._write_lines(prefix[:-1])

    def _write_lines(self, lines):
        writer = getattr(self.vip, "write", None)
        if callable(writer):
            writer("\n".join(str(x) for x in lines) + "\n")
        else:
            sys.stdout.write("\n".join(str(x) for x in lines) + "\n")
            sys.stdout.flush()

    def elapsed(self):
        return max(0.0, time.monotonic() - self._t0)

    def add_file(self, name, size=None, index=None, total=None):
        if self._closed:
            return False
        shown_name = safe_text(name).strip()
        if not shown_name:
            return False
        text_size = _size_text(size)
        if not text_size:
            text_size = _stat_size(self.root, shown_name)
        key = (shown_name.casefold(), text_size.casefold())
        if key in self._seen:
            return True
        self._seen.add(key)
        self.count += 1
        if total:
            try:
                self.total = int(total)
            except Exception:
                pass
        try:
            number = int(index) if index is not None else self.count
        except (TypeError, ValueError):
            number = self.count
        stored = shown_name + (("  (%s bytes)" % text_size) if text_size else "")
        if len(self.files) < _MAX_COLLECTED_FILES:
            self.files.append(stored)
        # Counting and collection never stop; only painted rows are capped so a
        # 100k-file pak emits one placeholder instead of megabytes of rows.
        if self.count > self.max_rows:
            return True
        if self.count == self.max_rows:
            self._write_lines([self.vip.box._row(
                self._b, _truncate("… +more", self._inner_w),
                self._inner_w, "left")])
            return True
        painted = []
        for line in format_file_lines(number, shown_name, text_size,
                                      width=self._inner_w):
            painted.append(self.vip.box._row(
                self._b, _truncate(line, self._inner_w), self._inner_w, "left"))
        self._write_lines(painted)
        return True

    def _summary(self):
        return (basic_paint("FILES : %d" % self.count, _FILE_NUMBER)
                + "   " + basic_paint("ELAPSED : " + _fmt_dur(self.elapsed()),
                                      _FILE_SIZE)
                + "   " + basic_paint("STATUS : DONE", 92))

    def close(self):
        if self._closed:
            return
        self._closed = True
        footer = [
            self.vip.box._divider(self._b, self._inner_w, "accent"),
            self.vip.box._row(self._b, _truncate(self._summary(), self._inner_w),
                              self._inner_w, "left"),
            self._bottom,
        ]
        self._write_lines(footer)


class _LiveFileAdapter:
    """The engine-facing callback over :class:`LiveFileBoxes`.

    Engines in this tool call one or more of `log`, `on_file`, `progress`,
    `step` and `phase`. All of them funnel into one deduplicated file stream;
    phase text that is not a real file is ignored so no raw line escapes a box.
    """

    def __init__(self, boxes):
        self.boxes = boxes
        self.vip = boxes.vip
        self.files = boxes.files
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def set_root(self, root):
        self.boxes.root = root

    def _add(self, name, size=None, index=None, total=None):
        return self.boxes.add_file(name, size, index, total)

    def _record_text(self, text):
        parsed = _match_file_log(safe_text(text))
        if parsed is None:
            return False
        name, size, index, total = parsed
        return self._add(name, size, index, total)

    def _add_direct(self, value, index=None, total=None, size=None):
        if value is None:
            return False
        if isinstance(value, dict):
            name = value.get("name") or value.get("path") or value.get("file")
            size = size if size is not None else value.get("size")
        elif isinstance(value, (tuple, list)):
            name = value[0] if value else ""
            size = size if size is not None else (value[1] if len(value) > 1 else None)
        else:
            name, size = value, size
        if name is None:
            return False
        return self._add(name, size, index, total)

    def log(self, text):
        # Log lines are file evidence only when they parse as a file row.
        # Phase strings such as "engine: hussain-custom (tencent)" are not files.
        if not self._closed:
            self._record_text(text)

    def on_file(self, fp=None, size=None):
        if self._closed:
            return
        self._add_direct(fp, size=size)

    def progress(self, done, total, fp=None):
        # The unpacker logs each row with its real byte count immediately after
        # this call. Waiting for that log avoids duplicate rows and keeps bytes
        # in brackets instead of guessing from a possibly partial file.
        if not self._closed and total:
            self.boxes.total = int(total)

    def step(self, done, total, cur=None):
        if not self._closed and total:
            self.boxes.total = int(total)

    def phase(self, text):
        # Never promote a phase line into a numbered file row.
        return

    def close(self, cur=None):
        if self._closed:
            return
        self._closed = True
        self.boxes.close()

    def clear(self):
        # One streaming box cannot be erased. Engines call clear() when handing
        # off to a result panel; closing it writes the final footer exactly once.
        self.close()

    def handoff(self, result_box):
        self.close()
        self.vip.write(result_box + "\n")

    def elapsed(self):
        return self.boxes.elapsed()


_UNPACK_STATE = {"active": False, "started": False, "completed": False,
                 "depth": 0}


def clear_unpack_state():
    """Drop unpack-only routing after the final UNPACKED result box."""
    _UNPACK_STATE.update(active=False, started=False, completed=False,
                         depth=0)


def _unpack_vip():
    try:
        import hussain_patch
        return getattr(getattr(hussain_patch, "hussain", None), "_vip_ref", None)
    except Exception:
        return None


def _write_unpacking():
    """Track the phase without painting a bare text line."""
    _UNPACK_STATE["started"] = True


def _write_unpacked():
    """Track completion without painting a bare text line."""
    _UNPACK_STATE["completed"] = True


class _UnpackProgressCallback:
    """One progress box for UNPACK. Engine chatter never becomes a file list.

    The bar measures bytes; the visible counter measures files. Those two
    streams arrive through different callbacks and are kept monotonic.
    """

    def __init__(self, vip, title="UNPACKING"):
        self.vip = vip
        self.frame = ProgressFrame(vip, title=title, total=0)
        self.frame._bytes = True
        self.files = []
        self.total = 0
        self._file_no = 0
        self._bytes_done = 0
        self._bytes_total = 0
        self._pct = 0.0
        self._cur = "Preparing"
        self._closed = False
        self.frame.show(pct=0.0, done=0, total=0, cur=self._cur,
                        speed="-", eta="-", status="working",
                        spinner=glyph("spinner")[0], force=True,
                        count_done=0, count_total=0, count_label="Files")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def set_root(self, root):
        return None

    def log(self, text):
        return False

    def _rate(self):
        elapsed = self.frame.elapsed()
        if elapsed <= 0 or self._bytes_done <= 0:
            return "-"
        return _speed_text(self._bytes_done / elapsed, True) or "-"

    def _paint(self, status="working"):
        if self._closed:
            return
        if self._bytes_total:
            self._pct = max(self._pct,
                            min(100.0, 100.0 * self._bytes_done / self._bytes_total))
        elif self.total:
            self._pct = max(self._pct,
                            min(100.0, 100.0 * self._file_no / self.total))
        eta = _eta_text(self.frame.elapsed(), self._bytes_done, self._bytes_total)
        self.frame.show(pct=self._pct, done=self._bytes_done,
                        total=self._bytes_total, cur=self._cur,
                        speed=self._rate(), eta=eta or "-", status=status,
                        spinner=(glyph("ok") if status == "done"
                                 else glyph("spinner")[
                                     self.frame._paints
                                     % max(1, len(glyph("spinner")))]),
                        count_done=self._file_no, count_total=self.total,
                        count_label="Files")

    def on_total(self, files=None, bytes_total=None):
        if files is not None:
            try:
                self.total = max(self.total, int(files))
            except (TypeError, ValueError):
                pass
        if bytes_total is not None:
            try:
                self._bytes_total = max(self._bytes_total, int(bytes_total))
            except (TypeError, ValueError):
                pass

    def on_file(self, fp=None, size=None):
        if fp is None:
            return False
        self._file_no += 1
        if isinstance(fp, (tuple, list)):
            name = str(fp[0]) if fp else ""
        else:
            name = str(fp)
        self._cur = Path(safe_text(name)).name or "-"
        self._paint()
        return True

    def progress(self, done, total, fp=None):
        try:
            self._bytes_done = max(self._bytes_done, int(done or 0))
        except (TypeError, ValueError):
            pass
        try:
            self._bytes_total = max(self._bytes_total, int(total or 0))
        except (TypeError, ValueError):
            pass
        if fp is not None and self._file_no == 0:
            self._cur = Path(safe_text(fp)).name or "-"
        self._paint()
        return True

    def step(self, done, total, cur=None):
        if cur is not None:
            self._cur = safe_text(cur) or self._cur
        return self.progress(done, total)

    def phase(self, text):
        self._cur = safe_text(text) or self._cur
        return None

    def current(self, text):
        self._cur = safe_text(text) or self._cur
        return None

    def close(self, cur=None):
        if self._closed:
            return
        if cur is not None:
            self._cur = safe_text(cur) or self._cur
        if self.total:
            self._file_no = max(self._file_no, self.total)
        if self._bytes_total:
            self._bytes_done = max(self._bytes_done, self._bytes_total)
        self._pct = 100.0
        self._paint(status="done")
        self._closed = True

    def clear(self):
        if not self._closed:
            self.close()
        self.frame.clear()

    def handoff(self, result_box):
        if not self._closed:
            self.close()
        self.frame.handoff(result_box)

    def elapsed(self):
        return self.frame.elapsed()



def make_live_file_callback(vip, title, per_box=None, root=None, context=None,
                            max_rows=None):
    if (_UNPACK_STATE.get("active")
            or str(title).strip().upper() == "UNPACKING"):
        return _UnpackProgressCallback(vip, title=title)
    return _LiveFileAdapter(
        LiveFileBoxes(vip, title, per_box, root, context=context,
                      max_rows=max_rows))


def make_progress_callback(vip, title="Working...", total=None,
                           collect_files=False, unpack=None):
    use_unpack = bool(unpack) if unpack is not None else (
        _UNPACK_STATE.get("active")
        or str(title).strip().upper() == "UNPACKING")
    if use_unpack:
        return _UnpackProgressCallback(vip, title=title)
    return _ProgressAdapter(
        ProgressFrame(vip, title=title, total=total),
        collect_files=collect_files,
    )




def _boxed_box(text, title="INFO", role="info"):
    """A standalone box for fallback paths that have no `Vip` instance."""
    lines = str(text).rstrip("\n").splitlines() or [""]
    try:
        return BoxEngine(load_theme()).draw_box(
            [safe_text(line) for line in lines], "heavy",
            title=safe_text(title), color_role=role)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui._boxed_box", _hussain_exc)
        return "[%s]\n%s" % (title, "\n".join(safe_text(x) for x in lines))


def _boxed_write(text, title="INFO", role="info"):
    try:
        sys.stdout.write(_boxed_box(text, title, role) + "\n")
        flush = getattr(sys.stdout, "flush", None)
        if flush:
            flush()
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui._boxed_write", _hussain_exc)


def _patched_print(*args, **kwargs):
    """Module-local replacement for `hussain_patch.print` fallbacks."""
    sep = str(kwargs.get("sep", " "))
    text = sep.join(str(value) for value in args)
    end = kwargs.get("end", "\n")
    if end is not None:
        text += str(end)
    if not text.strip():
        return
    try:
        import hussain_patch
        vip = getattr(getattr(hussain_patch, "hussain", None), "_vip_ref", None)
    except Exception:
        vip = None
    body = "\n".join(friendly_error_text(line) for line in
                     text.rstrip("\n").splitlines())
    if vip is not None:
        try:
            vip.write(_boxed_box(body, title="INFO", role="info") + "\n")
            return
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._patched_print:vip", _hussain_exc)
    _boxed_write(body, title="INFO", role="info")


def _safe_progress_init(self, title=None, subtitle=""):
    """Replace compiled `_ProgressUI.__init__` without its hidden side effects.

    The shipped bytecode appends to ~/.termux/termux.properties, calls
    `termux-reload-settings`, and chmods bundled binaries merely to construct a
    progress object. None of that belongs in a renderer.
    """
    self.title = safe_text(title) if title else "Working..."
    self.subtitle = safe_text(subtitle) if subtitle else ""
    self.files = []
    self.done = 0
    self.total = 0
    self.name = ""
    self.count = 0
    self._lt = 0.0
    try:
        from rich.console import Console
        self._console = Console(highlight=False)
    except Exception:
        self._console = None


def _async_engine_run(engine_id, src, timeout=240):
    """Drop-in `hussain_patch.run_engine`: worker + live progress + cancel.

    The caller still receives the ordinary result dict; only the execution
    model changes. CTRL+C cancels a child process and cooperatively cancels an
    in-process engine instead of leaving the screen frozen. UI painting and
    event handling are isolated: a broken frame can never abort the engine.
    """
    try:
        import engine_menu
        task = engine_menu.start_engine(engine_id, Path(src), timeout=timeout)
    except Exception as exc:
        hussain_logger.log_exc("vip_ui.async:start", exc)
        return dict(ok=False, engine=engine_id, out_path=None,
                    err="engine could not start")

    def vip_ref():
        try:
            import hussain_patch
            return getattr(getattr(hussain_patch, "hussain", None), "_vip_ref", None)
        except Exception:
            return None

    frame = None
    try:
        vip = vip_ref()
        if vip is not None:
            title = "Engine: %s (CTRL+C cancel)" % safe_text(engine_id)
            frame = ProgressFrame(vip, title=title)
            frame.show(pct=1.0, done=0, total=1, status="working", force=True)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.async:frame-init", _hussain_exc)
        frame = None

    def frame_call(fn, *args, **kwargs):
        if frame is None:
            return
        try:
            fn(*args, **kwargs)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.async:frame", _hussain_exc)

    def on_event(event):
        if not isinstance(event, dict):
            return
        kind = str(event.get("type", ""))
        text = safe_text(event.get("text", "")).strip()
        if kind == "phase" and text:
            frame_call(frame.phase, text[:160])
        elif kind in ("stdout", "stderr") and text:
            tail = text.splitlines()[-1].strip()
            if tail:
                if kind == "stderr":
                    hussain_logger.log_info(tail)
                    frame_call(frame.phase, "Engine reported an error")
                else:
                    frame_call(frame.phase, friendly_error_text(tail)[:160])

    def pump(deadline, cancel_first=False):
        if cancel_first:
            try:
                task.cancel()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui.async:cancel", _hussain_exc)
        while not task.done:
            try:
                events = task.drain()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui.async:drain", _hussain_exc)
                events = ()
            for event in events:
                try:
                    on_event(event)
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("vip_ui.async:event", _hussain_exc)
            if time.monotonic() >= deadline:
                try:
                    task.cancel()
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("vip_ui.async:timeout", _hussain_exc)
                return dict(ok=False, cancelled=True, engine=engine_id,
                            out_path=None, err="engine timed out")
            time.sleep(0.02)
        try:
            result = task.result
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.async:result", _hussain_exc)
            result = None
        for event in task.drain():
            try:
                on_event(event)
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui.async:tail", _hussain_exc)
        return result

    hard_deadline = time.monotonic() + max(10.0, float(timeout or 240) + 30.0)
    try:
        result = pump(hard_deadline)
    except KeyboardInterrupt:
        frame_call(frame.phase, "cancel requested")
        result = pump(time.monotonic() + 10.0, cancel_first=True)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.async:pump", _hussain_exc)
        result = dict(ok=False, engine=engine_id, out_path=None,
                      err="The engine runner could not finish. See error.log.")

    if not isinstance(result, dict):
        result = dict(ok=False, engine=engine_id, out_path=None,
                      err="engine returned no result")
    label = "cancelled" if result.get("cancelled") else (
        "done" if result.get("ok") else "failed")
    frame_call(frame.close, cur=label)
    return result


def _mark_outcome(vip, outcome):
    fn = getattr(vip, "_mark_outcome", None)
    if callable(fn):
        fn(outcome)
    else:
        try:
            vip._last_outcome = outcome
        except Exception:
            pass


def _savegames_target(vip, target):
    """Run one canonical SAVEGAMES target through its real engine function."""
    import savegames
    import paths

    try:
        folder = paths.extended_path(paths.DROP_SAVEGAMES)
        folder.mkdir(parents=True, exist_ok=True)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui._savegames_target:mkdir", _hussain_exc)

    encrypt_mode = target == "savegames_encrypt"
    label = "Encrypt" if encrypt_mode else "Decrypt"
    ext = savegames.SRC_EXT if encrypt_mode else savegames.SAV_EXT
    files = (savegames._collect_encrypt_files() if encrypt_mode
             else savegames._list_save_files(folder))
    if not files:
        vip.cls()
        try:
            folder_has_entries = any(folder.iterdir())
        except OSError:
            folder_has_entries = True
        message = ["No %s files found" % ext,
                   "%s/ has no %s file" % (paths.folder_label(folder), ext)]
        if folder_has_entries:
            vip.error_box(message)
        else:
            vip.error_box(
                message,
                next_step="drop a %s into %s/"
                          % (".json source" if encrypt_mode else ".sav/.gvas",
                             paths.folder_label(folder)))
        vip.wait_enter()
        _mark_outcome(vip, "ERROR")
        return

    src = savegames._pick_file(
        vip, files, "SAVEGAMES TOOL",
        "%s — PICK %s FILE" % (label.upper(), ext.upper()))
    if src is None:
        _mark_outcome(vip, "CANCEL")
        return

    vip.cls()
    show_context = getattr(vip, "show_file_context", None)
    if callable(show_context):
        try:
            show_context(
                src.name, [p.name for p in files if p != src],
                title="SAVEGAMES FILE", mode=label,
                target=paths.folder_label(src.parent),
                output=paths.folder_label(paths.RESULT_SAVEGAMES),
                limit=12)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._savegames_target:context", _hussain_exc)
    handler = savegames.encrypt if encrypt_mode else savegames.decrypt
    vip._run_action("SaveGames - %s" % label,
                    lambda v, _s=src: handler(v, _s))


def _canonical_savegames_run(vip):
    """The only SAVEGAMES entry point: render CATEGORY_SAVEGAMES from specs."""
    import menus
    if not vip.require_key():
        return
    while True:
        vip.cls()
        vip.write("\n\n".join(
            vip.render_menu(menus.CATEGORY_SAVEGAMES)) + "\n")
        got = vip.prompt_in(
            menus.menu_choices(menus.CATEGORY_SAVEGAMES),
            glyph("arrow") + " SELECT:",
            main=menus.menu_choice_title(menus.CATEGORY_SAVEGAMES))
        status = menus.dispatch(vip, menus.CATEGORY_SAVEGAMES, got)
        if status in ("BACK", "EXIT"):
            _mark_outcome(vip, "CANCEL")
            return


def _wrap_unpack(fn):
    if fn is None or getattr(fn, "_hussain_unpack_only", False):
        return fn

    def _unpack_only(*args, **kwargs):
        # Nested UNPACK helpers must not end the two-line window early: only
        # the outermost entry clears it after completion has been emitted.
        if _UNPACK_STATE.get("active"):
            return fn(*args, **kwargs)
        _UNPACK_STATE.update(active=True, started=False, completed=False,
                             depth=1)
        try:
            return fn(*args, **kwargs)
        finally:
            _UNPACK_STATE.update(active=False, started=False, completed=False,
                                 depth=0)
    setattr(_unpack_only, "_hussain_unpack_only", True)
    return _unpack_only


def _unpack_aware_pause(original_pause):
    if getattr(original_pause, "_hussain_unpack_aware", False):
        return original_pause

    def _pause(*args, **kwargs):
        if _UNPACK_STATE.get("active"):
            return None
        return original_pause(*args, **kwargs)
    setattr(_pause, "_hussain_unpack_aware", True)
    return _pause


def _install_runtime_patches():
    """Install only structural compatibility patches; never rewrite the UI."""
    if getattr(_install_runtime_patches, "_done", False):
        return
    setattr(_install_runtime_patches, "_done", True)

    # Compiled progress renderer: no terminal config writes or reload command.
    try:
        import hussain
        cls = getattr(hussain, "_ProgressUI", None)
        if cls is not None and not getattr(cls.__init__, "_hussain_safe", False):
            setattr(_safe_progress_init, "_hussain_safe", True)
            cls.__init__ = _safe_progress_init
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.patch:progress", _hussain_exc)

    # Fallback prompts and fatal errors stay boxed; engines stay cancellable.
    try:
        import hussain_patch
        if not getattr(hussain_patch, "_hussain_print_patched", False):
            setattr(_patched_print, "_hussain_print_patched", True)
            hussain_patch.print = _patched_print
            hussain_patch._hussain_print_patched = True
        if not getattr(hussain_patch.run_engine, "_hussain_async", False):
            setattr(_async_engine_run, "_hussain_async", True)
            hussain_patch.run_engine = _async_engine_run
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.patch:hussain_patch", _hussain_exc)

    # One dispatcher, one SAVEGAMES menu, dynamic THEMES routed to apply_theme.
    try:
        import menus

        if not getattr(menus.dispatch, "_hussain_canonical", False):
            original_dispatch = menus.dispatch

            def _dispatch(vip, category, raw_choice):
                cat = str(category).upper()
                key = menus.normalize_choice(raw_choice)
                target = next((t for k, _l, _h, t
                               in menus.menu_entries(cat) if k == key), None)
                if cat == menus.CATEGORY_THEMES and target and target.startswith("theme_"):
                    try:
                        vip.apply_theme(int(target.rsplit("_", 1)[1]))
                        return "OK"
                    except Exception as _hussain_exc:
                        hussain_logger.log_exc("vip_ui.dispatch:theme", _hussain_exc)
                        vip.invalid_box(key)
                        return "INVALID"
                if cat == menus.CATEGORY_SAVEGAMES and target in (
                        "savegames_encrypt", "savegames_decrypt"):
                    _savegames_target(vip, target)
                    return "OK"
                if cat == menus.CATEGORY_MAIN and target == "run_clean":
                    fn = getattr(vip, "run_clean", None)
                    if callable(fn):
                        fn()
                        return "OK"
                leaf_labels = {
                    "pak_unpack": "PAK Unpack", "pak_inject": "PAK Inject",
                    "pak_repack": "PAK Repack", "pak_custom": "Custom Pak",
                    "lua_compile": "Lua Compile", "lua_decompile": "Lua Decompile",
                }
                if cat in (menus.CATEGORY_PAK, menus.CATEGORY_LUA) \
                        and target in leaf_labels:
                    fn = getattr(menus, target, None)
                    if callable(fn):
                        vip._run_action(leaf_labels[target], fn)
                        return "OK"
                return original_dispatch(vip, category, raw_choice)

            setattr(_dispatch, "_hussain_canonical", True)
            menus.dispatch = _dispatch

        if not getattr(menus.savegames_run, "_hussain_canonical", False):
            setattr(_canonical_savegames_run, "_hussain_canonical", True)
            menus.savegames_run = _canonical_savegames_run
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.patch:menus", _hussain_exc)

    # The savegames engine's private duplicated menu must not be reachable.
    try:
        import savegames
        if not getattr(savegames.run, "_hussain_canonical", False):
            savegames.run = _canonical_savegames_run
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.patch:savegames", _hussain_exc)

    # Keep UNPACK's progress box separate from its final result box.
    try:
        import hussain_patch
        ik = getattr(hussain_patch, "hussain", None)
        if ik is not None:
            fn = getattr(ik, "pak_extract", None)
            if callable(fn) and not getattr(fn, "_hussain_unpack_wrapped", False):
                wrapped = _wrap_unpack(fn)
                setattr(wrapped, "_hussain_unpack_wrapped", True)
                setattr(ik, "pak_extract", wrapped)
            pause = getattr(ik, "pause", None)
            if callable(pause) and not getattr(pause, "_hussain_unpack_aware", False):
                setattr(ik, "pause", _unpack_aware_pause(pause))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("vip_ui.patch:unpack", _hussain_exc)


class Vip:
    def __init__(self, hussain=None, stream=None):
        self.hussain = hussain
        self.stream = stream or sys.stdout
        self.theme = load_theme()
        self.box = BoxEngine(self.theme)
        self._frame_no = 0
        self._frame_h = 0
        self._prompt_cursor_down = 0
        self._last_outcome = None
        self._last_input_eof = False
        # Held for this process only. The handle cannot be replayed as a key;
        # the plaintext is discarded by keygate immediately after verification.
        self._hussain_session_handle = ""
        self._hussain_session_key = ""
        # The compiled engine panels (hussain_patch._engine_error_panel and
        # _engine_success_panel) draw their own tables and never call back into
        # this class, so their result used to be invisible to `remember()`:
        # a run where EVERY file failed still showed "✓ done" on the main menu.
        # A back-reference lets those panels record the real outcome.
        try:
            if self.hussain is not None:
                self.hussain._vip_ref = self
                if safe_terminal_mode():
                    # Compiled screens call the module-global clear_screen and
                    # rich's console.clear. Both emit terminfo sequences that
                    # blank ABI sessions, so route them through our own clear.
                    # Termux clears the viewport and scrollback; other ABI
                    # shells keep the older scroll-clear path.
                    self.hussain.clear_screen = self.cls
                    console = getattr(self.hussain, "console", None)
                    if console is not None:
                        if termux_mode():
                            console.clear = lambda *a, **k: self.cls()
                        else:
                            console.clear = lambda *a, **k: None
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.Vip.__init__:169", _hussain_exc)
        _sync_compiled_theme(self)

    # ------------------------------------------------------ io primitives
    def write(self, text):
        text = brand_text(text, getattr(self, "theme", None))
        try:
            self.stream.write(text)
            flush = getattr(self.stream, "flush", None)
            if flush:
                flush()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.write:135", _hussain_exc)
            _w(text)

    def write_prompt_box(self, box, marker, fallback=None):
        """Write a box and put the typed answer on its marker row.

        Terminal echo starts wherever the cursor sits. Leaving it below the
        box made every answer look detached from the prompt, so TTY sessions
        move back onto the marked row. Pipes and scripted `_ask` overrides
        keep the plain box + newline path. The marker is already visible in
        the box; no extra input row is printed.
        """
        self.write(box + "\n")
        if not prompt_cursor_mode():
            return
        lines = box.splitlines()
        if not lines:
            return
        target = strip_ansi(safe_text(str(marker)))
        # Search each candidate across the whole box before falling back.
        # The contextual title also lives in the box, so a per-line scan that
        # checks every candidate at once put the cursor in the top border and
        # made typed answers appear after the title instead of after SELECT.
        hit = None
        for needle in (x for x in (target, fallback, "SELECT") if x):
            for i, line in enumerate(lines[:-1]):
                pos = strip_ansi(line).find(needle)
                if pos >= 0:
                    hit = (i, pos + len(needle))
                    break
            if hit is not None:
                break
        if hit is None:
            return
        idx, end = hit
        up = len(lines) - idx
        width = self.box._resolve_width(None)
        col = min(max(1, end + 2), max(1, width - 1))
        self._prompt_cursor_down = up
        self.write(C + "%dA" % up + C + "%dG" % col)

    def restore_prompt_cursor(self):
        """Return from a prompt row to the line below its box.

        Hidden key input emits no newline, so the next panel would otherwise
        be painted inside the prompt box. Visible input resets this itself.
        """
        down = int(getattr(self, "_prompt_cursor_down", 0) or 0)
        self._prompt_cursor_down = 0
        if down <= 0 or not prompt_cursor_mode():
            return
        self.write(C + "%dE" % down)

    def _ask(self, prompt):
        """Read one line. Overridable in tests."""
        try:
            ans = input(prompt)
        except EOFError as _hussain_exc:
            hussain_logger.log_exc("vip_ui._ask:143", _hussain_exc)
            try:
                self.hussain._EOF = True
            except Exception:
                pass
            return ""
        except KeyboardInterrupt:
            try:
                self.hussain._EOF = True
            except Exception:
                pass
            return ""
        if is_tty():
            # Termux doesn't echo the Enter newline — advance the cursor so
            # the next screen/panel starts on a fresh line, never glued to
            # the "Choose ..." prompt.
            self.write("\n")
        # A successful read clears a prior EOF/Ctrl+C. Without this, one dry
        # piped line poisons every later handler's eof_exit() guard forever.
        try:
            self.hussain._EOF = False
        except Exception:
            pass
        self._prompt_cursor_down = 0
        return ans

    def cls(self):
        if termux_mode():
            # Termux understands the standard clear sequence. Newline padding
            # kept old screens in scrollback, so every menu looked shifted into
            # the middle of the screen. Clear the viewport and scrollback, then
            # home the cursor so each screen starts at row one.
            if is_tty():
                self.write(CLS)
            return
        if safe_terminal_mode():
            height = terminal_metrics()[1]
            self.write("\n" * max(2, min(40, height)))
            return
        if is_tty():
            self.write(CLS)

    def reset_term(self):
        if is_tty():
            self.write(C + "0m")

    def pause(self, sec=1.0):
        try:
            time.sleep(sec)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.pause:166", _hussain_exc)
            pass

    def wait_enter(self, label="Press ENTER to continue"):
        """Manual continue on a real terminal; scripted runs cannot hang."""
        if label:
            self.write(self.theme.apply("  " + label + " ", "dim") + "\n")
        if is_tty():
            self._ask("")

    def result_panel(self, lines, title="RESULT", summary=(), ok=True,
                     page_lines=8, dump_name=None, keep_page=False):
        """One bounded result panel, paged in place. `F` dumps all lines to
        RESULT. This owns NO continue: the caller supplies the single
        `wait_enter()` or compiled `pause()` so the count stays at one."""
        rows = [safe_text(str(x)).replace("\r", " ").replace("\n", " ")
                for x in lines]
        head = [safe_text(str(x)) for x in summary]
        self._last_outcome = "SUCCESS" if ok else "ERROR"
        style, _title, role = BOX_TOKENS["success" if ok else "error"]
        page_lines = max(3, min(12, int(page_lines or 8)))
        pages = max(1, (len(rows) + page_lines - 1) // page_lines)
        page = 0
        dump_note = ""
        first_h = 0
        while True:
            a, b = page * page_lines, min(len(rows), (page + 1) * page_lines)
            body = list(head)
            if head and rows:
                body.append(SEP)
            body.extend(rows[a:b])
            if dump_note:
                body.append("")
                body.append(dump_note)
            if pages > 1:
                body.append(SEP)
                body.append("Page %d/%d   lines %d-%d of %d   [ENTER] next  [Q] quit  [F] dump"
                            % (page + 1, pages, a + 1, b, len(rows)))
            box = self.box.draw_box(body, style, title=safe_text(title),
                                    color_role=role)
            self._paint_frame(box, prev_h=first_h, reset=page == 0)
            first_h = box.count("\n") + 1
            if pages == 1:
                break
            if keep_page:
                break
            ans = self._ask("").strip().lower()
            if ans == "q":
                break
            if ans == "f" and dump_name:
                try:
                    paths.RESULT_DIR.mkdir(parents=True, exist_ok=True)
                    stamp = time.strftime("%Y%m%d_%H%M%S")
                    base = safe_text(dump_name).strip() or "result"
                    base = "".join(ch if ch.isalnum() or ch in "-_" else "_"
                                   for ch in base)[:40]
                    p = paths.RESULT_DIR / ("%s_%s.txt" % (base, stamp))
                    unique = getattr(paths, "unique_path", None)
                    if unique:
                        p = unique(p)
                    with open(p, "w", encoding="utf-8", errors="replace") as fh:
                        fh.write("\n".join(rows))
                    dump_note = "Dump -> %s" % p
                except Exception as _hussain_exc:
                    hussain_logger.log_exc("vip_ui.result_panel:dump", _hussain_exc)
                    dump_note = "Dump failed (see error.log)"
                continue
            if ans in ("n", "enter", "next") or len(ans) == 0:
                was_last = page == pages - 1
                if was_last:
                    break
                page += 1
                continue
        return pages

    def _paint_frame(self, box, prev_h=None, reset=False):
        h = box.count("\n") + 1
        if not repaint_mode():
            # Pipes and broken ABI shells cannot be trusted with cursor-up
            # repaint. Append the whole frame so screens stay visible in order.
            # Real Termux TTYs keep in-place repaint even under safe mode.
            self._frame_no += 1
            self.write("\n" + box + "\n")
            self._frame_h = h
            return
        if self._frame_no == 0 or reset:
            self.write(box + "\n")
        else:
            # Cursor-up must use the PREVIOUS box height. Using the new height
            # left ghost rows whenever a progress line changed length.
            up = prev_h if prev_h and prev_h > 0 else (self._frame_h or h)
            self.write(C + "%dA" % up + C + "J" + box + "\n")
        self._frame_no += 1
        self._frame_h = h

    # ------------------------------------------------------------- screens
    def header(self):
          return self.box.draw_box(
              [], "thick",
              title="%s  %s" % (BRAND, paths.read_version()), padding=0)

    def folder_rows(self):
        lines = []
        any_files = False
        for label, folder in (("DROP/PAK/", paths.DROP_PAK),
                              ("DROP/LUA/", paths.DROP_LUA),
                              ("DROP/INJECT/", paths.DROP_INJ),
                              ("DROP/REPACK/", paths.DROP_REPACK),
                              ("DROP/SAVEGAMES/", paths.DROP_SAVEGAMES)):
            if folder == paths.DROP_REPACK:
                files = paths.list_drop_tree(folder)
            else:
                files = paths.list_drop(folder)
            if files:
                any_files = True
                n = len(files)
                total_bytes = 0
                for f in files:
                    try:
                        total_bytes += f.stat().st_size
                    except OSError:
                        continue
                size = paths.human(total_bytes)
                line = (self.theme.apply(label, "text")
                        + self.theme.apply(" %d files   %s" % (n, size),
                                           "success"))
            else:
                line = (self.theme.apply(label, "text")
                        + self.theme.apply(" (empty)", "dim"))
            lines.append(line)
        rn, rb = paths.cached_count_dir(paths.RESULT_DIR)
        if rn is None:
            # Full RESULT walk stays off the UI thread. Show a neutral state
            # until the cached count lands; the next render is instant.
            lines.append(self.theme.apply("RESULT/", "text")
                         + self.theme.apply(" (ready)", "dim"))
        elif rn:
            any_files = True
            lines.append(self.theme.apply("RESULT/", "text")
                         + self.theme.apply(" %d files   %s"
                                            % (rn, paths.human(rb)),
                                            "success"))
        else:
            lines.append(self.theme.apply("RESULT/", "text")
                         + self.theme.apply(" (empty)", "dim"))
        if not any_files:
            lines.append(self.theme.apply(
                "→ drop a .pak into DROP/PAK/ to start", "dim"))
        last = startup.last_action_line(self.theme)
        if last:
            lines.append(last)
        return [(None, lines)]

    # ------------------------------------------------------ premium layout
    def _side_frame_lines(self, category, width, height):
        """Right-hand SIDE FRAME: session, workspace, last action, tips.

        Built to match the menu frame height exactly: optional detail rows
        collapse first on short menus, and the brand badge anchors the bottom.
        """
        th = self.theme
        cat = str(category or "MAIN").upper()
        content_w = max(10, int(width) - 4)
        hr = "─" if unicode_glyphs() else "-"

        def heading(text):
            return th.apply(
                safe_text("%s %s" % (glyph("symbol"), str(text).upper())),
                "accent")

        def kv(label, value, role="text", label_w=7):
            lab = (str(label) + ":").ljust(label_w)
            return th.apply(lab, "secondary") + " " + th.apply(str(value), role)

        def rule():
            return th.apply(hr * content_w, "border_dark")

        try:
            import keygate
            key_ok = bool(keygate.session_key(self))
        except Exception:
            key_ok = bool(str(getattr(self, "_hussain_session_handle", "") or ""))
        theme_txt = th.name
        if display_width(theme_txt) > max(8, content_w - 8):
            theme_txt = theme_txt.split()[0] if " " in theme_txt else theme_txt
        session = [
            heading("SESSION"),
            kv("Key", ("ACTIVE " + glyph("ok")) if key_ok
               else ("LOCKED " + glyph("fail")),
               "success" if key_ok else "error"),
            kv("Theme", theme_txt, "primary"),
            kv("Ver", str(paths.read_version()), "title"),
        ]
        counts = []
        try:
            counts = [
                ("PAK", len(paths.list_drop(paths.DROP_PAK))),
                ("LUA", len(paths.list_drop(paths.DROP_LUA))),
                ("INJECT", len(paths.list_drop(paths.DROP_INJ))),
                ("REPACK", len(paths.list_drop_tree(paths.DROP_REPACK))),
                ("SAVEGAMES", len(paths.list_drop(paths.DROP_SAVEGAMES))),
            ]
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._side_frame_lines:drop", _hussain_exc)
        total_drop = sum(n for _l, n in counts)
        try:
            rn, _rb = paths.cached_count_dir(paths.RESULT_DIR)
        except Exception:
            rn = None
        res_txt = ("%d files" % rn) if rn else ("ready" if rn is None else "empty")
        workspace = [
            heading("WORKSPACE"),
            kv("Drop", ("%d files" % total_drop) if total_drop else "empty",
               "success" if total_drop else "dim"),
            kv("Result", res_txt, "success" if rn else "dim"),
        ]
        detail = []
        for label, n in counts:
            row_lab = ("  " + label).ljust(11)
            detail.append(th.apply(row_lab, "secondary") + " "
                          + th.apply(str(n), "success" if n else "dim"))
        try:
            last = startup.read_last()
        except Exception:
            last = None
        last_sec = []
        if last:
            last_sec = ["", rule(), heading("LAST ACTION")]
            ok_last = bool(last.get("ok"))
            icon = glyph("ok") if ok_last else glyph("fail")
            text = "%s %s — %s" % (icon, last.get("kind", "action"),
                                   last.get("summary", "done"))
            role = "success" if ok_last else "error"
            for chunk in premium_ui._wrap_words(safe_text(text), content_w):
                last_sec.append(th.apply(chunk, role))
        tips_map = {
            "MAIN": ("Pick 1-6 + Enter", "6 = Skins Maker",
                     "4 = Themes", "0 = Exit tool"),
            "PAK": ("DROP/PAK = input", "INJECT = files",
                    "RESULT = output", "0 = Back"),
            "LUA": ("DROP/LUA = input", "RESULT/LUA = out", "0 = Back"),
            "SAVEGAMES": ("DROP/SAVEGAMES", "RESULT/SAVEGAMES", "0 = Back"),
            "THEMES": ("Pick 1-10", "Auto-saved", "0 = Back"),
            "CLEAN": ("Clears DROP/RESULT", "Permanent delete", "0 = Back"),
            "SKINS": ("DROP/PAK = input", "RESULT/SKINS = output",
                      "List / Extract / All", "0 = Back"),
        }
        tip_lines = []
        for tip in tips_map.get(cat, tips_map["MAIN"]):
            chunks = premium_ui._wrap_words(safe_text(tip),
                                            max(6, content_w - 2))
            for i, chunk in enumerate(chunks):
                prefix = (glyph("bullet") + " ") if i == 0 else "  "
                tip_lines.append(th.apply(prefix + chunk, "info"))
        tips_sec = ["", rule(), heading("QUICK TIPS")] + tip_lines
        sep = ["", rule()]

        try:
            total_h = int(height)
        except Exception:
            total_h = 0
        target_inner = max(3, total_h - 2) if total_h else 0
        badge = [
            rule(),
            premium_ui.center(th.apply(safe_text(
                "%s HUSSAIN ALI %s" % (glyph("symbol"), glyph("symbol"))),
                "brand"), content_w),
            premium_ui.center(th.apply("PREMIUM EDITION", "accent"), content_w),
        ]
        if target_inner:
            reserve = len(badge) + (1 if target_inner >= len(badge) + 4 else 0)
            budget = max(0, target_inner - reserve)
            body = session + sep + workspace + detail + last_sec + tips_sec
            if len(body) > budget:
                body = session + sep + workspace + last_sec + tips_sec
            if len(body) > budget:
                keep = list(tip_lines)
                while keep and len(
                        session + sep + workspace + last_sec
                        + ["", rule(), heading("QUICK TIPS")] + keep) > budget:
                    keep.pop()
                body = (session + sep + workspace + last_sec
                        + (["", rule(), heading("QUICK TIPS")] + keep
                           if keep else []))
            if len(body) > budget:
                body = session + sep + workspace
            body = body[:budget]
            pad = max(0, target_inner - len(body) - len(badge))
            lines = body + [""] * pad + badge
            if len(lines) > target_inner:
                lines = lines[-target_inner:]
        else:
            lines = (session + sep + workspace + detail + last_sec + tips_sec
                     + [""] + badge)
        title = safe_text("%s STATUS" % glyph("symbol"))
        return premium_ui.frame_box(th, lines, width, title=title,
                                    footer=None, style="heavy")

    def premium_menu(self, rows, title="", subtitle=None, category="MAIN",
                     with_side=True):
        """Compose the premium hero + menu frame (+ side frame) as text."""
        layout = premium_ui.plan()
        sub = (safe_text(subtitle) if subtitle is not None
               else safe_text("%s  PREMIUM ENGINE TOOL  %s"
                              % (glyph("symbol"), glyph("symbol"))))
        menu = premium_ui.draw_menu(self.theme, rows, layout["main_w"],
                                    title=safe_text(title or "MENU"),
                                    subtitle=sub)
        if not with_side:
            return "\n".join(menu)
        side_h = len(menu) if layout.get("mode") == "side" else 0
        side = self._side_frame_lines(category, layout["side_w"], side_h)
        lines = premium_ui.compose_lines(self.theme, menu, side, layout,
                                         version=paths.read_version())
        return "\n".join(lines)

    def main_menu(self):
        import menus

        rows = [(key, label, help_lines)
                for key, label, help_lines, _target
                in menus.menu_entries(menus.CATEGORY_MAIN)]
        return [self.premium_menu(
            rows + self.folder_rows(),
            title=menus.menu_title(menus.CATEGORY_MAIN),
            category=menus.CATEGORY_MAIN)]

    def pak_menu(self):
        import menus
        return self.render_menu(menus.CATEGORY_PAK)

    def lua_menu(self):
        import menus
        return self.render_menu(menus.CATEGORY_LUA)

    def themes_menu(self):
        rows = []
        for i, name in enumerate(THEMES, 1):
            th = Theme(name)
            label = th.emoji() + " " + name
            if name == self.theme.name:
                label += "   " + glyph("arrow") + " ACTIVE"
            rows.append((str(i), label, []))
        rows.append(("0", glyph("arrow") + " Back", []))
        return [self.premium_menu(rows, title="THEMES", category="THEMES")]

    def _opt(self, digit, label, role="text"):
        cyc = _vip_num_cycle(self.theme._pal, self.theme.name)
        n = self.theme.paint_code(str(digit), cyc.get(str(digit), cyc["5"]))
        return "  " + n + "  " + self.theme.apply(label, role)

    def _opt_box(self, opt, style="light"):
        digit, name, help_lines = opt
        rows = [self._opt(digit, name, "primary")]
        for h in help_lines:
            rows.append("    " + self.theme.apply(h, "dim"))
        return self.box.draw_box(rows, style)

    def file_context_box(self, main, files=(), title="WORKING FILE",
                         mode=None, target=None, output=None, extra=(),
                         limit=8, style=None, token=None):
        """One box: main file centered in the TOP BORDER, secondary files
        listed inside it. Pure renderer — no input, no pause, no second box."""
        return self.box.draw_file_context(
            str(main) if main is not None else "-", files, mode, target,
            output, title, token, style, extra, limit)

    def show_file_context(self, main, files=(), title="WORKING FILE", **kwargs):
        self.write(self.file_context_box(main, files, title, **kwargs) + "\n")

    def path_prompt_box(self, question, rows=(), title="PATH", main=None,
                        token=None):
        q = safe_text(question)
        if "\x1b[" not in q:
            q = self.theme.apply(q, "prompt")
        colored = []
        for row in rows:
            text = safe_text(str(row))
            if "\x1b[" not in text:
                text = self.theme.apply(text, "text")
            colored.append(text)
        # The question is the cursor marker. It stays inside the box, after
        # every path/option row, so a typed number lands below the paths and
        # no second "INPUT" row is rendered under SELECT.
        lines = colored + [q]
        return self.file_context_box(main or title, (), title=title,
                                     extra=lines, token=token)

    def render_menu(self, category, extra_rows=(), subtitle=None):
        import menus
        cat = str(category).upper()
        if cat == menus.CATEGORY_THEMES and not extra_rows:
            return self.themes_menu()
        title, _crumbs, rows, _choices, _back = menus.menu_view(category, extra_rows)
        if cat == menus.CATEGORY_CLEAN and not extra_rows:
            # The CLEAN shell owns the same coloured per-option stat boxes as
            # run_clean(). No second CLEAN renderer is allowed to drift.
            title = menus.menu_title(menus.CATEGORY_CLEAN)
            rows = menus.clean_menu_rows(self)
        return [self.premium_menu(rows, title=safe_text(title),
                                  subtitle=subtitle, category=cat)]

    def read_choice(self, choices, label=None, main=None):
        label = label or (glyph("arrow") + " SELECT:")
        # prompt_in() owns the one invalid box + one wait per bad key, and maps
        # EOF/Ctrl+C to "" so a pipe cannot spin forever.
        return self.prompt_in(choices, label, main=main)

    def menu_loop(self, category, actions, extra_rows=(), extra_choices=(),
                  subtitle=None):
        import menus
        choices = tuple(menus.menu_choices(category)) + tuple(extra_choices)
        main = menus.menu_choice_title(category)
        while True:
            self.cls()
            self.write("\n\n".join(self.render_menu(category, extra_rows, subtitle)) + "\n")
            got = self.read_choice(choices, glyph("arrow") + " SELECT:", main=main)
            if not got or got == menus.BACK_KEY:
                return "BACK"
            target = next((t for k, _l, _h, t
                           in menus.menu_entries(category) if k == got), None)
            if target is None and got in extra_choices:
                target = got
            fn = actions.get(target)
            if fn is None:
                self.invalid_box(got)
                continue
            if not self.require_key():
                return "LOCKED"
            fn(self)

    def _menu_loop(self, category, subtitle=None):
        """One canonical menu loop. Rendering and dispatch both come from
        `menus`; there is no target string hardcoded in the shell."""
        import menus
        while True:
            self.cls()
            self.write("\n\n".join(
                self.render_menu(category, subtitle=subtitle)) + "\n")
            got = self.prompt_in(
                menus.menu_choices(category),
                glyph("arrow") + " SELECT:",
                main=menus.menu_choice_title(category))
            status = menus.dispatch(self, category, got)
            if status == "EXIT":
                self.exit_screen()
                return "EXIT"
            if status in ("BACK", "INVALID"):
                if status == "INVALID":
                    continue
                return "BACK"

    # ------------------------------------------------------------- flows
    def prompt_in(self, choices, label, main=None):
        import menus  # local import: keeps the module import graph unchanged
        context = safe_text(main or "SELECT CHOICE")
        while True:
            box = self.path_prompt_box(label, (), title="SELECT", main=context)
            self.write_prompt_box(box, label, fallback=context)
            ans = menus.normalize_choice(self._ask(""))
            if ans in choices:
                return ans
            # _ask() maps EOF and Ctrl+C to "" — there is no line left to read.
            # "" is never a valid choice, so looping on it printed the same
            # "Invalid option" box forever (38 boxes in 25s under a pipe) and a
            # Ctrl+C at a prompt could never escape. An empty answer means the
            # input stream is gone, so hand "" back and let the caller return.
            if not ans:
                return ""
            self.invalid_box(ans)

    def invalid_box(self, got=None):
        rows = [glyph("fail") + " Invalid option"]
        if got is not None and str(got).strip():
            shown = safe_text(got).strip()
            if len(shown) > 24:
                shown = shown[:24] + glyph("ellipsis")
            rows.append("You typed: \"%s\"" % shown)
        rows.append("Enter a number from the menu")
        self._token_box("warn", rows)  # invalid input is not an operation outcome
        self.wait_enter()

    def _status_box(self, lines, style, role, title=None):
        rows = []
        for line in lines:
            rows.extend(_wrap_line(safe_text(line), max(8, self.box._resolve_width(None) - 4),
                                   max_lines=4))
        b = self.box.draw_box(rows, style, title=title, color_role=role)
        self.write(b + "\n")

    def _token_box(self, token, lines, outcome=None):
        style, title, role = BOX_TOKENS.get(token, BOX_TOKENS["info"])
        if outcome:
            self._last_outcome = outcome
        self._status_box(lines, style, role, title=safe_text(title))

    def success_box(self, lines):
        self._token_box("success", lines, outcome="SUCCESS")

    def error_box(self, lines, next_step=None, where=None, why=None):
        rows = []
        if where:
            rows.append("Where : " + safe_text(where))
        if why:
            rows.append("Why   : " + safe_text(why))
        rows.extend(list(lines))
        if next_step:
            rows.append("")
            rows.append("Next  : " + safe_text(next_step))
        self._token_box("error", rows, outcome="ERROR")

    def warn_box(self, lines):
        self._token_box("warn", lines, outcome="WARN")

    def info_box(self, lines):
        self._token_box("info", lines)

    def working_box(self, lines):
        """Immediate visible feedback for a bounded operation. No continue."""
        self._token_box("working", lines)

    def diagnosis_box(self, lines):
        # Evidence only. No outcome flag, no second continue.
        self._token_box("diagnosis", lines)

    def proceed_box(self, operation, src_label, files, out_label, extra=None):
        rows = [
            self.box.draw_labeled_row("Operation", str(operation), "secondary", "accent"),
            self.box.draw_labeled_row("Input", str(src_label)),
        ]
        if files:
            shown = list(files[:3])
            if len(files) > 3:
                shown.append("  %s +%d more" % (glyph("ellipsis"), len(files) - 3))
            for f in shown:
                rows.append(self.theme.apply("  " + glyph("bullet") + " " + safe_text(f), "text"))
        rows.append(self.box.draw_labeled_row("Output", str(out_label)))
        if extra:
            for e in extra:
                rows.append(self.theme.apply("  " + str(e), "secondary"))
        rows.append(SEP)
        rows.append("  " + self.theme.apply("[ Y ] Proceed", "success")
                    + "   " + self.theme.apply("[ N ] Cancel", "warn"))
        marker = "Proceed? (Y/N)"
        rows.append("  " + marker)
        self.write_prompt_box(
            self.box.draw_box(rows, "thick", title="PREFLIGHT"), marker)
        ans = self._ask("").strip().lower()
        while ans not in ("y", "n"):
            if not ans:
                return False
            self.invalid_box(ans)
            self.write_prompt_box(
                self.box.draw_box(rows, "thick", title="PREFLIGHT"), marker)
            ans = self._ask("").strip().lower()
        return ans == "y"

    def confirm_box(self, title, label, yes_label="Delete"):
        marker = "Confirm? (Y/N)"
        rows = [
            "  " + self.theme.apply(label, "text"),
            SEP,
            "  " + self.theme.apply("[ Y ] %s" % yes_label, "error")
            + "      " + self.theme.apply("[ N ] Cancel", "warn"),
            "  " + marker,
        ]
        box = self.box.draw_box(rows, "heavy", title=title)
        self.write_prompt_box(box, marker)
        ans = self._ask("").strip().lower()
        while ans not in ("y", "n"):
            if not ans:
                return False
            self.invalid_box()
            self.write_prompt_box(box, marker)
            ans = self._ask("").strip().lower()
        return ans == "y"

    def confirm_context_box(self, main, files=(), title="CONFIRM",
                            label=None, yes_label="Delete"):
        """One box: main folder in the top border, files + Y/N inside it."""
        extra = []
        if label:
            extra.append(label)
        marker = "Confirm? (Y/N)"
        extra.extend(["[ Y ] %s     [ N ] Cancel" % yes_label, marker])
        box = self.file_context_box(main, files, title=title, extra=extra,
                                    token="warn")
        self.write_prompt_box(box, marker)
        ans = self._ask("").strip().lower()
        while ans not in ("y", "n"):
            if not ans:
                return False
            self.invalid_box()
            self.write_prompt_box(box, marker)
            ans = self._ask("").strip().lower()
        return ans == "y"

    # ------------------------------------------------------------- returns
    def exit_screen(self):
        self.cls()
        self.write(self.box.draw_box([
            self.theme.apply("Thanks for using %s" % BRAND, "primary"),
          ], "rounded", title="%s  %s" % (BRAND, paths.read_version())) + "\n")
        self.wait_enter()
        self.reset_term()

    # ------------------------------------------------------------- run
    def run(self):
        # One greppable line per launch: which build ran, which log file, which
        # python. Without it, a report that only says "it crashed" cannot be
        # tied to a run. Logged, never printed -- the UI owns the terminal.
        try:
            hussain_logger.log_startup("entry=vip_ui.run")
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.run:407", _hussain_exc)
        paths.ensure_dirs()
        # Order: key -> full file check + install -> splash -> menu.
        # Nothing is touched before a valid key. If the gate itself cannot
        # load, fail closed; there is no alternate unlock path.
        try:
            import keygate
            unlocked = keygate.enforce(self)
        except SystemExit:
            raise
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.run:keygate", _hussain_exc)
            self._key_locked_box()
            self.wait_enter()
            return
        if not unlocked:
            # keygate owns its own failure/continue UI. Do not add another one.
            return
        self.cls()
        ready = True
        try:
            ready = startup.boot(self)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.run:441", _hussain_exc)
        if not ready:
            # The deep check (or the install that followed it) could not make
            # the essentials present. Opening the menu now would only fail
            # later, mid-operation; stop here with the reason already on screen.
            self.wait_enter()
            return
        # Splash last, right before the menu. Check/install work is already done.
        try:
            if self.hussain is not None:
                self.hussain.welcome_splash()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.run:welcome", _hussain_exc)
        got = None
        try:
            import menus
            while True:
                self.cls()
                self.write("\n\n".join(self.main_menu()) + "\n")
                got = self.prompt_in(menus.menu_choices(menus.CATEGORY_MAIN),
                                     glyph("arrow") + " SELECT:",
                                     main=menus.menu_choice_title(menus.CATEGORY_MAIN))
                if not got or got == "0":
                    self.exit_screen()
                    return
                target = next((t for k, _l, _h, t
                               in menus.menu_entries(menus.CATEGORY_MAIN)
                               if k == got), None)
                self.cls()
                if target == "run_pak":
                    self.run_pak()
                elif target == "run_lua":
                    self.run_lua()
                elif target == "run_savegames":
                    self.run_savegames()
                elif target == "run_themes":
                    self.run_themes()
                elif target == "run_clean":
                    self.run_clean()
                elif target == "run_skins":
                    self.run_skins()
        except KeyboardInterrupt:
            self.exit_screen()
        except Exception as e:
            hussain_logger.log_exc("vip_ui.run:446", e)
            self.cls()
            self.reset_term()
            # log_exc above already wrote the type, message and full traceback
            # to the local error log. The user still gets a clean styled box
            # with no raw traceback, but the box now points at the log and
            # echoes the newest line so the failure is diagnosable on the spot.
            logp = last = ""
            try:
                logp = hussain_logger.log_path()
                tail = hussain_logger.recent(1)
                last = tail[-1] if tail else ""
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui.run:460", _hussain_exc)
            rows = ["✗ Unexpected error", str(e)[:80]]
            if last:
                rows.append("log : " + last[:96])
            next_step = ("full detail in %s" % logp) if logp else "Restart and try again."
            self.error_box(rows, next_step=next_step)
            self.wait_enter()
            return

    def _mark_outcome(self, outcome):
        """Set the outcome a runner wants preserved for the main-menu line."""
        try:
            self._last_outcome = outcome
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._mark_outcome", _hussain_exc)

    def require_key(self):
        """Re-verify the session key before an operation. Fail closed."""
        try:
            import keygate
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.require_key:import", _hussain_exc)
            self._key_locked_box()
            return False
        try:
            return bool(keygate.require(self))
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui.require_key", _hussain_exc)
        self._key_locked_box()
        return False

    def _key_locked_box(self):
        try:
            rows = [self.theme.apply("Key required.", "error"),
                    self.theme.apply("Restart and enter the key.", "warn")]
            self.write(self.box.draw_box(rows, "heavy", title="KEY REQUIRED",
                                         color_role="error") + "\n")
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._key_locked_box", _hussain_exc)
        try:
            self.wait_enter()
        except Exception as _hussain_exc:
            hussain_logger.log_exc("vip_ui._key_locked_box.wait", _hussain_exc)

    def _run_action(self, label, fn):
        """Run one menu operation, then remember it for the main menu.

        RESULT is not walked here. With large unpack trees that walk alone cost
        seconds on every menu choice. Operations report their own outcome; the
        menu record stays cheap and does not touch output data.
        """
        if not self.require_key():
            return
        self._last_outcome = None
        try:
            fn(self)
        except Exception as _hussain_exc:
            # A handler fault must return to the menu, not close the tool and
            # discard the session. The operation keeps its own result box when
            # it succeeds; this is the unexpected-exception path only.
            hussain_logger.log_exc("vip_ui._run_action:run", _hussain_exc)
            self._last_outcome = "ERROR"
            try:
                self.cls()
                self.error_box(
                    ["✗ {} stopped on an unexpected error".format(label),
                     str(_hussain_exc)[:120]],
                    next_step="check .hussain_secure/error.log, then retry")
                self.wait_enter()
            except Exception:
                pass
        finally:
            try:
                paths.invalidate_tree_stats()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui._run_action:stats", _hussain_exc)
            try:
                startup.remember(label, None, None, None, None,
                                 self._last_outcome)
            except Exception as _hussain_exc:
                hussain_logger.log_exc("vip_ui._run_action:496", _hussain_exc)

    def run_pak(self):
        import menus
        while True:
            self.cls()
            self.write("\n\n".join(self.render_menu(menus.CATEGORY_PAK)) + "\n")
            got = self.prompt_in(menus.menu_choices(menus.CATEGORY_PAK),
                                 glyph("arrow") + " SELECT:",
                                 main=menus.menu_choice_title(menus.CATEGORY_PAK))
            if not got or got == "0":
                return
            self.cls()
            if got == "1":
                self._run_action("PAK Unpack", menus.pak_unpack)
            elif got == "2":
                self._run_action("PAK Inject", menus.pak_inject)
            elif got == "3":
                self._run_action("PAK Repack", menus.pak_repack)
            elif got == "4":
                self._run_action("Custom Pak", menus.pak_custom)

    def run_skins(self):
        """Skins Maker submenu: list / extract one / extract all."""
        import menus
        actions = {
            "skins_list": ("Skins List", menus.skins_list),
            "skins_extract": ("Extract Skin", menus.skins_extract),
            "skins_extract_all": ("Extract All Skins", menus.skins_extract_all),
        }
        while True:
            self.cls()
            self.write("\n\n".join(self.render_menu(menus.CATEGORY_SKINS)) + "\n")
            got = self.prompt_in(menus.menu_choices(menus.CATEGORY_SKINS),
                                 glyph("arrow") + " SELECT:",
                                 main=menus.menu_choice_title(menus.CATEGORY_SKINS))
            if not got or got == "0":
                return
            target = next((t for k, _l, _h, t
                           in menus.menu_entries(menus.CATEGORY_SKINS)
                           if k == got), None)
            act = actions.get(target)
            if act is None:
                continue
            self.cls()
            self._run_action(act[0], act[1])

    def run_lua(self):
        if not self.require_key():
            return
        import menus
        import lua_pipeline
        if not getattr(self, "_deps_checked", False):
            self._deps_checked = True
            try:
                deps = lua_pipeline.deps_status()
                if deps.get("missing"):
                    self.cls()
                    want = self.confirm_box(
                        "DEPENDENCY CHECK",
                        "Some Lua tools are missing:\n  %s\n\n  Install them now?"
                        % "\n  ".join(deps["missing"][:6]),
                        yes_label="Install")
                    if want:
                        frame = ProgressFrame(self, title="Installing missing tools")
                        try:
                            results = lua_pipeline.install_missing(progress=frame)
                        finally:
                            frame.close(cur="Finished")
                        ok_n = sum(1 for _c, ok, _t in results if ok)
                        self.cls()
                        self.write(self.box.draw_box([
                            self.theme.apply("✓ Tools installed: %d/%d"
                                             % (ok_n, len(results)), "success"),
                        ], "rounded", title="Setup") + "\n")
                        self.wait_enter()
            except Exception as _hussain_exc:
                # Allow the next Lua entry to retry the probe instead of
                # hiding a transient failure for the rest of the session.
                self._deps_checked = False
                hussain_logger.log_exc("vip_ui.run_lua:deps", _hussain_exc)
                self.cls()
                self.error_box(
                    ["✗ Lua dependency check failed", str(_hussain_exc)[:120]],
                    next_step="check .hussain_secure/error.log, then retry")
                self.wait_enter()
        while True:
            self.cls()
            self.write("\n\n".join(self.render_menu(menus.CATEGORY_LUA)) + "\n")
            got = self.prompt_in(menus.menu_choices(menus.CATEGORY_LUA),
                                 glyph("arrow") + " SELECT:",
                                 main=menus.menu_choice_title(menus.CATEGORY_LUA))
            if not got or got == "0":
                return
            self.cls()
            if got == "1":
                self._run_action("Lua Compile", menus.lua_compile)
            elif got == "2":
                self._run_action("Lua Decompile", menus.lua_decompile)

    def run_savegames(self):
        # menus.savegames_run is patched at import time to render the canonical
        # CATEGORY_SAVEGAMES menu; the engine's private duplicate is unreachable.
        import menus
        menus.savegames_run(self)

    def run_clean(self):
        import menus
        self._run_action("CLEAN", menus.run_clean)

    def apply_theme(self, index):
        """Apply one theme from CATEGORY_THEMES; one result box, one continue."""
        try:
            name = THEMES[int(index) - 1]
        except (TypeError, ValueError, IndexError):
            self.invalid_box(str(index))
            return
        if not self.require_key():
            return
        applied = False
        error = None
        try:
            if name != self.theme.name:
                save_theme(name)
                self.theme = Theme(name)
                self.box = BoxEngine(self.theme)
                _sync_compiled_theme(self)
                applied = True
        except Exception as _hussain_exc:
            error = _hussain_exc
            hussain_logger.log_exc("vip_ui.apply_theme", _hussain_exc)
        self.cls()
        if error is not None:
            self._mark_outcome("ERROR")
            self.error_box(["✗ Theme was not changed",
                            str(error)[:80]],
                           next_step="check .hussain_secure/error.log")
        elif applied:
            self._mark_outcome("SUCCESS")
            self.write(self.box.draw_box([
                self.theme.apply(name, "primary"),
            ], "rounded", title="Theme set") + "\n")
        else:
            self._mark_outcome("CANCEL")
            self.write(self.box.draw_box([
                self.theme.apply(name + " is already active", "info"),
            ], "rounded", title="Theme unchanged") + "\n")
        self.wait_enter()

    def run_themes(self):
        import menus

        category = menus.CATEGORY_THEMES
        while True:
            self.cls()
            self.write("\n\n".join(
                self.render_menu(category) + [""]) + "\n")
            got = self.prompt_in(
                menus.menu_choices(category),
                glyph("arrow") + " SELECT:",
                main=menus.menu_choice_title(category))
            if not got or got == menus.BACK_KEY:
                return "BACK"
            if got not in menus.menu_choices(category):
                self.invalid_box(got)
                continue
            self.apply_theme(got)


# Installed after the class exists so patched dispatchers can call
# `vip.apply_theme()` / `vip.run_clean()` on live instances.
_install_runtime_patches()

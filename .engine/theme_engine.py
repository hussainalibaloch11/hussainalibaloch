"""HussainTool VIP theme engine (V130).

One terminal-aware ANSI colour engine. Every colour the tool prints comes
from here — 10 hand-curated, mutually distinct themes, one persisted
selection. Nothing is generated.

Config lives at `.engine/theme_config.json` (inside the tool's own runtime
directory, so the install leaves exactly .engine / DROP / RESULT and nothing
else, and no file is ever written to the home directory).

Rules (Phase 8):
  - ROLE, not hardcoded colour. Callers say "success" / "error" / "title".
  - Every theme defines every role.
  - No ANSI is emitted when the stream is not a real terminal.
  - Glyph choice follows console capability, not Python's stream encoding.
"""

# Error log. Hard import on purpose: hussain_logger ships in this directory
# and its own entry points are non-raising by construction, so a missing
# logger is a broken install that must fail loudly at import -- not a
# silent no-op that would swallow every record of what went wrong.
import hussain_logger
import json
import locale
import os
import re
import sys
from pathlib import Path

import paths

CFG_NAME = "theme_config.json"


def config_file() -> Path:
    return Path(paths.ENGINE_DIR) / CFG_NAME

C = "\x1b["
RESET = C + "0m"
BOLD = "1"
DIM = "2"

# Fallback roles when a palette omits one (Red is a sane default accent).
ROLES = (
    "border", "border_dark", "title", "brand", "secondary", "text", "dim", "number",
    "prompt", "separator", "success", "error", "warn", "accent", "primary",
    "info",
)

# One role -> one box style/title. Status boxes, diagnosis and progress all
# come from this table so no flow invents its own visual language.
# One font/attribute policy for every user-visible role. Terminals cannot swap
# a typeface per word, so "font" here is the SGR face: bold, underline, dim.
# HUSSAIN always uses the same vivid magenta bold-underlined face in every theme.
FONT_ROLES = {
    "brand": "bold+underline magenta",
    "title": "bold themed",
    "number": "bold themed",
    "prompt": "bold themed",
    "success": "bold themed",
    "error": "bold themed",
    "warn": "bold themed",
    "accent": "bold themed",
    "primary": "bold themed",
    "text": "normal bright",
    "secondary": "dim themed",
    "info": "dim themed",
    "dim": "dim themed",
}
BRAND_CODE = 201

BOX_TOKENS = {
    "info": ("light", "INFO", "info"),
    "success": ("rounded", "DONE", "success"),
    "warn": ("light", "NOTICE", "warn"),
    "error": ("thick", "ERROR", "error"),
    "diagnosis": ("light", "EVIDENCE ONLY", "info"),
    "working": ("light", "WORKING", "accent"),
}

# ---- xterm-256 colour space --------------------------------------------------
# Theme.paint_code() can emit ANY 256-colour code, so ansi_rgb() stays for
# callers that want an exact code by number. The theme list itself is the 10
# curated palettes below; nothing is generated from the cube.

_LEVELS = (0, 95, 135, 175, 215, 255)

_SYS16_RGB = (
    (0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0),
    (0, 0, 128), (128, 0, 128), (0, 128, 128), (192, 192, 192),
    (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0),
    (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255),
)


def ansi_rgb(code):
    """xterm-256 code -> (r, g, b)."""
    if code < 16:
        return _SYS16_RGB[code]
    if code < 232:
        i = code - 16
        return (_LEVELS[i // 36], _LEVELS[(i // 6) % 6], _LEVELS[i % 6])
    v = 8 + (code - 232) * 10
    return (v, v, v)


# ---- the 10 curated themes ---------------------------------------------------
# Ten distinct hues, each fully specified. Order is the menu order; index 0 is
# the default. Every palette defines every role in ROLES.
_PALETTES = {
    "Default Color": dict(
        primary=228, secondary=51, accent=141, border=135, border_dark=61,
        title=228, number=45, text=231, dim=103, prompt=51, separator=135,
        success=46, error=196, warn=214, info=141, bg=(14, 8, 23),
    ),
    "Blue": dict(
        primary=117, secondary=159, accent=81, border=117, border_dark=24,
        title=87, number=45, text=231, dim=253, prompt=87, separator=117,
        success=48, error=196, warn=214, info=159, bg=(5, 10, 20),
    ),
    "Pink": dict(
        primary=213, secondary=218, accent=205, border=213, border_dark=133,
        title=213, number=45, text=231, dim=253, prompt=213, separator=177,
        success=48, error=196, warn=220, info=218, bg=(20, 8, 18),
    ),
    "Indigo": dict(
        primary=99, secondary=111, accent=105, border=99, border_dark=17,
        title=105, number=99, text=231, dim=253, prompt=105, separator=61,
        success=48, error=196, warn=214, info=111, bg=(6, 6, 22),
    ),
    "Green": dict(
        primary=114, secondary=158, accent=82, border=114, border_dark=28,
        title=46, number=154, text=231, dim=253, prompt=46, separator=114,
        success=46, error=196, warn=220, info=159, bg=(3, 14, 6),
    ),
    "Silver": dict(
        primary=251, secondary=255, accent=245, border=250, border_dark=240,
        title=255, number=250, text=231, dim=246, prompt=255, separator=244,
        success=48, error=196, warn=214, info=251, bg=(10, 10, 12),
    ),
    "Purple": dict(
        primary=183, secondary=189, accent=147, border=183, border_dark=140,
        title=207, number=183, text=231, dim=253, prompt=207, separator=140,
        success=48, error=196, warn=220, info=189, bg=(20, 6, 26),
    ),
    "White": dict(
        primary=152, secondary=195, accent=117, border=152, border_dark=60,
        title=231, number=152, text=231, dim=255, prompt=231, separator=152,
        success=48, error=196, warn=214, info=159, bg=(4, 6, 10),
    ),
    "Teal": dict(
        primary=80, secondary=123, accent=44, border=80, border_dark=23,
        title=87, number=45, text=231, dim=253, prompt=45, separator=80,
        success=48, error=196, warn=220, info=159, bg=(4, 16, 18),
    ),
    "Brown": dict(
        primary=173, secondary=179, accent=137, border=173, border_dark=94,
        title=179, number=173, text=231, dim=253, prompt=179, separator=137,
        success=48, error=196, warn=202, info=179, bg=(18, 12, 8),
    ),
}

DEFAULT_THEME = "Default Color"

THEMES = (
    DEFAULT_THEME, "Blue", "Pink", "Indigo", "Green",
    "Silver", "Purple", "White", "Teal", "Brown",
)

# Old saved config names migrate silently to the plain colour names.
LEGACY_THEME_NAMES = {
    "Original Color": "Default Color",
    "Royal Gold": "Default Color",
    "Gold": "Default Color",
    "Rainbow": "Default Color",
    "Cyber Blue": "Blue",
    "Neon Pink": "Pink",
    "Blood Red": "Indigo",
    "Crimson Red": "Indigo",
    "Red": "Indigo",
    "Matrix Green": "Green",
    "Gold VIP": "Silver",
    "Amber Gold": "Silver",
    "Yellow": "Silver",
    "Purple Reign": "Purple",
    "Ice White": "White",
    "Ocean Teal": "Teal",
    "Sunset Orange": "Brown",
    "Burnt Orange": "Brown",
    "Orange": "Brown",
}


def canonical_theme_name(name):
    name = str(name or "").strip()
    return LEGACY_THEME_NAMES.get(name, name)


THEME_NAMES = {name: name for name in THEMES}

_EMOJI = {
    DEFAULT_THEME: "👑", "Blue": "💙", "Pink": "🌸",
    "Indigo": "🔷", "Green": "💚", "Silver": "⚪",
    "Purple": "💜", "White": "🤍", "Teal": "🩵",
    "Brown": "🤎",
}


def is_tty(stream=None) -> bool:
    """Pure terminal capability. NO_COLOR must not disable cursor control,
    repaint, or prompt cursor placement — only colour emission."""
    stream = stream or sys.stdout
    try:
        return bool(stream.isatty())
    except Exception as _hussain_exc:
        hussain_logger.log_exc("theme_engine.is_tty:303", _hussain_exc)
        return False


def _env_size(name: str):
    """COLUMNS/LINES override the kernel probe; pipes have neither."""
    try:
        value = int(str(os.environ.get(name, "")).strip())
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _windows_vt_enabled() -> bool:
    """True when a Windows console actually processes ANSI/VT sequences.

    Enabling VT is a console-mode change, not a filesystem change. If the API
    is unavailable or refuses, callers fall back to ASCII glyphs and no SGR.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle is None:
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("theme_engine._windows_vt_enabled", _hussain_exc)
        return False


def color_support() -> int:
    """0 = none, 8 = basic, 256 = full.

    A UTF-8 locale is not colour capability. TERM=dumb, pipes, NO_COLOR and
    legacy Windows consoles without VT all return 0, so no SGR is emitted.
    """
    if not is_tty() or os.environ.get("NO_COLOR") is not None:
        return 0
    term = str(os.environ.get("TERM", "")).strip().lower()
    if term in ("", "dumb", "unknown", "none", "cons25"):
        if not (os.name == "nt" and _windows_vt_enabled()):
            return 0
    colorterm = str(os.environ.get("COLORTERM", "")).strip().lower()
    if colorterm in ("truecolor", "24bit", "256color"):
        return 256
    if "256" in term or term.endswith("-256color"):
        return 256
    if os.name == "nt":
        return 256 if _windows_vt_enabled() else 0
    return 8


def terminal_width(default=80) -> int:
    # COLUMNS is honoured first: wrappers and `env COLUMNS=...` know the real
    # width even when stdout is a pipe. os.get_terminal_size() can raise
    # PermissionError on Termux pipes, so a failed probe is never an error.
    env_w = _env_size("COLUMNS")
    if env_w is not None:
        return env_w
    try:
        w = os.get_terminal_size().columns
    except Exception:
        return default
    return w if w and w > 0 else default


def terminal_height(default=24) -> int:
    """Terminal rows, or a safe default when stdout is a pipe."""
    env_h = _env_size("LINES")
    if env_h is not None:
        return env_h
    try:
        h = os.get_terminal_size().lines
    except Exception:
        return default
    return h if h and h > 0 else default


def terminal_metrics(width_default=80, height_default=24):
    return terminal_width(width_default), terminal_height(height_default)


def unicode_glyphs() -> bool:
    """Whether box/status glyphs (including ASCII fallback choice) are safe.

    Stream encoding is only one input. TERM=dumb and legacy Windows consoles
    force ASCII even when Python was launched with `-X utf8`.
    """
    forced = str(os.environ.get("HUSSAIN_ASCII_GLYPHS", "")).strip().lower()
    if forced in ("1", "true", "yes", "on"):
        return False
    term = str(os.environ.get("TERM", "")).strip().lower()
    if term in ("dumb", "unknown", "none", "cons25"):
        if not (os.name == "nt" and _windows_vt_enabled()):
            return False
    if os.name == "nt" and not _windows_vt_enabled():
        return False
    enc = console_encoding().lower().replace("-", "").replace("_", "")
    return enc.startswith("utf") or enc in ("cp65001", "65001", "utf8")


# Glyph capability. Box borders are GBK-safe; ✓/✗/emoji/░ are not. A direct
# `python hussain_patch.py` on cp936 used to raise UnicodeEncodeError mid-panel.
# Menus keep their stored text; callers apply `safe_text()` at draw time.
_GLYPHS_UNICODE = {
    "ok": "✓", "fail": "✗", "warn": "!", "info": "i",
    "arrow": "→", "bullet": "·", "symbol": "◆", "ellipsis": "…", "bar_full": "▓",
    "bar_empty": "░", "spinner": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏",
}
_GLYPHS_ASCII = {
    "ok": "OK", "fail": "X", "warn": "!", "info": "i",
    "arrow": "->", "bullet": "-", "symbol": "*", "ellipsis": "...", "bar_full": "#",
    "bar_empty": ".", "spinner": "-\\|/",
}

# Characters that must never reach a non-UTF-8 console, even as literals.
_UNSAFE_GLYPHS = {
    "✓", "✗", "✔", "✘", "»", "░", "▸", "⚙", "⇢", "⚠", "➜",
    "👑", "💙", "🌸", "❤️", "❤", "\ufe0f",
    "💚", "💛", "💜", "🤍", "🩵", "🧡",
    "📦", "📜", "💾", "🎨", "🧹", "🔒", "🔓", "⏳", "🔁", "↺",
}
_GLYPH_FALLBACK = {
    "✓": "OK", "✗": "X", "✔": "OK", "✘": "X",
    "»": ">", "░": ".", "▸": ">", "⚙": "*", "⇢": "->",
    "⚠": "!", "➜": "->",
    "⏳": "...", "📦": "", "📜": "", "💾": "", "🎨": "",
    "🧹": "", "🔒": "", "🔓": "",
    "👑": "", "💙": "", "🌸": "", "❤️": "", "❤": "", "\ufe0f": "",
    "💚": "", "💛": "", "💜": "", "🤍": "", "🩵": "", "🧡": "",
    "🔁": "->", "↺": "->",
}
_GLYPH_CACHE = {}


def console_encoding() -> str:
    enc = getattr(sys.stdout, "encoding", None) or locale.getpreferredencoding(False)
    return str(enc or "utf-8")


def _unicode_ok(ch: str, encoding: str) -> bool:
    if ch in _UNSAFE_GLYPHS:
        return False
    try:
        ch.encode(encoding)
        return True
    except Exception:
        return False


def glyph(name: str) -> str:
    """Return a glyph safe for this console's capabilities (not just encoding)."""
    token = _GLYPHS_UNICODE.get(name, str(name))
    if unicode_glyphs():
        return token
    enc = console_encoding()
    return _GLYPHS_ASCII.get(name, token if _unicode_ok(token, enc) else "?")


def safe_text(text) -> str:
    """Downgrade glyphs this console cannot render. UTF-8 alone is not enough."""
    s = "" if text is None else str(text)
    if unicode_glyphs():
        return s
    enc = console_encoding()
    out = []
    for ch in s:
        if ch in _UNSAFE_GLYPHS or not _unicode_ok(ch, enc):
            out.append(_GLYPH_FALLBACK.get(ch, "?"))
        else:
            out.append(ch)
    return "".join(out)


def _fansi(code: int, bold=False, dim=False, bg=None, underline=False) -> str:
    if color_support() == 0:
        return ""
    parts = []
    if bold:
        parts.append(BOLD)
    if dim:
        parts.append(DIM)
    if underline:
        parts.append("4")
    if code:
        parts.append("38;5;%d" % code)
    if bg:
        parts.append("48;2;%d;%d;%d" % (bg[0], bg[1], bg[2]))
    if not parts:
        return ""
    return C + ";".join(parts) + "m"


class Theme:
    def __init__(self, name):
        name = canonical_theme_name(name)
        if name not in THEMES:
            name = DEFAULT_THEME
        self.name = name
        pal = _PALETTES.get(name, _PALETTES[DEFAULT_THEME])
        self._pal = dict(pal)
        self._pal.setdefault("brand", BRAND_CODE)
        for r in ROLES:
            self._pal.setdefault(r, 231)
        self._bg = tuple(pal.get("bg", (0, 0, 0)))

    def apply(self, text, role="text", bold=None):
        if role not in ROLES:
            role = "text"
        text = "" if text is None else str(text)
        code = self._pal[role]
        if bold is None:
            bold = role in ("brand", "title", "success", "error", "accent",
                            "warn", "number", "primary", "prompt")
        dim = role in ("dim", "secondary", "info")
        underline = role == "brand"
        fg = _fansi(code, bold=bold, dim=dim, underline=underline)
        if not fg:
            return text
        return fg + text + RESET

    def paint_code(self, text, code, bold=True):
        """Exact ANSI colour by 256-code (V111 `_vip_num` cycle)."""
        text = "" if text is None else str(text)
        fg = _fansi(code, bold=bold)
        if not fg:
            return text
        return fg + text + RESET

    @property
    def bg(self):
        return self._bg

    def paint(self, text, role="text"):
        return self.apply(text, role)

    def emoji(self):
        return _EMOJI.get(self.name, "")

    def numbers(self, text):
        """Number slots: the theme's number colour."""
        return self.apply(text, "number")

    def number_cycle(self):
        """Per-digit ANSI codes for menu numbers, mapped through this theme.

        Gold keeps the fixed V111 cycle byte-for-byte. Every other
        theme reuses the same six slots through its own palette so all menus
        follow the active theme instead of showing the old fixed colours.
        """
        if self.name == DEFAULT_THEME:
            return {"0": 183, "1": 45, "2": 51, "3": 39, "4": 118, "5": 119}
        pal = self._pal
        base = pal.get("number", 45)
        return {"0": base, "1": base, "2": pal.get("secondary", 51),
                "3": pal.get("accent", 141), "4": pal.get("warn", 214),
                "5": pal.get("primary", 228)}


_BRAND_RE = re.compile(r"Hussain\s*Ali(?:\s+PakTool|\s+Tool)?(?:\s+V\d+)?", re.I)


def brand_text(text, theme=None):
    """Give every HUSSAIN phrase one fixed bold-underlined gold face."""
    if text is None:
        return ""
    raw = str(text)
    if not raw:
        return raw
    th = theme or Theme(DEFAULT_THEME)
    return _BRAND_RE.sub(lambda m: th.apply(m.group(0), "brand"), raw)


def load_theme() -> Theme:
    """Saved config -> active theme; invalid names migrate to the default."""
    default = THEMES[0]
    try:
        cfg = config_file()
        if cfg.is_file():
            d = json.loads(cfg.read_text(errors="ignore"))
            raw = str(d.get("theme", "")).strip()
            name = canonical_theme_name(raw)
            if name and name in THEMES:
                if name != raw:
                    cfg.write_text(json.dumps({"theme": name}, indent=1))
                return Theme(name)
            # A theme removed from the -theme set is rewritten without a
            # prompt, a banner, or a second choice screen.
            cfg.write_text(json.dumps({"theme": default}, indent=1))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("theme_engine.load_theme:403", _hussain_exc)
        pass
    return Theme(default)


def save_theme(name: str) -> None:
    name = canonical_theme_name(name)
    if name not in THEMES:
        return
    try:
        cfg = config_file()
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(json.dumps({"theme": name}, indent=1))
    except Exception as _hussain_exc:
        hussain_logger.log_exc("theme_engine.save_theme:416", _hussain_exc)
        pass


def strip_ansi(text: str) -> str:
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


_EMOJI_VS16_BASES = {"❤"}


def display_width(text: str) -> int:
    """True terminal column width: ANSI stripped, wide chars (emoji/CJK) = 2,
    combining marks = 0. Used by the box engine so every row lines up edge
    to edge even with emoji in the title lines."""
    import unicodedata
    chars = list(strip_ansi(str(text)))
    w = 0
    i = 0
    while i < len(chars):
        ch = chars[i]
        o = ord(ch)
        if (unicodedata.combining(ch) or o in (0x200B, 0x00AD, 0xFEFF)
                or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF):
            i += 1
            continue
        if (ch in _EMOJI_VS16_BASES and i + 1 < len(chars)
                and ord(chars[i + 1]) == 0xFE0F):
            w += 2
            i += 2
            continue
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            w += 2
        else:
            w += 1
        i += 1
    return w

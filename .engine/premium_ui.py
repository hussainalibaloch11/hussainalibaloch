"""Hussain Ali Tool V133 — Premium UI layer.

New visual design for the Hussain Ali Tool:

  * gradient block-letter HERO banner (falls back to a compact text banner
    on narrow or non-UTF-8 consoles),
  * compact premium MENU CARDS inside the heavy themed frame,
  * a persistent SIDE FRAME holding session status, workspace counts and
    quick tips (moves below the menu on narrow screens),
  * themed borders and roles only — no hard-coded colours.

Every helper is pure: it takes a Theme and strings and returns lines. The
VIP shell (vip_ui.py) decides when to compose them.
"""

import os

from theme_engine import (
    Theme, DEFAULT_THEME, terminal_width, display_width, strip_ansi,
    safe_text, glyph, unicode_glyphs, color_support,
)
from box_engine import _box, _truncate

# ---------------------------------------------------------------- text utils
def _dw(text):
    return display_width(strip_ansi(str(text)))


def pad_cell(text, width, align="left"):
    """Fit one (possibly ANSI-coloured) cell to exactly `width` columns."""
    width = max(0, int(width))
    s = _truncate(safe_text(text), width) if width else ""
    gap = max(0, width - _dw(s))
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    if align == "right":
        return " " * gap + s
    return s + " " * gap


def center(text, width):
    return pad_cell(text, width, "center")


def _wrap_words(text, width):
    """Word-wrap plain text to at most `width` columns per line."""
    width = max(1, int(width))
    words = str(text).split()
    if not words:
        return [""]
    out, cur = [], ""
    for word in words:
        while _dw(safe_text(word)) > width:
            if cur:
                out.append(cur)
                cur = ""
            take = ""
            for ch in word:
                if _dw(safe_text(take + ch)) > width and take:
                    break
                take += ch
            if not take:
                take = word[0]
            out.append(take)
            word = word[len(take):]
        if not word:
            continue
        cand = word if not cur else cur + " " + word
        if _dw(safe_text(cand)) <= width or not cur:
            cur = cand
        else:
            out.append(cur)
            cur = word
    if cur:
        out.append(cur)
    return out or [""]


def _wrap_styled(theme, text, width, first_role=None, rest_role="dim",
                 prefix="", cont="  "):
    """Wrap `text` and paint each line; first line uses `first_role`."""
    width = max(4, int(width))
    chunks = _wrap_words(safe_text(str(text)), max(4, width - len(cont)))
    out = []
    for i, chunk in enumerate(chunks):
        role = first_role if (i == 0 and first_role) else rest_role
        out.append(prefix + theme.apply(chunk, role))
    return out


# ---------------------------------------------------------------- layout plan
def plan(term_w=None):
    """Return the responsive layout plan for the current terminal width."""
    try:
        w = int(term_w if term_w is not None else terminal_width())
    except Exception:
        w = 80
    w = max(20, w)
    margin = 1 if w >= 40 else 0
    avail = max(20, w - margin * 2)
    if avail >= 76:
        if avail >= 108:
            side = 32
        elif avail >= 94:
            side = 28
        else:
            side = 24
        gap = 2
        main_w = min(66, max(50, avail - gap - side))
        total = main_w + gap + side
        margin = max(0, (w - total) // 2)
        return {"mode": "side", "main_w": main_w, "side_w": side,
                "gap": gap, "total": total, "margin": margin}
    main_w = max(24, min(avail, 70))
    side = main_w
    return {"mode": "stack", "main_w": main_w, "side_w": side,
            "gap": 0, "total": main_w, "margin": max(0, (w - main_w) // 2)}


# ---------------------------------------------------------------- frame draw
def _embed_border(theme, b, width, text, top=True, role="border",
                  text_role="title"):
    corner_a, corner_b = (b["tl"], b["tr"]) if top else (b["bl"], b["br"])
    h = b["h"]
    inner = max(0, width - 2)
    if not text:
        return theme.apply(corner_a + h * inner + corner_b, role)
    txt = _truncate(safe_text(str(text)), max(1, inner - 4))
    tw = _dw(txt)
    rendered = theme.apply(txt, text_role)
    space = max(0, inner - tw - 2)
    left = space // 2
    right = space - left
    return (theme.apply(corner_a + h * left, role) + " " + rendered + " "
            + theme.apply(h * right + corner_b, role))


def frame_box(theme, lines, width, height=None, title=None, footer=None,
              style="thick", border_role="border", title_role="title",
              footer_role="secondary"):
    """Draw one framed box. Returns a list of fixed-width lines."""
    b = _box(style)
    width = max(12, int(width))
    inner = width - 2
    content_w = max(1, inner - 2)
    rows = [pad_cell(str(ln), content_w) for ln in (lines or [])]
    if height is not None:
        want = max(0, int(height) - 2)
        while len(rows) < want:
            rows.append(" " * content_w)
        if len(rows) > want:
            rows = rows[:want]
    out = [_embed_border(theme, b, width, title, top=True,
                         role=border_role, text_role=title_role)]
    edge = theme.apply(b["v"], border_role)
    for row in rows:
        out.append(edge + " " + row + " " + edge)
    out.append(_embed_border(theme, b, width, footer, top=False,
                             role=border_role, text_role=footer_role))
    return out


# ---------------------------------------------------------------- hero banner
_FONT = {
    "H": ("█   █", "█   █", "█████", "█   █", "█   █"),
    "U": ("█   █", "█   █", "█   █", "█   █", " ███ "),
    "S": ("█████", "█    ", "█████", "    █", "█████"),
    "A": (" ███ ", "█   █", "█████", "█   █", "█   █"),
    "I": ("█████", "  █  ", "  █  ", "  █  ", "█████"),
    "N": ("█   █", "██  █", "█ █ █", "█  ██", "█   █"),
    "L": ("█    ", "█    ", "█    ", "█    ", "█████"),
}
_LOGO_ROLES = ("prompt", "accent", "primary", "title", "number")


def _logo_rows(word="HUSSAIN ALI"):
    rows = []
    for i in range(5):
        parts = []
        for ch in word:
            if ch == " ":
                parts.append("  ")
            else:
                parts.append(_FONT.get(ch, ("     ",) * 5)[i])
        rows.append(" ".join(parts).rstrip())
    return rows


def hero_lines(theme, width, version="V133"):
    """Gradient block-letter brand banner + premium tagline, centred."""
    width = max(12, int(width))
    version = str(version or "").strip()
    out = []
    rows = _logo_rows()
    art_w = max(_dw(r) for r in rows)
    if unicode_glyphs() and width >= art_w + 2:
        for i, row in enumerate(rows):
            role = _LOGO_ROLES[i % len(_LOGO_ROLES)]
            out.append(center(theme.apply(row, role), width))
    else:
        sym = glyph("symbol")
        label = "HUSSAIN ALI"
        out.append(center(theme.apply(safe_text("%s  %s  %s" % (sym, label, sym)),
                                      "title"), width))
    sep = "•" if unicode_glyphs() else "-"
    tag = "PREMIUM ENGINE TOOL"
    if version:
        tag += "  %s  %s" % (sep, version)
    sym = glyph("symbol")
    line = (theme.apply(sym + "  ", "accent")
            + theme.apply(safe_text(tag), "primary")
            + theme.apply("  " + sym, "accent"))
    out.append(center(line, width))
    return out


# ---------------------------------------------------------------- menu cards
def _detail(theme, text):
    text = str(text)
    if ": " in text:
        label, _, value = text.partition(": ")
        if label.strip() and value.strip():
            return (theme.apply(label + ":", "info") + " "
                    + theme.apply(value, "dim"))
    return theme.apply(text, "dim")


def _badge(theme, digit):
    cycle = getattr(theme, "number_cycle", None)
    try:
        codes = cycle() if callable(cycle) else {}
    except Exception:
        codes = {}
    code = codes.get(str(digit), codes.get("5", 228))
    return (theme.apply("[", "border_dark")
            + theme.paint_code(" %s " % str(digit), code, bold=True)
            + theme.apply("]", "border_dark"))


def draw_menu(theme, opts, width, title=None, subtitle=None):
    """Premium menu renderer: same option tuples as BoxEngine.draw_menu,
    rendered as compact rounded cards inside the heavy outer frame."""
    w = max(24, int(width))
    inner_w = w - 4
    card_w = inner_w
    body_w = max(8, card_w - 4)
    cards = []
    for item in opts or ():
        if isinstance(item, (tuple, list)):
            digit = item[0] if len(item) > 0 else None
            name = item[1] if len(item) > 1 else ""
            help_lines = list(item[2]) if len(item) > 2 and item[2] else []
            if digit is None and isinstance(name, (tuple, list)):
                lines = [str(x) for x in name]
                cards.append(frame_box(theme, lines, card_w, style="rounded",
                                       border_role="border_dark"))
            elif digit is None:
                lines = _wrap_styled(theme, name, body_w, "text", "text",
                                     prefix="  ")
                for h in help_lines:
                    lines.extend(_wrap_styled(theme, h, body_w, "dim", "dim",
                                              prefix="  "))
                cards.append(frame_box(theme, lines, card_w, style="rounded",
                                       border_role="border_dark"))
            else:
                badge = _badge(theme, digit)
                badge_w = _dw(strip_ansi(badge)) + 2
                name_text = safe_text(str(name))
                chunks = _wrap_words(name_text, max(6, body_w - badge_w))
                lines = [badge + "  " + theme.apply(chunks[0], "primary")]
                for chunk in chunks[1:]:
                    lines.append(" " * badge_w
                                 + theme.apply(chunk, "primary"))
                for h in help_lines:
                    h_text = safe_text(str(h))
                    h_chunks = _wrap_words(h_text, max(6, body_w - 2))
                    for j, chunk in enumerate(h_chunks):
                        if j == 0 and ": " in chunk:
                            lines.append("  " + _detail(theme, chunk))
                        else:
                            lines.append("  " + theme.apply(chunk, "dim"))
                cards.append(frame_box(theme, lines, card_w, style="rounded",
                                       border_role="border_dark"))
        else:
            lines = _wrap_styled(theme, item, body_w, "text", "text",
                                 prefix="  ")
            cards.append(frame_box(theme, lines, card_w,
                                   style="rounded", border_role="border_dark"))
    body = []
    for i, card in enumerate(cards):
        if i:
            body.append("")
        body.extend(card)
    return frame_box(theme, body, w, title=title, footer=subtitle,
                     style="thick")


# ---------------------------------------------------------------- side panel
def status_bar(theme, width, parts):
    """A slim framed one-line status bar across the full width."""
    width = max(12, int(width))
    b = _box("light")
    inner = width - 2
    txt = ("  " + theme.apply(glyph("symbol") + " ", "accent"))
    for i, (label, value, role) in enumerate(parts or ()):
        if i:
            txt += theme.apply("   " + glyph("bullet") + "   ", "border_dark")
        if label:
            txt += theme.apply(str(label) + " ", "secondary")
        txt += theme.apply(str(value), role or "text")
    body = pad_cell(txt, inner, "left")
    top = theme.apply(b["tl"] + b["h"] * inner + b["tr"], "border_dark")
    mid = theme.apply(b["v"], "border_dark") + body + theme.apply(b["v"], "border_dark")
    bot = theme.apply(b["bl"] + b["h"] * inner + b["br"], "border_dark")
    return [top, mid, bot]


# ---------------------------------------------------------------- compose
def hjoin(left_lines, right_lines, gap=2):
    """Join two fixed-width line blocks side by side."""
    left_lines = list(left_lines or [])
    right_lines = list(right_lines or [])
    n = max(len(left_lines), len(right_lines))
    wl = max([_dw(x) for x in left_lines] or [0])
    wr = max([_dw(x) for x in right_lines] or [0])
    out = []
    for i in range(n):
        has_l = i < len(left_lines)
        has_r = i < len(right_lines)
        l = left_lines[i] if has_l else ""
        r = right_lines[i] if has_r else ""
        l = l + " " * max(0, wl - _dw(l))
        r = r + " " * max(0, wr - _dw(r))
        if has_r:
            out.append(l + " " * int(gap) + r)
        elif has_l:
            out.append(l)
    return out


def compose_lines(theme, menu_lines, side_lines, layout, version="V133"):
    """Hero + menu/side columns (or stacked) ready for the shell to write."""
    total = max(int(layout.get("total") or 0), _dw_max(menu_lines))
    margin = int(layout.get("margin") or 0)
    pad = " " * margin
    out = []
    for line in hero_lines(theme, total, version=version):
        out.append(pad + line)
    out.append("")
    if layout.get("mode") == "side":
        joined = hjoin(menu_lines, side_lines, layout.get("gap", 2))
    else:
        joined = list(menu_lines) + [""] + list(side_lines)
    for line in joined:
        out.append(pad + line if margin else line)
    return out


def _dw_max(lines):
    return max([_dw(x) for x in (lines or [])] or [0])

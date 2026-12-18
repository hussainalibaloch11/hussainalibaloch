"""One user-facing error mapping for every HUSSAIN screen.

Exceptions are logged with tracebacks by the caller. This module only turns
exception text into short, actionable screen text. Domain messages written by
the tool are preserved unless they carry a raw interpreter marker.
"""

import re

from theme_engine import safe_text

_GENERIC = (
    "The operation could not finish. The reason is recorded in "
    ".engine/error.log."
)
_TRACEBACK = "Traceback (most recent call last)"
_CLASS_TOKEN = re.compile(r"\b[A-Z][A-Za-z0-9_]*(?:Error|Exception|Warning)\b")
_HEX_TOKEN = re.compile(r"\b0x[0-9a-fA-F]+\b")
_FRAME_TOKEN = re.compile(r"\bFile\s+\"|\bline\s+\d+\b|\[Errno\s+\d+\]")
_PY_FRAME_TOKEN = re.compile(r"\bFile\s+\"|\bline\s+\d+\b")
_STACK_TOKEN = re.compile(r"(?m)^\s*at\s+\S+\([^)]*:\d+\)")
_MAX_DOMAIN_LINE = 180


def _named_path(text, fallback):
    match = re.search(r"['\"]([^'\"]+)['\"]", text)
    return match.group(1) if match else fallback


def _friendly_line(raw):
    text = safe_text(raw).strip()
    if not text:
        return ""
    low = text.lower()

    if ("stored sha1 mismatch" in low or "payload readback mismatch" in low
            or "repacked entry missing" in low):
        return (
            "The repack failed verification. Re-unpack the PAK, apply the "
            "edits again, then repack."
        )
    if "applied 0 files" in low or "writer refused" in low:
        return "The PAK was not changed because no edit could be applied."
    if ("no such file" in low or "file not found" in low
            or "cannot find the file" in low):
        return "File not found: {}. Check the selected path.".format(
            _named_path(text, "the selected file"))
    if ("permission denied" in low or "access is denied" in low
            or "operation not permitted" in low):
        return "Access denied. Close the file or use an account with access."
    if ("no space left" in low or "disk full" in low or "not enough space" in low):
        return "The disk is full. Free space and try again."
    if "timed out" in low or "timeout" in low:
        return "The operation timed out. Try again."
    if "no module named" in low or "module not found" in low:
        return "A required component is missing. Reinstall the tool."
    if "list index out of range" in low or "index out of bounds" in low:
        return "The file has an unexpected layout. Use the original file."
    if ("cannot read csv" in low or "invalid csv" in low
            or "bad csv" in low or "wrong csv" in low):
        return (
            "The CSV format is invalid. Use the header "
            "internal_pak_path,inject_filename."
        )
    if ("bad magic number" in low or "invalid pyc" in low
            or "unsupported bytecode" in low):
        return "The engine files do not match this Python build. Reinstall the tool."
    if ("corrupt" in low or "malformed" in low or "not a readable" in low
            or "invalid json" in low or "bad ascii" in low
            or "bad utf16" in low or "bad trailer" in low
            or "bad fstring" in low):
        return "The file is corrupted or unsupported. Use the original file."

    if (_CLASS_TOKEN.search(text) or _HEX_TOKEN.search(text)
            or _FRAME_TOKEN.search(text) or _STACK_TOKEN.search(text)):
        return _GENERIC
    return text[:_MAX_DOMAIN_LINE].rstrip()


def _mapped_lines(text):
    lines = [_friendly_line(line) for line in text.splitlines()]
    return [line for line in lines if line]


def friendly(value):
    """Return short, actionable text suitable for an ERROR box."""
    if isinstance(value, BaseException):
        raw = str(value) or type(value).__name__
        text = safe_text(raw).strip()
        if not text:
            return _GENERIC
        if (_TRACEBACK in text or _PY_FRAME_TOKEN.search(text)
                or _STACK_TOKEN.search(text) or _CLASS_TOKEN.search(raw)
                or _HEX_TOKEN.search(raw)):
            return _GENERIC
        mapped = _mapped_lines(text)
        originals = [line.strip() for line in text.splitlines() if line.strip()]
        if not mapped or len(mapped) != len(originals):
            return _GENERIC
        if any(mapped_line == original for mapped_line, original
               in zip(mapped, originals)):
            return _GENERIC
        return "\n".join(mapped)

    text = safe_text(str(value or "")).strip()
    if not text:
        return "The operation could not finish."
    if (_TRACEBACK in text or _PY_FRAME_TOKEN.search(text)
            or _STACK_TOKEN.search(text) or _CLASS_TOKEN.search(text)
            or _HEX_TOKEN.search(text)):
        return _GENERIC
    return "\n".join(_mapped_lines(text)) or _GENERIC

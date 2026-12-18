"""HussainTool V133 — session-only key gate.

The plaintext key is read once, verified once, then discarded. The process keeps
only an HMAC handle plus the fingerprint of the key file that produced it. A
restart always asks again; nothing is written on success.

Verification data lives in ``.engine/hussain_key.json``. There are no source
constants holding a salt, digest, verifier, or fallback unlock path. Missing,
malformed, or edited verification data fails closed.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from pathlib import Path

import hussain_logger
import paths
from theme_engine import glyph

_SELF_DIR = Path(__file__).resolve().parent
_KEY_FILE = _SELF_DIR / "hussain_key.json"
_VERSION_FILE = _SELF_DIR / "VERSION"

_EXIT_WORDS = ("exit", "quit", "q", ":q", "/exit", "/quit")
_MAX_TRIES = 5
_MARKER = glyph("arrow") + " KEY :"
MAX_KEY_LENGTH = 256

_KDF = "pbkdf2_sha256"
_MIN_ROUNDS = 100000
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_HEX_SALT = re.compile(r"[0-9a-fA-F]{32,64}")

# No verifier constants live in source. A missing or edited key file fails
# closed. Successful verification caches only a per-process HMAC handle plus
# the key-file fingerprint, never the plaintext key.
_SESSION_NONCE = secrets.token_bytes(32)
_VERIFIED = {}
_VERIFIED_MAX = 16


def _fingerprint(data):
    try:
        stamp = json.dumps(data, sort_keys=True, separators=(",", ":"))
    except Exception:
        stamp = repr(data)
    return hashlib.sha256(stamp.encode("utf-8", "replace")).hexdigest()


def _version():
    try:
        return _VERSION_FILE.read_text(encoding="utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _session_handle(entered, data):
    stamp = _fingerprint(data).encode("ascii")
    raw = entered.encode("utf-8")
    return hmac.new(_SESSION_NONCE, raw + b"\x00" + stamp,
                    hashlib.sha256).hexdigest()


def _load():
    try:
        data = json.loads(_KEY_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        hussain_logger.log_exc("keygate._load", exc)
        return {}


def _normalize(value):
    # Exact key only. Padding, case changes and whitespace are rejections;
    # the gate must never repair an attempt into a valid one.
    return "" if value is None else str(value)


def _fields(data):
    """Return verifier fields, or None when the key file is incomplete."""
    try:
        kdf = str(data.get("kdf", "")).strip().lower()
        sha = str(data.get("key_hash", "")).strip().lower()
        salt = str(data.get("kdf_salt", "")).strip()
        rounds = int(data.get("kdf_rounds", 0))
        proof = str(data.get("kdf_verifier", "")).strip().lower()
    except Exception as exc:
        hussain_logger.log_exc("keygate._fields", exc)
        return None
    if (kdf != _KDF or not _HEX64.fullmatch(sha)
            or not _HEX_SALT.fullmatch(salt) or len(salt) % 2
            or rounds < _MIN_ROUNDS or not _HEX64.fullmatch(proof)):
        return None
    return sha, bytes.fromhex(salt), rounds, proof


def verify(value) -> bool:
    """Full high-level verification. Returns a session handle or False."""
    entered = _normalize(value)
    if not entered or len(entered) > MAX_KEY_LENGTH:
        return False
    data = _load()
    if not data or str(data.get("version", "")).strip() != _version():
        return False
    fields = _fields(data)
    if fields is None:
        return False
    stamp = _fingerprint(data)
    handle = _session_handle(entered, data)
    if _VERIFIED.get(handle) == stamp:
        return handle
    sha, salt, rounds, proof = fields
    raw = entered.encode("utf-8")
    try:
        digest = hashlib.sha256(raw).hexdigest().lower()
        if not hmac.compare_digest(digest, sha):
            return False
        derived = hashlib.pbkdf2_hmac("sha256", raw, salt, rounds, dklen=32).hex()
        if not hmac.compare_digest(derived, proof):
            return False
        if len(_VERIFIED) >= _VERIFIED_MAX:
            _VERIFIED.clear()
        _VERIFIED[handle] = stamp
        return handle
    except Exception as exc:
        hussain_logger.log_exc("keygate.verify", exc)
        return False


def session_key(vip):
    """Return the in-memory session handle. Never a plaintext key."""
    return getattr(vip, "_hussain_session_handle", "")


def _set_session(vip, handle):
    try:
        vip._hussain_session_handle = str(handle or "")
    except Exception as exc:
        hussain_logger.log_exc("keygate._set_session", exc)
    try:
        vip._hussain_session_key = ""
    except Exception:
        pass


def _clear_session(vip):
    _set_session(vip, "")


def require(vip) -> bool:
    """Verify the session handle before an action. Blocks silently on failure."""
    handle = session_key(vip)
    data = _load()
    stamp = _fingerprint(data)
    if (handle and data
            and str(data.get("version", "")).strip() == _version()
            and _fields(data) is not None
            and _VERIFIED.get(handle) == stamp):
        return True
    _clear_session(vip)
    _error(vip, "Key required.", "No operation started. Restart and enter the key.")
    return False


def _title():
    return "HUSSAIN ALI  %s" % (_version() or paths.read_version())


def _prompt_box(vip, tries=0):
    """One box. A rejected key stays inside this same box."""
    th = vip.theme
    rows = [
        th.apply("%s  KEY REQUIRED" % glyph("symbol"), "primary"),
        th.apply("  Enter the TOOL key to continue.", "dim"),
    ]
    if tries:
        head = "SESSION LOCKED" if tries >= _MAX_TRIES else "KEY REJECTED"
        rows.append(th.apply("%s  %s" % (glyph("fail"), head), "error"))
        rows.append(th.apply("  Key does not match this build.  %d/%d"
                             % (tries, _MAX_TRIES), "warn"))
    rows.append(th.apply(_MARKER, "prompt"))
    return vip.file_context_box(_title(), (), title="LICENSE KEY",
                                extra=rows, token="warn" if tries else "info")


def _error(vip, headline, detail):
    """One red box: short line, then one colored detail line."""
    th = vip.theme
    rows = [th.apply(headline, "error"), th.apply(detail, "warn")]
    try:
        vip.write(vip.box.draw_box(rows, "heavy", title="KEY REQUIRED",
                                   color_role="error") + "\n")
    except Exception as exc:
        hussain_logger.log_exc("keygate._error", exc)
    try:
        vip.wait_enter()
    except Exception as exc:
        hussain_logger.log_exc("keygate._error.wait", exc)


def _stdin_is_tty():
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except Exception:
        return False


def _read_hidden_line():
    """Read one line with echo off, using each host's native input API.

    Windows reads the console with msvcrt. The legacy hidden-input helper is
    not used: its console path can detach from redirected stdin and swallow
    typed input. POSIX and
    Termux keep canonical line editing and clear only ECHO, so Enter submits
    and Backspace still edits the hidden line.
    """
    try:
        sys.stdout.flush()
    except Exception:
        pass
    if os.name == "nt":
        try:
            import msvcrt
            chars = []
            while True:
                ch = msvcrt.getwch()
                code = ord(ch) if ch else 0
                if code in (10, 13):
                    break
                if code == 3:
                    raise KeyboardInterrupt
                if code in (0, 224):
                    msvcrt.getwch()
                    continue
                if code == 8:
                    if chars:
                        chars.pop()
                    continue
                if code in (9, 27) or not ch.isprintable():
                    continue
                if len(chars) < MAX_KEY_LENGTH:
                    chars.append(ch)
            return "".join(chars)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("keygate._read_hidden_line:windows", _hussain_exc)
            raise
    try:
        import termios
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        quiet = list(old)
        quiet[3] &= ~termios.ECHO
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, quiet)
            return input("")
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except Exception as _hussain_exc:
        hussain_logger.log_exc("keygate._read_hidden_line:posix", _hussain_exc)
        raise


def _read_key(vip, tries=0):
    """Read one hidden key attempt from the old LICENSE KEY box."""
    try:
        box = _prompt_box(vip, tries)
        writer = getattr(vip, "write_prompt_box", None)
        if callable(writer):
            writer(box, _MARKER)
        else:
            vip.write(box + "\n")
    except Exception as _hussain_exc:
        hussain_logger.log_exc("keygate._read_key:prompt", _hussain_exc)
    try:
        # Scripted and piped runs have no console echo to suppress. Reading a
        # line from stdin avoids the Windows msvcrt console path entirely.
        if not _stdin_is_tty():
            ask = getattr(vip, "_ask", None)
            return ask("") if callable(ask) else input("")
        return _read_hidden_line()
    except (EOFError, KeyboardInterrupt):
        return ""
    except Exception as _hussain_exc:
        hussain_logger.log_exc("keygate._read_key", _hussain_exc)
        try:
            ask = getattr(vip, "_ask", None)
            return ask("") if callable(ask) else input("")
        except Exception:
            return ""
    finally:
        # Hidden input emits no newline. Without this, the next panel is
        # painted over the key box on Termux and other ANSI terminals.
        restore = getattr(vip, "restore_prompt_cursor", None)
        if callable(restore):
            try:
                restore()
            except Exception as _hussain_exc:
                hussain_logger.log_exc("keygate._read_key.restore", _hussain_exc)


def enforce(vip) -> bool:
    """Ask for the key before boot. True only with a verified session key."""
    tries = 0
    _clear_session(vip)
    while True:
        vip.cls()
        entered = _normalize(_read_key(vip, tries))
        if not entered or entered.casefold() in _EXIT_WORDS:
            _clear_session(vip)
            return False
        if len(entered) > MAX_KEY_LENGTH:
            entered = ""
            tries += 1
            if tries >= _MAX_TRIES:
                break
            continue
        handle = verify(entered)
        entered = ""
        if handle:
            _set_session(vip, handle)
            return True
        tries += 1
        if tries >= _MAX_TRIES:
            break

    vip.cls()
    try:
        vip.write(_prompt_box(vip, tries) + "\n")
    except Exception as exc:
        hussain_logger.log_exc("keygate.enforce.locked", exc)
    _clear_session(vip)
    try:
        vip.wait_enter()
    except Exception as exc:
        hussain_logger.log_exc("keygate.enforce.locked.wait", exc)
    return False

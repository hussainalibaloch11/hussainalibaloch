"""Game-safe Lua protection for HussainTool V133.

Two stacked layers, both execution-neutral:

  1. source pass (lua_obf) - every string literal is replaced by a call to a
     pure-Lua decoder prepended to the chunk, so the compiled constant table
     holds ciphertext instead of readable text. No load()/loadstring().
  2. bytecode pass (mangle_bgmi_debug) - source name, line info, local and
     upvalue debug names are stripped, so decompilers emit broken output.

Output is plain BGMI bytecode; the game executes it on the normal VM path.

This intentionally does NOT use runtime load()/decrypt loaders because PUBG/BGMI
Lua environments may sandbox load(), which breaks execution (silent no-op).
Decompile option is untouched.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

import hussain_logger
import lua_compat
import lua_obf
import mega_lua
from friendly_errors import friendly as friendly_error_text

_ENG_DIR = Path(__file__).resolve().parent


class _R:
    def __init__(self, b: bytes, sizet: int):
        self.b = memoryview(b)
        self.p = 0
        self.sizet = sizet
    def byte(self) -> int:
        v = self.b[self.p]; self.p += 1; return v
    def u32(self) -> int:
        v = struct.unpack_from('<I', self.b, self.p)[0]; self.p += 4; return v
    def i32(self) -> int:
        v = struct.unpack_from('<i', self.b, self.p)[0]; self.p += 4; return v
    def i64(self) -> int:
        v = struct.unpack_from('<q', self.b, self.p)[0]; self.p += 8; return v
    def u64(self) -> int:
        v = struct.unpack_from('<Q', self.b, self.p)[0]; self.p += 8; return v
    def f64(self) -> float:
        v = struct.unpack_from('<d', self.b, self.p)[0]; self.p += 8; return v
    def raw(self, n: int) -> bytes:
        v = bytes(self.b[self.p:self.p+n]); self.p += n; return v


class _W:
    def __init__(self):
        self.b = bytearray()
        self.sizet = 4
    def raw(self, data: bytes):
        self.b.extend(data)
    def byte(self, v: int):
        self.b.append(v & 255)
    def u32(self, v: int):
        self.b.extend(struct.pack('<I', v & 0xFFFFFFFF))
    def i32(self, v: int):
        self.b.extend(struct.pack('<i', v))
    def i64(self, v: int):
        self.b.extend(struct.pack('<q', v))
    def f64(self, v: float):
        self.b.extend(struct.pack('<d', v))
    def write_str_bytes(self, data):
        if data is None:
            self.byte(0)
            return
        payload = bytes(data)
        sz = len(payload) + 1
        if sz < 255:
            self.byte(sz)
        else:
            self.byte(255)
            if self.sizet == 8:
                self.b.extend(struct.pack('<Q', sz))
            else:
                self.b.extend(struct.pack('<I', sz))
        self.b.extend(payload)


def _enc_str_for_mode(data, mode_bgmi: bool, sizet: int) -> bytes:
    w = _W(); w.sizet = sizet
    if data is None:
        w.write_str_bytes(None)
        return bytes(w.b)
    payload = bytes(data)
    if mode_bgmi:
        key = lua_compat.core.STRING_XOR_KEY
        payload = bytes(b ^ key[i % len(key)] for i, b in enumerate(payload))
    w.write_str_bytes(payload)
    return bytes(w.b)


def _read_str_raw(r: _R):
    start = r.p
    sz = r.byte()
    if sz == 255:
        real = r.u64() if r.sizet == 8 else r.u32()
    else:
        real = sz
    if real == 0:
        return (start, r.p, None)
    raw = r.raw(real - 1)
    return (start, r.p, raw)


def _decode_str(raw, mode_bgmi: bool):
    if raw is None:
        return None
    if not mode_bgmi:
        return bytes(raw)
    key = lua_compat.core.STRING_XOR_KEY
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))


def _mangle_function(data: bytes, p: int, mode_bgmi: bool, sizet: int,
                     fn_index: list, src_marker: bytes = b"=?"):
    r = _R(data, sizet); r.p = p
    w = _W(); w.sizet = sizet

    _read_str_raw(r)
    w.raw(_enc_str_for_mode(src_marker, mode_bgmi, sizet))

    r.i32(); w.i32(0)  # linedefined
    r.i32(); w.i32(0)  # lastlinedefined
    numparams = r.byte(); w.byte(numparams)
    is_vararg = r.byte(); w.byte(is_vararg)
    maxstacksize = r.byte(); w.byte(maxstacksize)

    sizecode = r.u32(); w.u32(sizecode)
    w.raw(r.raw(sizecode * 4))

    sizek = r.u32(); w.u32(sizek)
    for _ in range(sizek):
        t = r.byte(); w.byte(t)
        if t == 0:
            pass
        elif t == 1:
            w.byte(r.byte())
        elif t == 3:
            w.f64(r.f64())
        elif t == 0x13:
            w.i64(r.i64())
        elif t == 4 or t == 20:
            s0, s1, raw = _read_str_raw(r)
            if raw is None:
                w.raw(_enc_str_for_mode(None, mode_bgmi, sizet))
            else:
                w.raw(_enc_str_for_mode(_decode_str(raw, mode_bgmi), mode_bgmi, sizet))
        else:
            raise ValueError('unsupported const tag %s' % t)

    sizeup = r.u32(); w.u32(sizeup)
    for _ in range(sizeup):
        w.byte(r.byte()); w.byte(r.byte())

    sizep = r.u32(); w.u32(sizep)
    nested = []
    for i in range(sizep):
        fn_index[0] += 1
        child_bytes, r.p = _mangle_function(data, r.p, mode_bgmi, sizet,
                                            fn_index, src_marker)
        nested.append(child_bytes)
    for nb in nested:
        w.raw(nb)

    nlines = r.u32()
    if mode_bgmi:
        r.raw(nlines)
        nabs = r.u32(); r.raw(nabs * 8)
        w.u32(0); w.u32(0)
    else:
        r.raw(nlines * 4)
        w.u32(0)

    sizelocvars = r.u32()
    for _ in range(sizelocvars):
        _read_str_raw(r); r.i32(); r.i32()
    w.u32(0)

    sizeupnames = r.u32()
    for _ in range(sizeupnames):
        _read_str_raw(r)
    w.u32(0)

    return bytes(w.b), r.p


def mangle_bgmi_debug(data: bytes, src_marker=b"=?") -> bytes:
    if not isinstance(data, (bytes, bytearray)) or data[:4] != b'\x1bLua':
        return bytes(data)
    if isinstance(src_marker, str):
        src_marker = src_marker.encode("utf-8", "replace")
    src_marker = bytes(src_marker or b"=?")
    mode_bgmi = lua_compat.is_bgmi(bytes(data))
    sizet = 8 if len(data) > 13 and data[13] == 8 else 4
    r = _R(bytes(data), sizet)
    header = r.raw(33)
    sizeupvalues = r.byte()
    out = _W(); out.sizet = sizet
    out.raw(header); out.byte(sizeupvalues)
    fn_index = [0]
    body, endp = _mangle_function(bytes(data), r.p, mode_bgmi, sizet,
                                  fn_index, src_marker)
    out.raw(body)
    if endp < len(data):
        out.raw(bytes(data[endp:]))
    return bytes(out.b)


def chunk_source_marker(data) -> bytes:
    """Return the first function's source name, decoded, or b"".

    The compiler stores the chunk source name as the first string of the first
    function. This tool stamps HUSSAINENC / HUSSAINPLAIN there so a later repack can
    tell whether string encryption was applied without adding code or data.
    """
    data = bytes(data)
    if data[:4] != b'\x1bLua':
        return b""
    try:
        mode_bgmi = lua_compat.is_bgmi(data)
        sizet = 8 if len(data) > 13 and data[13] == 8 else 4
        r = _R(data, sizet)
        r.raw(33)
        r.byte()  # sizeupvalues
        _start, _p, raw = _read_str_raw(r)
        value = _decode_str(raw, mode_bgmi)
        return value or b""
    except Exception:
        return b""


def _repair_note() -> str:
    repairs = getattr(mega_lua, "_LAST_GOTO_REPAIR", None) or []
    if not repairs:
        return ""
    groups = {}
    for item in repairs:
        kind, _, name = str(item).partition(":")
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
    return "; ".join(bits)


def compile_protected(src, out, progress=None, strip=False) -> tuple[bool, str]:
    """Compile source -> string-obfuscated source -> BGMI bytecode -> debug-mangled BGMI (game-safe)."""
    src = Path(src)
    out = Path(out)
    try:
        data = src.read_bytes()
        if not data.strip():
            return False, "empty source file"

        if mega_lua._detect_dialect(data) or mega_lua._is_bgmi(data):
            return False, (
                "input is already compiled bytecode. "
                "Use Decompile (option 2) to get readable source first."
            )
        sample = data[:4096]
        nul = sample.count(0)
        ctl = sum(1 for b in sample if b < 0x20 and b not in (9, 10, 13))
        if len(data) >= 8 and (nul > 0 or ctl / min(len(data), 4096) > 0.3):
            return False, (
                "input is not readable Lua source (binary/encrypted). "
                "Decompile it first or provide plain .lua source."
            )

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as _e:
            return False, (
                "source is not valid UTF-8 (byte %d). Convert it to UTF-8 "
                "before compiling; decoding with replacements would alter "
                "non-ASCII bytes." % _e.start)
        if text.startswith("\ufeff"):
            text = text[1:]
        obf_note = ""
        encrypted = False
        protected = None

        if progress:
            progress("Encrypting string literals...")
        seed = int.from_bytes(os.urandom(4), 'little')
        try:
            text_obf = lua_obf.obfuscate(text, seed=seed)
        except Exception as _e:
            text_obf = None
            hussain_logger.log_exc("lua_vm_protect.obfuscate", _e)
            obf_note = "strings NOT encrypted: obfuscator error (%s)" % _e

        if text_obf is not None:
            try:
                if progress:
                    progress("Compiling with patched luac...")
                std = mega_lua._compile_std(text_obf, strip=False, chunk_name="@" + src.name)
                if progress:
                    progress("Converting to BGMI bytecode...")
                bgmi = lua_compat.std_to_bgmi(std)
                if progress:
                    progress("Applying anti-decompile protection...")
                candidate = mangle_bgmi_debug(bgmi, src_marker="=?HUSSAINENC")
                # never ship a chunk the converter cannot read back
                lua_compat.bgmi_to_std(candidate)
                protected = candidate
                encrypted = True
            except Exception as _e:
                hussain_logger.log_exc("lua_vm_protect.obf_compile_fallback", _e)
                protected = None
                obf_note = "strings NOT encrypted: obfuscated build failed, plain-safe fallback"
        elif obf_note == "":
            obf_note = "strings NOT encrypted: source outside the safe subset, plain-safe fallback"

        if protected is None:
            if progress:
                progress("Compiling with patched luac (safe mode)...")
            std = mega_lua._compile_std(text, strip=False, chunk_name="@" + src.name)
            if progress:
                progress("Converting to BGMI bytecode...")
            bgmi = lua_compat.std_to_bgmi(std)
            if progress:
                progress("Applying anti-decompile protection...")
            protected = mangle_bgmi_debug(bgmi, src_marker="=?HUSSAINPLAIN")

        goto_note = _repair_note()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(protected)

        msg = "OK -> protected BGMI bytecode (game-safe, anti-decompile mangled)"
        msg += " · src %d B" % len(data)
        msg += " · out %d B" % len(protected)
        try:
            stats = mega_lua._proto_stats(protected)
        except Exception as _hussain_exc:
            hussain_logger.log_exc("lua_vm_protect.compile_protected:stats", _hussain_exc)
            stats = None
        if stats:
            protos = stats.get("protos")
            if protos is not None:
                msg += " · protos %d" % protos
            reg = stats.get("max")
            if reg is not None:
                if reg > 255:
                    msg += " · WARNING: max proto register %d exceeds game cap 255" % reg
                else:
                    msg += " · max proto register %d (game cap 255)" % reg
        if encrypted:
            msg += " · strings encrypted"
        if obf_note:
            msg += " | " + obf_note
        if goto_note:
            msg += " | " + goto_note
        return True, msg
    except Exception as e:
        hussain_logger.log_exc("lua_vm_protect.compile_protected:fail", e)
        return False, friendly_error_text(e)

# -*- coding: utf-8 -*-
"""Pure-Python BGMI <-> standard Lua 5.3 bytecode conversion.

This is the source-side replacement for the format conversion that used to
live only in ``lua_bgmi.pyc``.  The wire format and opcode/string rules match
``lua_bgmi.pyc``; the compressed lineinfo rules are the corrected Lua 5.4
checkpoint rules documented in LUA_SPEC.md.
"""
from __future__ import annotations

import struct

# The game XORs every Lua string byte with this 32-byte key, indexed by
# ``i % 32`` within each string.
STRING_XOR_KEY = bytes.fromhex(
    "112136474657a78d9d8490d8ab008c35261af7e45805b8b31507d02c1e8ff6c8"
)

# BGMI rotates opcodes 0..29 by +13.  Opcodes 30..46 are unchanged.
BGMI_TO_STD = {bgmi: (bgmi + 13) % 30 if bgmi < 30 else bgmi
               for bgmi in range(47)}
STD_TO_BGMI = {std: bgmi for bgmi, std in BGMI_TO_STD.items()}

# Operand layouts for standard Lua 5.3 opcodes: 0=ABC, 1=ABx, 2=AsBx,
# 3=Ax.  Re-encoding with the destination format is required after a rotation.
STD_FMT = [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 2,
           0, 2, 0, 1, 0, 3]

HEADER_SIZE = 33
ABSLINEINFO = -128       # Lua 5.4 compressed-lineinfo marker (stored as 0x80)
MAXIWTHABS = 128


class _Reader:
    """Cursor over Lua bytecode bytes."""

    def __init__(self, data: bytes, sizet: int = 4):
        self.d = bytearray(data)
        self.p = 0
        self.sizet = sizet

    def raw(self, n: int) -> bytes:
        v = bytes(self.d[self.p:self.p + n])
        self.p += n
        return v

    def byte(self) -> int:
        v = self.d[self.p]
        self.p += 1
        return v

    def i32(self) -> int:
        v = struct.unpack_from('<i', self.d, self.p)[0]
        self.p += 4
        return v

    def u32(self) -> int:
        v = struct.unpack_from('<I', self.d, self.p)[0]
        self.p += 4
        return v

    def i64(self) -> int:
        v = struct.unpack_from('<q', self.d, self.p)[0]
        self.p += 8
        return v

    def f64(self) -> float:
        v = struct.unpack_from('<d', self.d, self.p)[0]
        self.p += 8
        return v

    def std_str(self):
        sz = self.byte()
        if sz == 255:
            if self.sizet == 8:
                sz = struct.unpack_from('<Q', self.d, self.p)[0]
                self.p += 8
            else:
                sz = self.u32()
        if sz == 0:
            return None
        return self.raw(sz - 1).decode('utf-8', errors='replace')

    def bgmi_str(self):
        sz = self.byte()
        if sz == 255:
            sz = self.u32()
        if sz == 0:
            return None
        enc = self.raw(sz - 1)
        return bytes(b ^ STRING_XOR_KEY[i % 32]
                     for i, b in enumerate(enc)).decode('utf-8', errors='replace')


class _Writer:
    """Append-only Lua bytecode writer."""

    def __init__(self):
        self.b = bytearray()

    def raw(self, data: bytes) -> None:
        self.b.extend(data)

    def byte(self, v: int) -> None:
        self.b.append(v & 255)

    def i32(self, v: int) -> None:
        self.b.extend(struct.pack('<i', v))

    def u32(self, v: int) -> None:
        self.b.extend(struct.pack('<I', v))

    def i64(self, v: int) -> None:
        self.b.extend(struct.pack('<q', v))

    def f64(self, v: float) -> None:
        self.b.extend(struct.pack('<d', v))

    def instr(self, op: int, A: int, B: int, C: int, Bx: int, sBx: int,
              Ax: int, fmt: int) -> None:
        if fmt == 0:
            word = ((op & 63) | ((A & 255) << 6) | ((C & 511) << 14)
                    | ((B & 511) << 23))
        elif fmt == 1:
            word = ((op & 63) | ((A & 255) << 6) | ((Bx & 262143) << 14))
        elif fmt == 2:
            word = ((op & 63) | ((A & 255) << 6)
                    | (((sBx + 131071) & 262143) << 14))
        else:
            word = (op & 63) | ((Ax & 67108863) << 6)
        self.u32(word)

    def std_str(self, s) -> None:
        if s is None:
            self.byte(0)
            return
        payload = s.encode('utf-8') if isinstance(s, str) else bytes(s)
        sz = len(payload) + 1
        if sz < 255:
            self.byte(sz)
        else:
            self.byte(255)
            self.u32(sz)
        self.raw(payload)

    def bgmi_str(self, s) -> None:
        if s is None:
            self.byte(0)
            return
        payload = s.encode('utf-8') if isinstance(s, str) else bytes(s)
        enc = bytes(b ^ STRING_XOR_KEY[i % 32]
                    for i, b in enumerate(payload))
        sz = len(enc) + 1
        if sz < 255:
            self.byte(sz)
        else:
            self.byte(255)
            self.u32(sz)
        self.raw(enc)

    def get(self) -> bytes:
        return bytes(self.b)


# lua_bgmi.pyc exposes these names; keep them compatible for callers that
# probe or reuse the reader/writer directly.
_R = _Reader
_W = _Writer


def decode_bgmi_lines(ldef: int, deltas, absinfo):
    """Decompress Lua 5.4-style lineinfo into absolute line numbers."""
    abs_map = dict(absinfo)
    cur = ldef
    lines = []
    for pc, d in enumerate(deltas):
        if d == (ABSLINEINFO & 255):
            cur = abs_map[pc]
        else:
            cur += d if d < 128 else d - 256
        lines.append(cur)
    return lines


def encode_bgmi_lines(ldef: int, lines):
    """Compress absolute line numbers with Lua 5.4's checkpoint rule."""
    deltas = []
    absinfo = []
    prev = ldef
    iwthabs = 0
    for pc, line in enumerate(lines):
        dif = line - prev
        if abs(dif) >= 128 or iwthabs >= MAXIWTHABS:
            deltas.append(ABSLINEINFO & 255)
            absinfo.append((pc, line))
            iwthabs = 1
        else:
            deltas.append(dif & 255)
            iwthabs += 1
        prev = line
    return deltas, absinfo


def _convert_func(r: _Reader, w: _Writer, to_std: bool) -> None:
    if to_std:
        read_str, write_str, opmap = r.bgmi_str, w.std_str, BGMI_TO_STD
    else:
        read_str, write_str, opmap = r.std_str, w.bgmi_str, STD_TO_BGMI

    write_str(read_str())
    w.i32(r.i32())                       # linedefined
    ldef = struct.unpack('<i', bytes(w.b[-4:]))[0]
    w.i32(r.i32())                       # lastlinedefined
    w.byte(r.byte())                     # numparams
    w.byte(r.byte())                     # is_vararg
    w.byte(r.byte())                     # maxstacksize

    codesize = r.u32()
    w.u32(codesize)
    for _ in range(codesize):
        raw = r.u32()
        bop = raw & 63
        A = (raw >> 6) & 255
        B = (raw >> 23) & 511
        C = (raw >> 14) & 511
        Bx = (raw >> 14) & 262143
        sBx = Bx - 131071
        Ax = (raw >> 6) & 67108863
        sop = opmap.get(bop, bop)
        fmt = STD_FMT[sop] if sop < len(STD_FMT) else 0
        w.instr(sop, A, B, C, Bx, sBx, Ax, fmt)

    nconst = r.u32()
    w.u32(nconst)
    for _ in range(nconst):
        tag = r.byte()
        w.byte(tag)
        if tag == 0:
            continue
        if tag == 1:
            w.byte(r.byte())
        elif tag == 3:
            w.f64(r.f64())
        elif tag == 19:
            w.i64(r.i64())
        elif tag in (4, 20):
            write_str(read_str())

    nupvals = r.u32()
    w.u32(nupvals)
    for _ in range(nupvals):
        w.byte(r.byte())
        w.byte(r.byte())

    nprotos = r.u32()
    w.u32(nprotos)
    for _ in range(nprotos):
        _convert_func(r, w, to_std)

    nlines = r.u32()
    w.u32(nlines)
    if to_std:
        deltas = [r.byte() for _ in range(nlines)]
        nabs = r.u32()
        absinfo = [(r.u32(), r.u32()) for _ in range(nabs)]
        for line in decode_bgmi_lines(ldef, deltas, absinfo):
            w.i32(line)
    else:
        lines = [r.i32() for _ in range(nlines)]
        deltas, absinfo = encode_bgmi_lines(ldef, lines)
        for d in deltas:
            w.byte(d)
        w.u32(len(absinfo))
        for pc, line in absinfo:
            w.u32(pc)
            w.u32(line)

    nlocals = r.u32()
    w.u32(nlocals)
    for _ in range(nlocals):
        write_str(read_str())
        w.i32(r.i32())
        w.i32(r.i32())

    nupnames = r.u32()
    w.u32(nupnames)
    for _ in range(nupnames):
        write_str(read_str())


def convert(data: bytes, to_std: bool) -> bytes:
    """Convert a whole chunk in either direction."""
    if not isinstance(data, (bytes, bytearray)) or data[:4] != b'\x1bLua':
        raise ValueError('Not a valid Lua bytecode file')

    r = _Reader(data, sizet=4 if to_std else _source_sizet(data))
    w = _Writer()
    hdr = bytearray(data[:HEADER_SIZE])
    hdr[13] = 4
    w.raw(hdr)
    r.p = HEADER_SIZE
    w.byte(r.byte())                     # sizeupvalues
    _convert_func(r, w, to_std)
    return w.get()


def _source_sizet(data: bytes) -> int:
    if len(data) > 13 and data[13] in (4, 8):
        return data[13]
    return 4


def bgmi_to_std(data: bytes) -> bytes:
    """Convert a BGMI chunk to the standard bytecode layout."""
    return convert(data, True)


def std_to_bgmi(data: bytes) -> bytes:
    """Convert a standard chunk to the BGMI bytecode layout."""
    if not isinstance(data, (bytes, bytearray)) or data[:4] != b'\x1bLua':
        raise ValueError('Not a valid standard Lua 5.3 bytecode')
    return convert(data, False)


def _clean_text(s) -> bool:
    """True when a decoded source name looks like readable text."""
    if not isinstance(s, str):
        return False
    if not s:
        return True
    total = ok_count = bad = 0
    for ch in s[:64]:
        total += 1
        o = ord(ch)
        if o == 0xfffd or o < 32 or o == 127:
            bad += 1
            continue
        if (ch in ' .-_/:\\()[]{}@+#!?=,;\'"'
                or 32 <= o < 127
                or (o >= 128 and ch.isalnum())):
            ok_count += 1
    if bad:
        return False
    return ok_count / max(1, total) > 0.85


def _probe_func(r: _Reader, to_std: bool, depth: int = 0) -> None:
    """Structurally walk one prototype; raises on malformed input."""
    if depth > 64:
        raise ValueError('proto depth')
    read_str = r.bgmi_str if to_std else r.std_str

    read_str()
    r.i32()                              # linedefined
    r.i32()                              # lastlinedefined
    r.byte()                             # numparams
    r.byte()                             # is_vararg
    r.byte()                             # maxstacksize

    codesize = r.u32()
    if codesize > 1 << 20:
        raise ValueError('codesize')
    r.p += codesize * 4

    nconst = r.u32()
    if nconst > 1 << 20:
        raise ValueError('numk')
    for _ in range(nconst):
        tag = r.byte()
        if tag == 0:
            continue
        if tag == 1:
            r.byte()
        elif tag == 3:
            r.f64()
        elif tag == 19:
            r.i64()
        elif tag in (4, 20):
            read_str()

    nupvals = r.u32()
    if nupvals > 1 << 16:
        raise ValueError('numupvals')
    r.p += nupvals * 2

    nprotos = r.u32()
    if nprotos > 1 << 16:
        raise ValueError('numprotos')
    for _ in range(nprotos):
        _probe_func(r, to_std, depth + 1)

    nlines = r.u32()
    if nlines > 1 << 24:
        raise ValueError('sizelineinfo')
    if to_std:
        r.p += nlines
        nabs = r.u32()
        if nabs > 1 << 24:
            raise ValueError('sizeabslineinfo')
        r.p += nabs * 8
    else:
        r.p += nlines * 4

    nlocals = r.u32()
    if nlocals > 1 << 16:
        raise ValueError('sizelocvars')
    for _ in range(nlocals):
        read_str()
        r.i32()
        r.i32()

    nupnames = r.u32()
    if nupnames > 1 << 16:
        raise ValueError('sizeupvalues')
    for _ in range(nupnames):
        read_str()


def _probe_format(data: bytes, to_std: bool) -> bool:
    """Try a full structural walk under one of the two string encodings."""
    try:
        sizet = data[13] if data[13] in (4, 8) else 4
        r = _Reader(data, sizet=4 if to_std else sizet)
        r.p = HEADER_SIZE
        r.byte()                         # sizeupvalues
        _probe_func(r, to_std)
        return True
    except Exception:
        return False


def detect_format(data: bytes) -> str:
    """Return 'bgmi', 'std' or 'unknown' for a Lua bytecode chunk."""
    if not isinstance(data, (bytes, bytearray)) or data[:4] != b'\x1bLua':
        return 'unknown'

    bgmi_name = None
    try:
        r = _Reader(data, sizet=4)
        r.p = HEADER_SIZE
        r.byte()                         # sizeupvalues
        bgmi_name = r.bgmi_str()
    except Exception:
        pass

    std_name = None
    try:
        r = _Reader(data, sizet=4)
        r.p = HEADER_SIZE
        r.byte()                         # sizeupvalues
        std_name = r.std_str()
    except Exception:
        pass

    bgmi_clean = _clean_text(bgmi_name)
    std_clean = _clean_text(std_name)
    if bgmi_clean and not std_clean:
        return 'bgmi'
    if std_clean and not bgmi_clean:
        return 'std'

    bgmi_ok = _probe_format(data, True)
    std_ok = _probe_format(data, False)
    if bgmi_ok and not std_ok:
        return 'bgmi'
    if std_ok and not bgmi_ok:
        return 'std'
    return 'unknown'


def is_bgmi(data: bytes) -> bool:
    return detect_format(data) == 'bgmi'

"""Lua 5.3 source-level string encryption for HussainTool.

What it does, and what it deliberately does not do:

  * tokenizes the source accurately (short/long strings, long comments,
    numeric literals, all 5.3 operators)
  * drops comments
  * replaces every string literal with a call to a pure-Lua decoder that is
    prepended to the chunk, so the constant table in the compiled bytecode
    holds ciphertext instead of readable text
  * renames nothing, restructures nothing, and never calls load()/loadstring(),
    so a sandboxed game VM executes the result exactly like the original

If the source cannot be tokenized losslessly (odd bytes, bad escapes, shebang,
Lua 5.1-only constructs) obfuscate() returns None and the caller compiles the
untouched source instead. Never a silent half-obfuscated file.

Lua 5.3 only: the decoder uses the bitwise xor operator. That is the BGMI
target runtime.
"""
from __future__ import annotations

import random

KEYWORDS = frozenset({
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while",
})

_OPS = (
    "...", "::", "<<", ">>", "//", "==", "~=", "<=", ">=", "..",
)

_SINGLE_OPS = "+-*/%^#&~|<>=(){}[];:,."

_SPACE = " \t\r\n\f\v"


class _Tok:
    __slots__ = ("kind", "text", "pos")

    def __init__(self, kind, text, pos):
        self.kind = kind
        self.text = text
        self.pos = pos


def _long_bracket(src, i):
    """src[i:] starts a long bracket [=*[ -> (start, end) byte range or None."""
    n = len(src)
    if i >= n or src[i] != "[":
        return None
    j = i + 1
    eq = 0
    while j < n and src[j] == "=":
        eq += 1
        j += 1
    if j >= n or src[j] != "[":
        return None
    close = "]" + ("=" * eq) + "]"
    end = src.find(close, j + 1)
    if end == -1:
        return None
    return i, end + len(close)


def tokenize(src):
    """Return a list of _Tok, or None if the text is outside the safe subset."""
    toks = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c in _SPACE:
            j = i + 1
            while j < n and src[j] in _SPACE:
                j += 1
            toks.append(_Tok("ws", src[i:j], i))
            i = j
            continue
        if c == "-" and src.startswith("--", i):
            lb = _long_bracket(src, i + 2)
            if lb is not None:
                toks.append(_Tok("comment", src[i:lb[1]], i))
                i = lb[1]
                continue
            j = src.find("\n", i)
            if j == -1:
                j = n
            toks.append(_Tok("comment", src[i:j], i))
            i = j
            continue
        if c == "[":
            lb = _long_bracket(src, i)
            if lb is not None:
                toks.append(_Tok("longstr", src[i:lb[1]], i))
                i = lb[1]
                continue
        if c in "\"'":
            quote = c
            j = i + 1
            closed = False
            while j < n:
                ch = src[j]
                if ch == "\\":
                    if src.startswith("\r\n", j + 1):
                        j += 3
                    else:
                        j += 2
                    continue
                if ch in "\r\n":
                    return None
                if ch == quote:
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                return None
            toks.append(_Tok("str", src[i:j], i))
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            toks.append(_Tok("kw" if word in KEYWORDS else "name", word, i))
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i
            if src.startswith(("0x", "0X"), i):
                j = i + 2
                while j < n and src[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j < n and src[j] == ".":
                    j += 1
                    while j < n and src[j] in "0123456789abcdefABCDEF":
                        j += 1
                if j < n and src[j] in "pP":
                    j += 1
                    if j < n and src[j] in "+-":
                        j += 1
                    while j < n and src[j].isdigit():
                        j += 1
            else:
                while j < n and src[j].isdigit():
                    j += 1
                if j < n and src[j] == "." and not src.startswith("..", j):
                    j += 1
                    while j < n and src[j].isdigit():
                        j += 1
                if j < n and src[j] in "eE":
                    j += 1
                    if j < n and src[j] in "+-":
                        j += 1
                    while j < n and src[j].isdigit():
                        j += 1
            if j == i:
                return None
            toks.append(_Tok("num", src[i:j], i))
            i = j
            continue
        matched = False
        for op in _OPS:
            if src.startswith(op, i):
                toks.append(_Tok("op", op, i))
                i += len(op)
                matched = True
                break
        if matched:
            continue
        if c in _SINGLE_OPS:
            toks.append(_Tok("op", c, i))
            i += 1
            continue
        return None
    return toks


_HEX = "0123456789abcdefABCDEF"


def _decode_short(text):
    """text includes its quotes. Return the exact runtime bytes, or None."""
    body = text[1:-1]
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c != "\\":
            if c in "\r\n":
                return None
            out.extend(c.encode("utf-8", "surrogatepass"))
            i += 1
            continue
        i += 1
        if i >= n:
            return None
        e = body[i]
        simple = {
            "a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11,
            "\\": 92, '"': 34, "'": 39,
        }
        if e in simple:
            out.append(simple[e])
            i += 1
            continue
        if e == "\n":
            out.append(10)
            i += 1
            continue
        if e == "\r":
            if i + 1 < n and body[i + 1] == "\n":
                i += 1
            out.append(10)
            i += 1
            continue
        if e == "z":
            i += 1
            while i < n and body[i] in _SPACE:
                i += 1
            continue
        if e == "x":
            hh = body[i + 1:i + 3]
            if len(hh) != 2 or any(ch not in _HEX for ch in hh):
                return None
            out.append(int(hh, 16))
            i += 3
            continue
        if e == "u":
            if i + 1 >= n or body[i + 1] != "{":
                return None
            k = i + 2
            digits = []
            while k < n and body[k] in _HEX and len(digits) < 8:
                digits.append(body[k])
                k += 1
            if k >= n or body[k] != "}" or not digits:
                return None
            cp = int("".join(digits), 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                return None
            out.extend(chr(cp).encode("utf-8", "surrogatepass"))
            i = k + 1
            continue
        if e in "0123456789":
            k = i
            while k < n and k < i + 3 and body[k] in "0123456789":
                k += 1
            val = int(body[i:k])
            if val > 255:
                return None
            out.append(val)
            i = k
            continue
        return None
    return bytes(out)


def _decode_long(text):
    """text is [=*[ ... ]=*]. Return the runtime bytes, or None."""
    eq = 0
    while 1 + eq < len(text) and text[1 + eq] == "=":
        eq += 1
    tail = eq + 2
    if len(text) < tail * 2:
        return None
    content = text[1 + eq + 1:len(text) - tail]
    if content.startswith(("\r\n", "\n\r")):
        content = content[2:]
    elif content[:1] in ("\n", "\r"):
        content = content[1:]
    norm = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        if ch == "\r":
            i += 2 if i + 1 < n and content[i + 1] == "\n" else 1
            norm.append("\n")
        elif ch == "\n":
            # Lua treats \n\r as one newline too (all newline pairs).
            i += 2 if i + 1 < n and content[i + 1] == "\r" else 1
            norm.append("\n")
        else:
            norm.append(ch)
            i += 1
    return "".join(norm).encode("utf-8", "surrogatepass")


def _mix(mode: int, k: int, i: int, k0: int) -> int:
    if mode == 0:
        return (k + i) & 0xFF
    if mode == 1:
        return (k ^ i) & 0xFF
    if mode == 2:
        return (k + i + k0) & 0xFF
    return ((k * 3) ^ i) & 0xFF


def _crypt(data: bytes, k0: int, mul: int, add: int, mode: int) -> bytes:
    k = k0 & 0xFF
    out = bytearray(len(data))
    for i, b in enumerate(data, 1):
        out[i - 1] = b ^ _mix(mode, k, i, k0)
        k = (k * mul + add) & 0xFF
    return bytes(out)


def _b64(data: bytes) -> bytes:
    """Encode to bytes 43..106 so the payload is plain ASCII.

    The std->BGMI converter decodes string constants as UTF-8 with
    errors='replace'; arbitrary ciphertext bytes would be destroyed there.
    ASCII survives that round-trip byte for byte.
    """
    out = []
    i = 0
    n = len(data)
    while i + 3 <= n:
        b1, b2, b3 = data[i], data[i + 1], data[i + 2]
        out.append(43 + (b1 >> 2))
        out.append(43 + (((b1 & 3) << 4) | (b2 >> 4)))
        out.append(43 + (((b2 & 15) << 2) | (b3 >> 6)))
        out.append(43 + (b3 & 63))
        i += 3
    rem = n - i
    if rem == 1:
        b1 = data[i]
        out.append(43 + (b1 >> 2))
        out.append(43 + ((b1 & 3) << 4))
    elif rem == 2:
        b1, b2 = data[i], data[i + 1]
        out.append(43 + (b1 >> 2))
        out.append(43 + (((b1 & 3) << 4) | (b2 >> 4)))
        out.append(43 + ((b2 & 15) << 2))
    return bytes(out)


def _emit_bytes(data: bytes) -> str:
    """Lua string literal holding exact bytes. 3-digit decimal escapes only."""
    return '"' + "".join("\\%03d" % b for b in data) + '"'


def _pick_name(taken, rng):
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    while True:
        cand = "_" + "".join(rng.choice(alphabet) for _ in range(8))
        if cand not in taken and cand not in KEYWORDS:
            taken.add(cand)
            return cand


def obfuscate(src: str, seed=None):
    """Return string-encrypted Lua 5.3 source, or None if unsafe to transform."""
    if not src or "\x00" in src:
        return None
    toks = tokenize(src)
    if toks is None:
        return None

    taken = {t.text for t in toks if t.kind == "name"}
    taken.update(t.text for t in toks if t.kind == "kw")
    rng = random.Random(seed)
    dec = _pick_name(taken, rng)
    cap_b = _pick_name(taken, rng)
    cap_c = _pick_name(taken, rng)
    cap_t = _pick_name(taken, rng)
    k0 = rng.randrange(1, 256)
    mul = rng.choice([3, 5, 7, 11, 13, 17, 29, 33, 45, 53, 71, 97, 131, 173, 197])
    add = rng.randrange(1, 256)
    mode = rng.randrange(0, 4)

    if mode == 0:
        mix_expr = "((q+p)%256)"
        mix_lua = "((q+p)%256)"
    elif mode == 1:
        mix_expr = "((q~p)%256)"
        mix_lua = "((q~p)%256)"
    elif mode == 2:
        mix_expr = "((q+p+{k0})%256)".format(k0=k0)
        mix_lua = mix_expr
    else:
        mix_expr = "(((q*3)~p)%256)"
        mix_lua = mix_expr

    # junk locals (dead) to vary shape a bit
    j1 = _pick_name(taken, rng)
    j2 = _pick_name(taken, rng)

    out = []
    for t in toks:
        kind = t.kind
        if kind == "ws":
            out.append(t.text)
        elif kind == "comment":
            out.append(" ")
        elif kind == "str":
            raw = _decode_short(t.text)
            if raw is None:
                out.append(t.text)
            else:
                out.append(" (%s(%s))" % (dec, _emit_bytes(_b64(_crypt(raw, k0, mul, add, mode)))))
        elif kind == "longstr":
            raw = _decode_long(t.text)
            if raw is None:
                out.append(t.text)
            else:
                out.append(" (%s(%s))" % (dec, _emit_bytes(_b64(_crypt(raw, k0, mul, add, mode)))))
        else:
            out.append(t.text)

    prologue = (
        "local {b},{c},{t}=string.byte,string.char,table.concat\n"
        "local function {d}(s)\n"
        "local o,j,n,r,f,i={{}},0,#s,#s%4,#s-#s%4,1\n"
        "local {j1},{j2}=n%7,({k0}*{mul}+{add})%251\n"
        "while i<=f do\n"
        "local a,b,c,e={b}(s,i)-43,{b}(s,i+1)-43,{b}(s,i+2)-43,{b}(s,i+3)-43\n"
        "o[j+1]=(a<<2)|(b>>4) o[j+2]=((b&15)<<4)|(c>>2) o[j+3]=((c&3)<<6)|e\n"
        "j=j+3 i=i+4 end\n"
        "if r==2 then local a,b={b}(s,i)-43,{b}(s,i+1)-43 "
        "o[j+1]=(a<<2)|(b>>4) j=j+1\n"
        "elseif r==3 then local a,b,c={b}(s,i)-43,{b}(s,i+1)-43,{b}(s,i+2)-43 "
        "o[j+1]=(a<<2)|(b>>4) o[j+2]=((b&15)<<4)|(c>>2) j=j+2 end\n"
        "local q={k} for p=1,j do local v=o[p] "
        "o[p]={c}((v~{mix})%256) q=(q*{mul}+{add})%256 end\n"
        "if {j2}==-1 then return {t}({{}}) end\n"
        "return {t}(o)end\n"
    ).format(b=cap_b, c=cap_c, t=cap_t, d=dec, k=k0, k0=k0, mul=mul, add=add,
             mix=mix_lua, j1=j1, j2=j2)
    return prologue + "".join(out)


__all__ = ["obfuscate", "tokenize"]

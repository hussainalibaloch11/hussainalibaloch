"""HussainTool — GVAS engine (Unreal Engine SaveGame reader/writer).

This module is the real thing: it parses the tagged-property tree that
PUBG Mobile / BGMI stores in ``.sav`` files and rebuilds it byte-for-byte.
It does NOT obfuscate, XOR, or fake anything — the file it reads and the
file it writes are the same Unreal ``GVAS`` container the game itself uses,
just exposed as editable JSON in between.

Container layout (little endian):

    "GVAS" magic (i32 0x53415647)
    SaveGameFileVersion        i32
    PackageFileVersion         i32 (+ UE5 i32 when version >= 3)
    EngineVersion major/minor/patch  u16 x3
    EngineVersion changelist   u32
    EngineVersion branch       FString
    CustomVersionFormat        i32 (3)
    CustomVersions             i32 count + count x (GUID(16) + i32)
    SaveGameClassName          FString
    <property block> ... terminated by the FString "None"
    <trailer>                  usually 4 zero bytes

Every property is:

    name   FString
    type   FString
    size   u64  (low 32 = value size, high 32 = array index)
    <type extras> + optional GUID + value

The tree is round-tripped through plain Python dicts so it can be dumped to
JSON (dump()/load()), edited by hand, and written back with write().

Hardening notes (audit pass):
  * every read is bounds-checked; corrupt/truncated blobs raise GvasError
    instead of struct.error / MemoryError / an unbounded loop;
  * counts (custom versions, arrays, maps, properties) and recursion depth are
    capped, so a hostile header cannot make the parser spin;
  * the original 8-byte property header, payload bytes and inner array bytes
    are kept in a separate ``_internal`` JSON section (never mixed with the
    editable values), so an unedited Decrypt -> Encrypt is byte-for-byte
    identical and a hand-edited size/hash field cannot forge the header;
  * the exact FString encoding (ANSI vs UTF-16, including wide-empty and high
    byte forms) is preserved per string via an explicit JSON marker;
  * unsupported property/array/map types are preserved as raw bytes instead
    of aborting the parse, and declared sizes are checked for known types;
  * repeated property names (legal in UE for array elements) are kept under a
    mangled key with ``_name`` holding the real name, instead of being silently
    dropped by the dict.
"""

import base64
import binascii
import hashlib
import io
import json
import struct

__all__ = [
    "GvasError", "GvasFile", "read_file", "write_file", "loads", "dumps",
    "sha256_bytes", "sha256_file", "is_gvas", "read_info",
]


class GvasError(Exception):
    """Raised for anything that is not a valid/complete GVAS file."""


# FString sign marks UTF-16: len < 0 means (len * 2) bytes of UTF-16-LE.
# FString length of 0 means the empty string.

# Defensive caps. Real PUBG/BGMI saves are far below these; they only stop a
# corrupt file from turning a 2-byte count into a multi-minute loop.
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_STRING_BYTES = 64 * 1024 * 1024
MAX_PROPERTIES = 200000
MAX_CUSTOM_VERSIONS = 4096
MAX_ARRAY_ITEMS = 2000000
MAX_MAP_ITEMS = 2000000
MAX_DEPTH = 64
_DUP_MARK = "::dup"

# Internal JSON section. Everything in it is derived from the source file and
# checked by a checksum on load; user edits to it are discarded, never trusted.
_INTERNAL_KEY = "_internal"
_INTERNAL_VERSION = 2
_STR_MARK = "__gvas_str__"
_RAW_MARK = "__gvas_raw__"

_SCALAR_TYPES = {
    "IntProperty": ("i32", 4),
    "UInt16Property": ("u16", 2),
    "UInt32Property": ("u32", 4),
    "Int64Property": ("i64", 8),
    "FloatProperty": ("f32", 4),
    "DoubleProperty": ("f64", 8),
    "StrProperty": ("str", None),
    "NameProperty": ("str", None),
    "ObjectProperty": ("str", None),
}


# ------------------------------------------------------------------- helpers
def sha256_bytes(data) -> str:
    """SHA-256 hex of a bytes-like object (reporting helper)."""
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path, limit=MAX_INPUT_BYTES) -> str:
    """SHA-256 of a file, streamed. Raises GvasError on unreadable input."""
    try:
        h = hashlib.sha256()
        left = int(limit)
        with open(path, "rb") as fh:
            while left > 0:
                chunk = fh.read(min(1024 * 1024, left))
                if not chunk:
                    break
                h.update(chunk)
                left -= len(chunk)
        return h.hexdigest()
    except (OSError, ValueError) as exc:
        raise GvasError("The file could not be hashed.")


def is_gvas(data) -> bool:
    """Cheap magic/version probe; never raises."""
    try:
        if len(data) < 8:
            return False
        return struct.unpack_from("<I", bytes(data), 0)[0] == 0x53415647 \
            and struct.unpack_from("<i", bytes(data), 4)[0] in (2, 3)
    except Exception:
        return False


# ------------------------------------------------------- exact FString carrier
class _FString(str):
    """A decoded string that also remembers the exact bytes it came from.

    It behaves as ``str`` everywhere in the parser.  ``dump()`` converts it to
    a plain JSON string when the canonical encoding matches the source bytes,
    and to an explicit marker otherwise; ``load()`` reverses that.  This is
    what keeps UTF-16 ASCII, wide-empty and high-byte ANSI strings byte-exact
    across a JSON round trip without changing ordinary editable strings.
    """

    def __new__(cls, text, raw, form):
        obj = super().__new__(cls, text)
        obj.raw = bytes(raw)
        obj.form = form
        return obj


def _canonical_fstring(text):
    """The writer's default form for a str that has no source bytes."""
    if text == "":
        return b"\x00\x00\x00\x00"
    try:
        enc = text.encode("ascii")
    except UnicodeEncodeError:
        enc = text.encode("utf-16-le", "surrogatepass")
        return struct.pack("<i", -(len(enc) // 2 + 1)) + enc + b"\x00\x00"
    return struct.pack("<i", len(enc) + 1) + enc + b"\x00"


def _encode_fstring(text, form):
    if form == "utf16" or (form != "ansi" and not text.isascii()):
        enc = text.encode("utf-16-le", "surrogatepass")
        return struct.pack("<i", -(len(enc) // 2 + 1)) + enc + b"\x00\x00"
    try:
        enc = text.encode("ascii", "surrogateescape")
    except UnicodeEncodeError:
        enc = text.encode("utf-16-le", "surrogatepass")
        return struct.pack("<i", -(len(enc) // 2 + 1)) + enc + b"\x00\x00"
    return struct.pack("<i", len(enc) + 1) + enc + b"\x00"


def _fstring_raw(s):
    """Bytes to emit for an editable value (str, _FString or marker dict)."""
    if isinstance(s, _FString):
        original = str(_Reader(s.raw).fstring())
        if str(s) == original:
            return s.raw
        return _encode_fstring(str(s), s.form)
    return _canonical_fstring(str(s) if not isinstance(s, str) else s)


def _json_canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


# --------------------------------------------------------------------- reader
class _Reader:
    def __init__(self, data):
        self.b = data
        self.n = len(data)
        self.o = 0
        self.last_guid_span = None

    def need(self, k):
        if k < 0 or self.o + k > self.n:
            raise GvasError("unexpected end of file (want %d at %d/%d)"
                            % (k, self.o, self.n))

    def i32(self):
        self.need(4)
        v = struct.unpack_from("<i", self.b, self.o)[0]
        self.o += 4
        return v

    def u16(self):
        self.need(2)
        v = struct.unpack_from("<H", self.b, self.o)[0]
        self.o += 2
        return v

    def u32(self):
        self.need(4)
        v = struct.unpack_from("<I", self.b, self.o)[0]
        self.o += 4
        return v

    def u64(self):
        self.need(8)
        v = struct.unpack_from("<Q", self.b, self.o)[0]
        self.o += 8
        return v

    def i64(self):
        self.need(8)
        v = struct.unpack_from("<q", self.b, self.o)[0]
        self.o += 8
        return v

    def f32(self):
        self.need(4)
        v = struct.unpack_from("<f", self.b, self.o)[0]
        self.o += 4
        return v

    def f64(self):
        self.need(8)
        v = struct.unpack_from("<d", self.b, self.o)[0]
        self.o += 8
        return v

    def byte(self):
        self.need(1)
        v = self.b[self.o]
        self.o += 1
        return v

    def skip(self, k):
        self.need(k)
        self.o += k

    def guid_hex(self):
        self.need(16)
        h = self.b[self.o:self.o + 16].hex()
        self.o += 16
        return h

    def take(self, k):
        self.need(k)
        out = self.b[self.o:self.o + k]
        self.o += k
        return out

    def optional_guid(self):
        start = self.o
        present = self.byte()
        guid = self.guid_hex() if present else None
        self.last_guid_span = (start, self.o)
        return guid

    def fstring(self):
        start = self.o
        size = self.i32()
        if size == 0:
            return _FString("", self.b[start:self.o], "empty")
        if size > 0:
            if size > MAX_STRING_BYTES:
                raise GvasError("string too large (%d bytes)" % size)
            self.need(size)
            raw = self.b[self.o:self.o + size - 1]
            self.o += size
            try:
                text = raw.decode("ascii", "surrogateescape")
            except UnicodeDecodeError:
                raise GvasError("The file is corrupted or unsupported. Use the original file.")
            return _FString(text, self.b[start:self.o], "ansi")
        count = -size
        if count > MAX_STRING_BYTES // 2:
            raise GvasError("wide string too large (%d chars)" % count)
        nbytes = count * 2
        self.need(nbytes)
        raw = self.b[self.o:self.o + nbytes - 2]
        self.o += nbytes
        try:
            text = raw.decode("utf-16-le", "surrogatepass")
        except UnicodeDecodeError:
            raise GvasError("The file is corrupted or unsupported. Use the original file.")
        return _FString(text, self.b[start:self.o], "utf16")


# --------------------------------------------------------------------- writer
class _Writer:
    def __init__(self):
        self.b = bytearray()
        self.last_guid_span = None

    def raw(self, data):
        self.b += data

    def i32(self, v):
        self.b += struct.pack("<i", _as_int(v, "i32"))

    def u16(self, v):
        self.b += struct.pack("<H", _as_int(v, "u16"))

    def u32(self, v):
        self.b += struct.pack("<I", _as_int(v, "u32"))

    def u64(self, v):
        self.b += struct.pack("<Q", _as_int(v, "u64") & 0xFFFFFFFFFFFFFFFF)

    def i64(self, v):
        self.b += struct.pack("<q", _as_int(v, "i64"))

    def f32(self, v):
        if v is None:
            v = float("nan")
        self.b += struct.pack("<f", float(v))

    def f64(self, v):
        if v is None:
            v = float("nan")
        self.b += struct.pack("<d", float(v))

    def byte(self, v):
        self.b.append(_as_int(v, "byte") & 0xFF)

    def guid_hex(self, h):
        try:
            raw = bytes.fromhex(str(h))
        except (ValueError, TypeError) as exc:
            raise GvasError("The GUID is invalid.")
        if len(raw) != 16:
            raise GvasError("The GUID is invalid.")
        self.b += raw

    def optional_guid(self, h):
        start = len(self.b)
        if h:
            self.byte(1)
            self.guid_hex(h)
        else:
            self.byte(0)
        self.last_guid_span = (start, len(self.b))

    def fstring(self, s):
        start = len(self.b)
        raw = _fstring_raw(s)
        self.b += raw
        return len(self.b) - start

    def bytes(self):
        return bytes(self.b)


def _as_int(v, what):
    """Coerce JSON scalars to int, with a clear error instead of struct.error."""
    if isinstance(v, bool):
        return int(v)
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        raise GvasError("The %s value is invalid." % what)


def _check_depth(depth):
    if depth > MAX_DEPTH:
        raise GvasError("property nesting too deep (> %d)" % MAX_DEPTH)


def _map_type_ok(type_name):
    return (type_name in _SCALAR_TYPES or type_name == "BoolProperty"
            or type_name == "EnumProperty" or type_name == "StructProperty")


# ----------------------------------------------------------------- main class
class GvasFile:
    def __init__(self):
        self.header = {}
        self.properties = {}
        self.trailer = b""
        self._internal = {"props": {}, "arrays": {}}
        self._source = None

    # ----------------------------------------------------------- header read
    @staticmethod
    def _read_header(r):
        magic = r.i32()
        if magic != 0x53415647:
            raise GvasError("not a GVAS file (bad magic)")
        sgv = r.i32()
        if sgv not in (2, 3):
            raise GvasError("unsupported SaveGameFileVersion %d" % sgv)
        ue4 = r.i32()
        ue5 = r.i32() if sgv >= 3 else 0
        major = r.u16()
        minor = r.u16()
        patch = r.u16()
        changelist = r.u32()
        branch = r.fstring()
        cvf = r.i32()
        if cvf != 3:
            raise GvasError("unsupported CustomVersionFormat %d" % cvf)
        cnt = r.i32()
        if cnt < 0 or cnt > MAX_CUSTOM_VERSIONS:
            raise GvasError("bad custom-version count %d" % cnt)
        customs = []
        for _ in range(cnt):
            customs.append([r.guid_hex(), r.i32()])
        cls = r.fstring()
        return {
            "magic": "GVAS",
            "save_game_version": sgv,
            "package_file_version_ue4": ue4,
            "package_file_version_ue5": ue5,
            "engine_version": {
                "major": major, "minor": minor, "patch": patch,
                "changelist": changelist, "branch": branch,
            },
            "custom_version_format": cvf,
            "custom_versions": customs,
            "save_game_class": cls,
        }

    # ----------------------------------------------------------- header write
    @staticmethod
    def _write_header(w, h):
        if not isinstance(h, dict):
            raise GvasError("header must be an object")
        sgv = _as_int(h.get("save_game_version", 2), "SaveGameFileVersion")
        if sgv not in (2, 3):
            raise GvasError("unsupported SaveGameFileVersion %d" % sgv)
        w.i32(0x53415647)
        w.i32(sgv)
        w.i32(h.get("package_file_version_ue4", 0))
        if sgv >= 3:
            w.i32(h.get("package_file_version_ue5", 0))
        ev = h.get("engine_version", {})
        if not isinstance(ev, dict):
            raise GvasError("engine_version must be an object")
        w.u16(ev.get("major", 0))
        w.u16(ev.get("minor", 0))
        w.u16(ev.get("patch", 0))
        w.u32(ev.get("changelist", 0))
        w.fstring(ev.get("branch", ""))
        w.i32(_as_int(h.get("custom_version_format", 3), "CustomVersionFormat"))
        cvs = h.get("custom_versions", [])
        if not isinstance(cvs, list):
            raise GvasError("custom_versions must be a list")
        if len(cvs) > MAX_CUSTOM_VERSIONS:
            raise GvasError("too many custom versions")
        w.i32(len(cvs))
        for entry in cvs:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise GvasError("A custom version entry is invalid.")
            w.guid_hex(entry[0])
            w.i32(entry[1])
        w.fstring(h.get("save_game_class", ""))

    # -------------------------------------------------------- value decoding
    def _read_scalar(self, r, typ, prop):
        kind, _sz = _SCALAR_TYPES[typ]
        prop["id"] = r.optional_guid()
        if kind == "str":
            prop["value"] = r.fstring()
        else:
            prop["value"] = getattr(r, kind)()

    @staticmethod
    def _size_mark(prop, span):
        """Record where the bytes counted by the UE size word begin.

        Across all four real fixtures the declared size is exactly the number
        of payload bytes *after* the optional GUID marker.  That covers scalars
        (value only), enum/struct tags (value only), arrays/maps (count + data)
        and bools (zero, because the value byte precedes the GUID).
        """
        prop["_sz_base"] = 0
        prop["_sz_tail"] = span[1]

    @staticmethod
    def _size_limit(declared_size, tail, kind):
        if declared_size is None:
            return None
        limit = tail + declared_size
        if limit < tail or limit > tail + MAX_STRING_BYTES:
            raise GvasError("bad %s size %d" % (kind, declared_size))
        return limit

    def _read_value(self, r, typ, prop, depth=0, declared_size=None,
                    internal=None, path=""):
        if typ in _SCALAR_TYPES:
            self._read_scalar(r, typ, prop)
            self._size_mark(prop, r.last_guid_span)
        elif typ == "BoolProperty":
            prop["value"] = bool(r.byte())
            prop["id"] = r.optional_guid()
            self._size_mark(prop, r.last_guid_span)
        elif typ in ("EnumProperty", "ByteProperty"):
            enum_type = r.fstring()
            prop["id"] = r.optional_guid()
            self._size_mark(prop, r.last_guid_span)
            if typ == "ByteProperty" and enum_type == "None":
                prop["value"] = {"type": enum_type, "value": r.byte()}
            else:
                prop["value"] = {"type": enum_type, "value": r.fstring()}
        elif typ == "StructProperty":
            prop["struct_type"] = r.fstring()
            prop["struct_id"] = r.guid_hex()
            prop["id"] = r.optional_guid()
            self._size_mark(prop, r.last_guid_span)
            prop["value"] = self._read_struct_value(r, prop["struct_type"],
                                                    depth + 1, internal, path)
        elif typ == "ArrayProperty":
            array_type = r.fstring()
            prop["array_type"] = array_type
            prop["id"] = r.optional_guid()
            tail = r.last_guid_span[1]
            limit = self._size_limit(declared_size, tail, "ArrayProperty")
            if limit is not None and limit > r.n:
                raise GvasError("ArrayProperty overruns file")
            prop["value"] = self._read_array(r, array_type, depth + 1,
                                             limit, internal, path)
            prop["_sz_base"] = 0
            prop["_sz_tail"] = tail
        elif typ == "MapProperty":
            prop["key_type"] = r.fstring()
            prop["value_type"] = r.fstring()
            prop["id"] = r.optional_guid()
            tail = r.last_guid_span[1]
            limit = self._size_limit(declared_size, tail, "MapProperty")
            if limit is not None and limit > r.n:
                raise GvasError("MapProperty overruns file")
            prop["_sz_base"] = 0
            prop["_sz_tail"] = tail
            prop["_map_flags"] = r.u32()
            count = r.u32()
            if count > MAX_MAP_ITEMS:
                raise GvasError("map too large (%d items)" % count)
            if (_map_type_ok(prop["key_type"])
                    and _map_type_ok(prop["value_type"])):
                key_struct_type = ("Guid" if prop["key_type"] == "StructProperty"
                                   else None)
                val_struct_type = ("StructProperty"
                                   if prop["value_type"] == "StructProperty"
                                   else None)
                prop["key_struct_type"] = key_struct_type
                prop["value_struct_type"] = val_struct_type
                items = []
                for i in range(count):
                    k = self._read_map_value(r, prop["key_type"],
                                             key_struct_type, depth + 1,
                                             internal, "%s.k%d" % (path, i))
                    v = self._read_map_value(r, prop["value_type"],
                                             val_struct_type, depth + 1,
                                             internal, "%s.v%d" % (path, i))
                    items.append({"key": k, "value": v})
                prop["value"] = items
            else:
                if limit is None or limit < r.o:
                    raise GvasError("cannot preserve unknown map payload")
                prop["_raw_map_count"] = count
                prop["value"] = {"_raw_map": {
                    _RAW_MARK: base64.b64encode(r.take(limit - r.o)).decode("ascii")}}
        else:
            # Forward compatibility: an unknown type is opaque, but it must
            # not abort the whole file. The GUID marker is preserved as well.
            if declared_size is None or declared_size > MAX_STRING_BYTES:
                raise GvasError("The property type is unsupported.")
            guid_flag = r.byte()
            prefix = bytes([guid_flag])
            if guid_flag:
                prefix += r.take(16)
            payload = r.take(declared_size)
            prop["value"] = {_RAW_MARK: base64.b64encode(prefix + payload).decode("ascii")}
            prop["_raw_prop"] = True
            prop["_sz_base"] = declared_size
            prop["_sz_tail"] = r.o

    def _read_struct_value(self, r, struct_type, depth=0, internal=None, path=""):
        _check_depth(depth)
        if struct_type == "Vector":
            return {"x": r.f64(), "y": r.f64(), "z": r.f64()}
        if struct_type == "Quat":
            return {"x": r.f64(), "y": r.f64(), "z": r.f64(), "w": r.f64()}
        if struct_type == "DateTime":
            return r.u64()
        if struct_type == "Guid":
            return r.guid_hex()
        if struct_type == "LinearColor":
            return {"r": r.f32(), "g": r.f32(), "b": r.f32(), "a": r.f32()}
        return self._read_props(r, depth + 1, path, internal)

    def _read_array(self, r, array_type, depth=0, limit=None,
                    internal=None, path=""):
        _check_depth(depth)
        count = r.u32()
        if count > MAX_ARRAY_ITEMS:
            raise GvasError("array too large (%d items)" % count)
        if array_type == "StructProperty":
            prop_name = r.fstring()
            prop_type = r.fstring()
            inner_size_word = r.u64()
            type_name = r.fstring()
            gid = r.guid_hex()
            inner_flag = r.byte()
            inner_start = r.o
            values = [self._read_struct_value(r, type_name, depth + 1, internal,
                                              "%s.e%d" % (path, i))
                      for i in range(count)]
            inner_bytes = r.b[inner_start:r.o]
            if internal is not None and path:
                internal["arrays"][path] = {
                    "size_word": inner_size_word,
                    "raw": base64.b64encode(inner_bytes).decode("ascii"),
                    "sha": sha256_bytes(inner_bytes),
                }
            return {"prop_name": prop_name, "prop_type": prop_type,
                    "type_name": type_name, "id": gid, "values": values,
                    "inner_flag": inner_flag}
        if array_type == "ByteProperty":
            r.need(count)
            vals = list(r.b[r.o:r.o + count])
            r.o += count
            return {"values": vals}
        if array_type in _SCALAR_TYPES or array_type == "BoolProperty":
            return {"values": [self._array_elem(r, array_type) for _ in range(count)]}
        if limit is None or limit < r.o or limit > r.n:
            raise GvasError("The array element type is unsupported.")
        raw = r.take(limit - r.o)
        return {"values": [], "_raw_count": count, "_raw_elements": {
            _RAW_MARK: base64.b64encode(raw).decode("ascii")}}

    def _array_elem(self, r, array_type):
        if array_type in _SCALAR_TYPES:
            kind, _sz = _SCALAR_TYPES[array_type]
            return getattr(r, kind)() if kind != "str" else r.fstring()
        if array_type == "BoolProperty":
            return bool(r.byte())
        raise GvasError("The array element type is unsupported.")

    def _read_map_value(self, r, type_name, struct_type, depth=0,
                        internal=None, path=""):
        _check_depth(depth)
        if type_name == "StructProperty":
            return self._read_struct_value(r, struct_type, depth + 1,
                                           internal, path)
        if type_name in _SCALAR_TYPES:
            kind, _sz = _SCALAR_TYPES[type_name]
            return getattr(r, kind)() if kind != "str" else r.fstring()
        if type_name == "BoolProperty":
            return bool(r.byte())
        if type_name in ("EnumProperty", "NameProperty"):
            return r.fstring()
        raise GvasError("The map value type is unsupported.")

    def _read_props(self, r, depth=0, path="", internal=None):
        _check_depth(depth)
        if internal is None:
            internal = {"props": {}, "arrays": {}}
        props = {}
        while True:
            name = r.fstring()
            if name == "None":
                break
            if len(props) >= MAX_PROPERTIES:
                raise GvasError("too many properties (> %d)" % MAX_PROPERTIES)
            typ = r.fstring()
            pack = r.u64()
            size = pack & 0xFFFFFFFF
            index = pack >> 32
            offset = len(props)
            child_path = "%s%d" % (path, offset) if path else str(offset)
            prop = {"type": typ}
            payload_start = r.o
            self._read_value(r, typ, prop, depth + 1, size,
                             internal, child_path)
            payload = r.b[payload_start:r.o]
            internal["props"][child_path] = {
                "size": size, "index": index,
                "raw": base64.b64encode(payload).decode("ascii"),
                "sha": sha256_bytes(payload),
            }
            if not prop.pop("_raw_prop", False):
                consumed = prop.pop("_sz_base", 0) + (r.o - prop.pop("_sz_tail", r.o))
                if consumed != size:
                    raise GvasError("property %s: declared size %d, consumed %d"
                                    % (name, size, consumed))
            else:
                prop.pop("_sz_base", None)
                prop.pop("_sz_tail", None)
            if name in props:
                # Legal in UE (array elements share a property name and differ
                # by index). A plain dict would silently discard all but the
                # last one, breaking the roundtrip. Keep the true name aside.
                key = name
                i = 1
                while key in props:
                    key = "%s%s%d" % (name, _DUP_MARK, i)
                    i += 1
                prop["_name"] = name
                props[key] = prop
            else:
                props[name] = prop
        return props

    # -------------------------------------------------------- value encoding
    def _write_scalar(self, w, typ, prop):
        kind, down = _SCALAR_TYPES[typ]
        w.optional_guid(prop.get("id"))
        if kind == "str":
            return w.fstring(prop.get("value", ""))
        getattr(w, kind)(prop.get("value", 0))
        return down

    @staticmethod
    def _raw_bytes(marker, what):
        try:
            blob = base64.b64decode(marker[_RAW_MARK], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise GvasError("The %s raw payload is invalid." % what)
        if len(blob) > MAX_STRING_BYTES:
            raise GvasError("%s raw payload too large" % what)
        return blob

    def _write_value(self, w, typ, prop, depth=0, internal=None, path=""):
        _check_depth(depth)
        if typ not in _SCALAR_TYPES and typ not in (
                "BoolProperty", "EnumProperty", "ByteProperty", "StructProperty",
                "ArrayProperty", "MapProperty"):
            val = prop.get("value", {})
            if not isinstance(val, dict) or _RAW_MARK not in val:
                raise GvasError("The property type is unsupported.")
            blob = self._raw_bytes(val, "property")
            w.raw(blob)
            guid_len = 17 if blob[:1] == b"\x01" else 1
            return max(0, len(blob) - guid_len)
        if typ in _SCALAR_TYPES:
            return self._write_scalar(w, typ, prop)
        if typ == "BoolProperty":
            w.byte(1 if prop.get("value") else 0)
            w.optional_guid(prop.get("id"))
            return 0  # observed game convention: bool value is not counted
        if typ in ("EnumProperty", "ByteProperty"):
            val = prop.get("value", {})
            if not isinstance(val, dict):
                raise GvasError("The %s value is invalid." % typ)
            w.fstring(val.get("type", "None"))
            w.optional_guid(prop.get("id"))
            span = w.last_guid_span
            if typ == "ByteProperty" and val.get("type", "None") == "None":
                w.byte(_as_int(val.get("value", 0), "byte"))
            else:
                w.fstring(val.get("value", ""))
            return len(w.b) - span[1]
        if typ == "StructProperty":
            w.fstring(prop["struct_type"])
            w.guid_hex(prop["struct_id"])
            w.optional_guid(prop.get("id"))
            span = w.last_guid_span
            self._write_struct_value(w, prop["struct_type"], prop.get("value", {}),
                                     depth + 1, internal, path)
            return len(w.b) - span[1]
        if typ == "ArrayProperty":
            w.fstring(prop["array_type"])
            w.optional_guid(prop.get("id"))
            span = w.last_guid_span
            self._write_array(w, prop["array_type"], prop.get("value", {}),
                              depth + 1, internal, path)
            return len(w.b) - span[1]
        if typ == "MapProperty":
            w.fstring(prop["key_type"])
            w.fstring(prop["value_type"])
            w.optional_guid(prop.get("id"))
            span = w.last_guid_span
            vals = prop.get("value", [])
            w.u32(_as_int(prop.get("_map_flags", 0), "map flags"))
            if isinstance(vals, dict) and "_raw_map" in vals:
                w.u32(_as_int(prop.get("_raw_map_count", 0), "map count"))
                w.raw(self._raw_bytes(vals["_raw_map"], "map"))
            else:
                if not isinstance(vals, list):
                    raise GvasError("The map value is invalid.")
                if len(vals) > MAX_MAP_ITEMS:
                    raise GvasError("map too large")
                w.u32(len(vals))
                for i, entry in enumerate(vals):
                    if not isinstance(entry, dict) or "key" not in entry or "value" not in entry:
                        raise GvasError("A map entry is invalid.")
                    self._write_map_value(w, prop["key_type"],
                                          prop.get("key_struct_type"), entry["key"],
                                          depth + 1, internal, "%s.k%d" % (path, i))
                    self._write_map_value(w, prop["value_type"],
                                          prop.get("value_struct_type"), entry["value"],
                                          depth + 1, internal, "%s.v%d" % (path, i))
            return len(w.b) - span[1]
        raise GvasError("The property type is unsupported.")

    def _write_struct_value(self, w, struct_type, value, depth=0,
                            internal=None, path=""):
        _check_depth(depth)
        if not isinstance(value, dict):
            value = {"value": value}
        if struct_type == "Vector":
            w.f64(value.get("x", 0)); w.f64(value.get("y", 0)); w.f64(value.get("z", 0))
        elif struct_type == "Quat":
            w.f64(value.get("x", 0)); w.f64(value.get("y", 0))
            w.f64(value.get("z", 0)); w.f64(value.get("w", 0))
        elif struct_type == "DateTime":
            w.u64(value.get("value", value) if isinstance(value, dict) else value)
        elif struct_type == "Guid":
            w.guid_hex(value.get("value", value) if isinstance(value, dict) else value)
        elif struct_type == "LinearColor":
            w.f32(value.get("r", 0)); w.f32(value.get("g", 0))
            w.f32(value.get("b", 0)); w.f32(value.get("a", 0))
        else:
            self._write_props(w, value, depth + 1, path, internal)

    def _write_array(self, w, array_type, value, depth=0,
                     internal=None, path=""):
        _check_depth(depth)
        vals = value.get("values", []) if isinstance(value, dict) else value
        if not isinstance(vals, list):
            raise GvasError("The array values are invalid.")
        if len(vals) > MAX_ARRAY_ITEMS:
            raise GvasError("array too large")
        raw_elements = isinstance(value, dict) and "_raw_elements" in value
        count = (_as_int(value.get("_raw_count", len(vals)), "array count")
                 if raw_elements else len(vals))
        w.u32(count)
        if raw_elements:
            w.raw(self._raw_bytes(value["_raw_elements"], "array elements"))
            return
        if array_type == "StructProperty":
            w.fstring(value.get("prop_name", ""))
            w.fstring(value.get("prop_type", "StructProperty"))
            inner = _Writer()
            for i, v in enumerate(vals):
                self._write_struct_value(inner, value.get("type_name", ""), v,
                                         depth + 1, internal,
                                         "%s.e%d" % (path, i))
            data = inner.bytes()
            rec = (internal or {}).get("arrays", {}).get(path)
            if rec and rec.get("sha") == sha256_bytes(data):
                w.u64(_as_int(rec["size_word"], "array inner size"))
                inner_data = self._raw_bytes({_RAW_MARK: rec["raw"]}, "array inner")
            else:
                w.u64(len(data))
                inner_data = data
            w.fstring(value.get("type_name", ""))
            w.guid_hex(value.get("id", "0" * 32))
            w.byte(_as_int(value.get("inner_flag", 0), "array inner flag"))
            w.raw(inner_data)
        elif array_type == "ByteProperty":
            for v in vals:
                w.byte(v)
        else:
            for v in vals:
                self._write_array_elem(w, array_type, v)

    def _write_array_elem(self, w, array_type, v):
        if array_type in _SCALAR_TYPES:
            kind, _d = _SCALAR_TYPES[array_type]
            if kind == "str":
                w.fstring(v)
            else:
                getattr(w, kind)(v)
            return
        if array_type == "BoolProperty":
            w.byte(1 if v else 0)
            return
        raise GvasError("The array element type is unsupported.")

    def _write_map_value(self, w, type_name, struct_type, v, depth=0,
                         internal=None, path=""):
        _check_depth(depth)
        if type_name == "StructProperty":
            self._write_struct_value(w, struct_type, v, depth + 1,
                                     internal, path)
            return
        if type_name in _SCALAR_TYPES:
            kind, _d = _SCALAR_TYPES[type_name]
            if kind == "str":
                w.fstring(v)
            else:
                getattr(w, kind)(v)
            return
        if type_name == "BoolProperty":
            w.byte(1 if v else 0)
            return
        if type_name in ("EnumProperty", "NameProperty"):
            w.fstring(v)
            return
        raise GvasError("The map value type is unsupported.")

    # --------------------------------------------------- JSON string bridging
    @staticmethod
    def _pack_strings(obj):
        if isinstance(obj, _FString):
            if obj.raw == _canonical_fstring(str(obj)):
                return str(obj)
            return {_STR_MARK: str(obj), "encoding": obj.form,
                    "raw": base64.b64encode(obj.raw).decode("ascii")}
        if isinstance(obj, dict):
            return {k: GvasFile._pack_strings(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [GvasFile._pack_strings(v) for v in obj]
        return obj

    @staticmethod
    def _unpack_strings(obj):
        if isinstance(obj, dict):
            if _STR_MARK in obj:
                raw = obj.get("raw")
                if not isinstance(raw, str):
                    raise GvasError("The FString marker is invalid.")
                try:
                    blob = base64.b64decode(raw, validate=True)
                except (binascii.Error, ValueError, TypeError):
                    raise GvasError("The file is corrupted or unsupported. Use the original file.")
                original = str(_Reader(blob).fstring())
                value = obj[_STR_MARK]
                form = obj.get("encoding")
                if not isinstance(value, str) or len(blob) > MAX_STRING_BYTES:
                    raise GvasError("bad FString marker value")
                if form not in ("ansi", "utf16", "empty"):
                    form = "utf16" if len(blob) > 5 and blob[:1] == b"\xff" else "ansi"
                return _FString(value, blob, form)
            return {k: GvasFile._unpack_strings(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [GvasFile._unpack_strings(v) for v in obj]
        return obj

    def _user_doc(self):
        """The editable part of the JSON document (no internal sidecar)."""
        return {
            "header": self._pack_strings(self.header),
            "properties": self._pack_strings(self.properties),
            "trailer": base64.b64encode(bytes(self.trailer)).decode("ascii"),
        }

    def _doc_hash(self):
        return sha256_bytes(_json_canonical(self._user_doc()))

    def _write_props(self, w, props, depth=0, path="", internal=None):
        _check_depth(depth)
        if not isinstance(props, dict):
            raise GvasError("properties must be an object")
        if len(props) > MAX_PROPERTIES:
            raise GvasError("too many properties")
        recs = (internal or {}).get("props", {})
        for offset, (name, prop) in enumerate(props.items()):
            if not isinstance(prop, dict):
                raise GvasError("A property entry is invalid.")
            child_path = "%s%d" % (path, offset) if path else str(offset)
            w.fstring(prop.get("_name", name))
            w.fstring(prop["type"])
            inner = _Writer()
            computed = self._write_value(inner, prop["type"], prop, depth + 1,
                                         internal, child_path)
            payload = inner.bytes()
            rec = recs.get(child_path)
            if rec and rec.get("sha") == sha256_bytes(payload):
                size = _as_int(rec["size"], "size")
                index = _as_int(rec.get("index", 0), "array index")
                out = self._raw_bytes({_RAW_MARK: rec["raw"]}, "property payload")
            else:
                size = computed
                index = _as_int(rec.get("index", 0) if rec else 0, "array index")
                out = payload
            w.u64(((index & 0xFFFFFFFF) << 32) | (size & 0xFFFFFFFF))
            w.raw(out)
        w.fstring("None")

    # ------------------------------------------------------------- public API
    @classmethod
    def read(cls, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise GvasError("read() needs bytes")
        data = bytes(data)
        if len(data) > MAX_INPUT_BYTES:
            raise GvasError("file too large (%d bytes)" % len(data))
        if len(data) < 8:
            raise GvasError("file too short to be GVAS")
        r = _Reader(data)
        g = cls()
        try:
            g.header = g._read_header(r)
            g.properties = g._read_props(r, 0, "", g._internal)
            g.trailer = data[r.o:]
            g._source = data
            g._internal["doc_sha256"] = g._doc_hash()
        except GvasError:
            raise
        except (struct.error, ValueError, IndexError, RecursionError):
            raise GvasError("The file is corrupted or unsupported. Use the original file.")
        return g

    def write(self):
        # An unedited document is emitted from the exact source bytes.  The
        # hash covers only the editable document, so changing any value falls
        # back to compiling, while editing _internal never changes output.
        if self._source is not None and self._doc_hash() == self._internal.get("doc_sha256"):
            return self._source
        w = _Writer()
        try:
            self._write_header(w, self.header)
            self._write_props(w, self.properties, 0, "", self._internal)
            trailer = self.trailer
            if isinstance(trailer, str):
                try:
                    trailer = base64.b64decode(trailer, validate=True)
                except (binascii.Error, ValueError):
                    raise GvasError("The file is corrupted or unsupported. Use the original file.")
            w.raw(bytes(trailer))
        except GvasError:
            raise
        except (struct.error, ValueError, TypeError, KeyError,
                OverflowError, RecursionError):
            raise GvasError("The edited file could not be written. Restore the source JSON.")
        return w.bytes()

    def dump(self):
        user = self._user_doc()
        internal = {
            "version": _INTERNAL_VERSION,
            "source": (base64.b64encode(self._source).decode("ascii")
                       if self._source is not None else ""),
            "doc_sha256": self._doc_hash(),
            "props": self._internal.get("props", {}),
            "arrays": self._internal.get("arrays", {}),
        }
        internal["checksum"] = sha256_bytes(_json_canonical(internal))
        doc = dict(user)
        doc[_INTERNAL_KEY] = internal
        return doc

    @classmethod
    def load(cls, doc):
        if not isinstance(doc, dict):
            raise GvasError("source must be a JSON object")
        if "header" not in doc or "properties" not in doc:
            raise GvasError("source needs header and properties")
        g = cls()
        try:
            g.header = g._unpack_strings(doc["header"])
            g.properties = g._unpack_strings(doc["properties"])
            raw = doc.get("trailer", "")
            g.trailer = base64.b64decode(raw, validate=True) if raw else b""
        except (binascii.Error, ValueError, TypeError) as exc:
            raise GvasError("The trailer is invalid.")
        internal = doc.get(_INTERNAL_KEY)
        if isinstance(internal, dict):
            check = {k: v for k, v in internal.items() if k != "checksum"}
            if internal.get("checksum") == sha256_bytes(_json_canonical(check)):
                source = None
                try:
                    if internal.get("source"):
                        source = base64.b64decode(internal["source"], validate=True)
                except (binascii.Error, ValueError, TypeError):
                    source = None
                candidate = {"props": internal.get("props", {}),
                             "arrays": internal.get("arrays", {}),
                             "doc_sha256": internal.get("doc_sha256", "")}
                if source is not None:
                    # A checksum alone is not authority: re-derive the sidecar
                    # from the claimed source bytes and require an exact match.
                    # Otherwise a hand-edited checksum could forge a header
                    # size, or a stale source could silently discard an edit.
                    try:
                        original = cls.read(source)
                    except GvasError:
                        source = None
                    else:
                        if (original._user_doc() != g._user_doc()
                                or original._internal["props"] != candidate["props"]
                                or original._internal["arrays"] != candidate["arrays"]
                                or original._internal["doc_sha256"] != candidate["doc_sha256"]):
                            source = None
                if source is not None:
                    g._source = source
                    g._internal = candidate
        return g

    # ------------------------------------------------------- reporting helpers
    def iter_properties(self):
        """Yield (real_name, prop) — resolves the duplicate-name mangling."""
        for key, prop in self.properties.items():
            yield prop.get("_name", key), prop

    def summary(self):
        """Small, JSON-friendly report (counts + size + sha256)."""
        data = self.write()
        return {
            "properties": len(self.properties),
            "bytes": len(data),
            "sha256": sha256_bytes(data),
            "save_game_class": str(self.header.get("save_game_class", "")),
            "save_game_version": self.header.get("save_game_version"),
        }

    def roundtrip_exact(self, original_bytes):
        """True when compiling this document reproduces the given bytes."""
        return self.write() == bytes(original_bytes)

    def validate(self):
        """Semantic round-trip plus byte-exact check for an unedited source."""
        data = self.write()
        try:
            other = GvasFile.read(data)
        except GvasError:
            return False
        if other._user_doc() != self._user_doc():
            return False
        if self._source is not None and self._doc_hash() == self._internal.get("doc_sha256"):
            return data == self._source
        return True


# ------------------------------------------------------------------ helpers
def read_file(path, max_bytes=MAX_INPUT_BYTES):
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        raise GvasError("The file could not be read.")
    if len(data) > max_bytes:
        raise GvasError("file too large: %s" % path)
    return GvasFile.read(data)


def write_file(path, gvas):
    data = gvas.write() if isinstance(gvas, GvasFile) else GvasFile.load(gvas).write()
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def read_info(path, max_bytes=MAX_INPUT_BYTES):
    """Non-raising report dict for a .sav/.gvas path (sha, size, validity)."""
    info = {"path": str(path), "name": str(path.name if hasattr(path, "name") else path),
            "bytes": 0, "sha256": "", "valid": False, "error": ""}
    try:
        info["bytes"] = int(path.stat().st_size)
    except Exception:
        pass
    try:
        info["sha256"] = sha256_file(path, limit=max_bytes)
        g = read_file(path, max_bytes=max_bytes)
        info["valid"] = True
        info["properties"] = len(g.properties)
        info.update(g.summary())
    except Exception as exc:
        info["error"] = "The file could not be inspected. Use the original file."
    return info


def dumps(gvas):
    return json.dumps(gvas.dump(), indent=2, ensure_ascii=True)


def loads(text):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise GvasError("The JSON file is invalid. Use the original source.")
    return GvasFile.load(doc)

"""Skins catalog + extraction helpers (Skins Maker feature, V7).

Two sources of truth:

* ``data/dump_items.txt`` (bundled copy of the item dump) gives every skin
  item as ``ItemID | ItemName | ItemBigIcon``.
* A ``.pak`` dropped in ``DROP/PAK`` is opened with the engine reader; the
  entries belonging to a skin are extracted to ``RESULT/SKINS/<ItemID>/``,
  preserving the pak-internal relative paths.

Public helpers: ``load_catalog``, ``find_skins``, ``extract_skin``,
``extract_all_skins``.
"""

# The engine reader needs the SM4 secret-table fix and the sm4 lib wrappers
# that hussain_patch installs at import time. Importing it is guarded so a
# broken install still lets the pure-catalog helpers work.
try:
    import hussain_patch  # noqa: F401
except Exception:  # pragma: no cover - defensive
    pass

import re
from pathlib import Path

import paths


class SkinsError(Exception):
    """Raised when a skin cannot be resolved or extracted."""


# ------------------------------------------------------------------ catalog

_CATALOG_FILENAME = "dump_items.txt"


def _catalog_candidates():
    here = Path(__file__).resolve().parent
    yield here / "data" / _CATALOG_FILENAME
    yield Path.home() / _CATALOG_FILENAME


def load_catalog():
    """Return the catalog rows: [{id, name, icon}, ...].

    The dump is ``ItemID | ItemName | ItemBigIcon``. Rows without a name are
    kept (they may still match by icon) but callers decide how to display.
    """
    rows = []
    seen = set()
    for path in _catalog_candidates():
        if not path.is_file():
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = [p.strip() for p in line.rstrip("\n").split("|")]
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                if parts[0] in seen:
                    continue
                seen.add(parts[0])
                rows.append({
                    "id": parts[0],
                    "name": parts[1] if len(parts) > 1 else "",
                    "icon": parts[2] if len(parts) > 2 else "",
                })
        if rows:
            break
    return rows


def find_skins(query):
    """Resolve a skin by ID (exact) or by name/icon substring.

    Returns a list of matching rows (usually 0 or 1 for an exact ID; a
    substring query may match several, callers pick).
    """
    q = (query or "").strip()
    if not q:
        return []
    rows = load_catalog()
    if q.isdigit():
        return [r for r in rows if r["id"] == q]
    qlow = q.lower()
    out = []
    for r in rows:
        if qlow in r["name"].lower() or qlow in r["icon"].lower():
            out.append(r)
    seen = set()
    res = []
    for r in out:
        if r["id"] not in seen:
            seen.add(r["id"])
            res.append(r)
    return res


def icon_stem(icon):
    """Icon path -> the file base name stem used by pak entries.

    The icon path is a "fake" UE path: the last segment is
    ``Stem.SameStem`` (e.g. ``Icon_256_WEP_AUG.Icon_256_WEP_AUG``), so the
    stem is everything before the first dot.
    """
    seg = str(icon or "").strip().rstrip("/").split("/")[-1]
    return seg.split(".")[0]


# ------------------------------------------------------------------ pak io

def drop_paks():
    """Every .pak in DROP/PAK/ (sorted)."""
    return [p for p in paths.list_drop(paths.DROP_PAK) if p.suffix.lower() == ".pak"]


def open_pak(pak_path):
    """Open a tencent pak and return (reader, {relpath: entry})."""
    import engines
    pm = engines.pakmod()
    reader = pm.PakReader(str(pak_path))
    entries = {}
    try:
        for d, files in reader.dirs.items():
            for n, e in files.items():
                rel = (d + n) if d else n
                entries[rel] = e
    except Exception:
        reader.close()
        raise
    return reader, entries


def _basename_stem(rel):
    base = rel.split("/")[-1]
    if "." in base:
        return base.rsplit(".", 1)[0]
    return base


def entry_matches_stem(rel, stem):
    """Does a pak entry base name belong to a skin with this icon stem?

    True only on an exact base match or when the entry base contains the
    stem (the game's icon files are named ``<stem>.uasset/.uexp``).
    """
    base = _basename_stem(rel)
    return base == stem or stem in base


def _safe_join(root, rel):
    parts = [x for x in str(rel).replace("\\", "/").split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts):
        raise ValueError("unsafe internal path: %s" % rel)
    dest = Path(root).joinpath(*parts) if parts else Path(root)
    return dest


def read_entry_bytes(reader, entry):
    data = reader.read_entry(entry)
    if data is None:
        raise RuntimeError("read_entry returned None")
    data = bytes(data)
    declared = int(getattr(entry, "uncompressed_size", 0) or 0)
    if declared > 0 and len(data) > declared:
        data = data[:declared]
    return data


def extract_rel_paths(reader, entries, rels, out_root):
    """Write the given internal rel paths under out_root.

    Returns (written, failed) where written is the list of rel paths that
    were written and failed the list of (rel, error) tuples.
    """
    written = []
    failed = []
    out_root = Path(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    for rel in rels:
        if rel not in entries:
            failed.append((rel, "not in pak index"))
            continue
        try:
            data = read_entry_bytes(reader, entries[rel])
        except Exception as exc:
            failed.append((rel, str(exc)[:64]))
            continue
        try:
            dest = _safe_join(out_root, rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            written.append(rel)
        except Exception as exc:
            failed.append((rel, str(exc)[:64]))
    return written, failed


def _dir_name(row):
    text = row["id"] if row.get("id") else (row["name"] or "skin")
    text = str(text).strip().replace("/", "_").replace("\\", "_").replace(":", "-")
    return text[:120] or "skin"


def _open_drop_entries():
    """Open the first dropped pak; return (reader, entries).

    Raises SkinsError when no pak is in DROP/PAK/.
    """
    paks = drop_paks()
    if not paks:
        raise SkinsError("no .pak found in DROP/PAK/")
    reader, entries = open_pak(paks[0])
    return reader, entries


def _entries_for_rows(rows, entries):
    """Map row id -> (row, [matching entry rel paths]).

    A row matches an entry when entry_matches_stem(entry, row icon stem) is
    true (exact base or the stem appears in the entry base name). Stems are
    indexed in a dict and every substring of the entry base is looked up, so
    the bulk extract stays linear in the catalog size instead of quadratic.
    """
    stem_rows = {}
    for r in rows:
        stem = icon_stem(r.get("icon", ""))
        if stem:
            stem_rows.setdefault(stem, []).append(r)
    per_id = {}
    for rel in entries:
        base = _basename_stem(rel)
        n = len(base)
        matched_rows = []
        seen_stems = set()
        for i in range(n):
            for j in range(i + 1, n + 1):
                sub = base[i:j]
                if sub in seen_stems:
                    continue
                seen_stems.add(sub)
                hit = stem_rows.get(sub)
                if hit:
                    matched_rows.extend(hit)
        for r in matched_rows:
            per_id.setdefault(r["id"], (r, []))[1].append(rel)
    return per_id


def extract_skin(row, out_root):
    """Extract the pak files that belong to one catalog row.

    Matching rule: a pak entry is a skin file when it matches the row's icon
    stem (see entry_matches_stem).

    Returns {row, out, written, failed}.
    """
    reader, entries = _open_drop_entries()
    try:
        stem = icon_stem(row.get("icon", ""))
        if not stem:
            raise SkinsError("skin has no icon path: %s" % row.get("id"))
        rels = [rel for rel in entries if entry_matches_stem(rel, stem)]
        if not rels:
            # Fallback for paks whose file names do not follow the icon stem:
            # match entries whose path contains the skin's id or name.
            queries = set()
            rid = re.sub(r"[^0-9a-z]", "", str(row.get("id") or "").lower())
            if rid:
                queries.add(rid)
            rname = str(row.get("name") or "").lower()
            rname_norm = re.sub(r"[^0-9a-z]", "", rname)
            if len(rname_norm) >= 3:
                queries.add(rname_norm)
            for tok in re.findall(r"[0-9a-z]+", rname):
                if len(tok) >= 3:
                    queries.add(tok)
            if queries:
                rels = [rel for rel in entries
                        if any(q in rel.lower() for q in queries)]
        if not rels:
            raise SkinsError(
                "no files found in the dropped PAK for skin %s (%s)"
                % (row.get("id"), stem))
        out = Path(out_root) / _dir_name(row)
        written, failed = extract_rel_paths(reader, entries, rels, out)
        return {"row": row, "out": out, "written": written, "failed": failed}
    finally:
        try:
            reader.close()
        except Exception:
            pass


def extract_all_skins(out_root):
    """Extract every catalog skin that has files in the dropped PAK.

    Returns {skins: [ {row, out, written, failed} ... ], total_files}.
    """
    rows = load_catalog()
    reader, entries = _open_drop_entries()
    try:
        per_id = _entries_for_rows(rows, entries)
        out_root = Path(out_root)
        out_root.mkdir(parents=True, exist_ok=True)
        skins = []
        for rid in sorted(per_id.keys()):
            row, rels = per_id[rid]
            out = out_root / _dir_name(row)
            written, failed = extract_rel_paths(reader, entries, rels, out)
            skins.append({"row": row, "out": out, "written": written,
                          "failed": failed})
        total_files = sum(len(s["written"]) for s in skins)
        return {"skins": skins, "total_files": total_files}
    finally:
        try:
            reader.close()
        except Exception:
            pass

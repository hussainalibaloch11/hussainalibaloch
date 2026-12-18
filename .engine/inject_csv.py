"""CSV mapping loader for INJECT Mode 3.

Two file forms are accepted::

    internal_pak_path,inject_filename
    FilePath

The two-column form is an explicit map. The shipped single-column form lists
pak-internal paths; the inject file is found in ``DROP/INJECT/`` by basename.
Column 1 is always an exact, case-sensitive pak-internal path with forward
slashes. Blank lines and lines starting with ``#`` are ignored. Only syntax and
duplicates are checked here. Pak paths and inject files are validated after
FILE MODE picks the rows, so one selected file is not buried under thousands
of irrelevant CSV rows.
"""
import csv
import ntpath
from dataclasses import dataclass, field
from pathlib import Path

from friendly_errors import friendly as friendly_error_text

HEADER = ("internal_pak_path", "inject_filename")
PATH_HEADER = ("FilePath",)


@dataclass(frozen=True)
class CsvRow:
    line: int
    internal_path: str
    filename: str


@dataclass
class CsvReport:
    rows: list = field(default_factory=list)
    malformed: list = field(default_factory=list)
    missing_paths: list = field(default_factory=list)
    missing_files: list = field(default_factory=list)
    duplicates: list = field(default_factory=list)

    def issues(self):
        """Human-readable reasons, in the order the parser found them."""
        out = []
        for line, reason in self.malformed:
            out.append("line {}: {}".format(line, reason))
        for line, path in self.missing_paths:
            out.append("line {}: internal path not found in PAK: {}".format(
                line, path))
        for line, name in self.missing_files:
            out.append("line {}: file not found in DROP/INJECT/: {}".format(
                line, name))
        for line, path in self.duplicates:
            out.append("line {}: duplicate internal path skipped: {}".format(
                line, path))
        return out

    def __bool__(self):
        return bool(self.rows)


def _valid_internal_path(value):
    text = str(value or "").strip()
    if not text or "\\" in text or text.startswith("/"):
        return False
    drive, tail = ntpath.splitdrive(text)
    if drive:
        return False
    parts = tail.split("/")
    return all(p and p not in (".", "..") for p in parts)


def _valid_filename(value):
    text = str(value or "").strip()
    if not text or "/" in text or "\\" in text:
        return False
    return text not in (".", "..")


def _header_mode(cells):
    if tuple(cells) == HEADER:
        return "mapping"
    if tuple(cells) == PATH_HEADER:
        return "paths"
    return None


def _header_error():
    return "header must be {} or {}".format(
        ",".join(HEADER), ",".join(PATH_HEADER))


def parse_mapping(csv_path, *, inject_dir=None, pak_paths=()):
    """Parse one CSV mapping file.

    ``inject_dir`` and ``pak_paths`` are accepted for caller compatibility but
    checked after FILE MODE selection, not while reading the full game CSV.
    Syntax and duplicate problems are collected in the returned report.
    """
    _ = inject_dir, pak_paths
    report = CsvReport()
    try:
        fh = open(Path(csv_path), "r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        report.malformed.append((0, friendly_error_text(exc)))
        return report
    seen = set()
    mode = None
    with fh:
        reader = csv.reader(fh)
        for line, row in enumerate(reader, 1):
            if not row or all(not str(cell).strip() for cell in row):
                continue
            if str(row[0]).lstrip().startswith("#"):
                continue
            cells = [str(cell).strip() for cell in row]
            if mode is None:
                mode = _header_mode(cells)
                if mode is None:
                    report.malformed.append((line, _header_error()))
                    return report
                continue
            expected = 2 if mode == "mapping" else 1
            if len(cells) != expected:
                report.malformed.append(
                    (line, "expected {} column{}, got {}".format(
                        expected, "" if expected == 1 else "s", len(cells))))
                continue
            path = cells[0]
            filename = cells[1] if mode == "mapping" else path.rsplit("/", 1)[-1]
            if not _valid_internal_path(path):
                report.malformed.append(
                    (line, "internal path must use forward slashes and no '..'"))
                continue
            if not _valid_filename(filename):
                report.malformed.append(
                    (line, "inject filename must be a basename"))
                continue
            if path in seen:
                report.duplicates.append((line, path))
                continue
            seen.add(path)
            report.rows.append(CsvRow(line=line, internal_path=path,
                                      filename=filename))
    if mode is None:
        report.malformed.append((0, "missing " + _header_error()))
    return report


__all__ = ["HEADER", "PATH_HEADER", "CsvRow", "CsvReport", "parse_mapping"]

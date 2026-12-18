"""HussainTool — SaveGames (PUBG Mobile / BGMI .sav) engine.

A PUBG/BGMI ``.sav`` is a real Unreal Engine ``GVAS`` file. The container is
plaintext: magic ``GVAS`` + engine header + a tagged property tree. There is
no cipher and nothing to "crack" — the job is to expose that tree as an
editable source, and to compile the edited source back into the exact same
binary the game reads.

Two operations, mirroring the LUA tool:

    Decrypt :  .sav / .gvas  ->  .json   (source — every property, editable)
    Encrypt :  .json         ->  .sav    (compile the source back to GVAS bytes)

``Decrypt`` then ``Encrypt`` with no edits is byte-for-byte identical to the
input, because ``gvas_engine`` round-trips the whole container (header,
property tree, trailer). Editing a number in the JSON and encrypting writes
that value back.

    PUT FILE IN: DROP/SAVEGAMES      (.sav/.gvas to decrypt, .json to encrypt)
    OUTPUT:      RESULT/SAVEGAMES/

Audit pass additions (all backwards compatible):
  * optional ``progress``/``log`` callbacks and ``wait`` flag on decrypt/encrypt;
  * bounded reads and SHA-256/count/path reports on every success;
  * ``.gvas`` recognised alongside ``.sav``;
  * ``run_all`` batch mode that keeps going after a bad file (continue option).
"""

import hashlib
import json
import os
import tempfile
import time

import gvas_engine
import hussain_logger
import paths
from theme_engine import glyph

# Do not import vip_ui at module load. vip_ui imports this module while the
# shell is still being built, so a top-level vip_ui import here creates a
# cycle where savegames.run is not defined yet and the shell's canonical
# menu patch silently fails. ProgressFrame is resolved lazily at draw time.
def _fmt_dur(seconds):
    try:
        minutes, sec = divmod(max(0, int(round(float(seconds)))), 60)
    except Exception:
        minutes, sec = 0, 0
    return "%02d:%02d" % (minutes, sec)


def _mark_outcome(vip, outcome):
    try:
        fn = getattr(vip, "_mark_outcome", None)
        if callable(fn):
            fn(outcome)
        else:
            vip._last_outcome = outcome
    except Exception:
        pass

SAV_EXT = ".sav"
GVAS_EXT = ".gvas"
SRC_EXT = ".json"
SAVE_EXTS = (SAV_EXT, GVAS_EXT)

# Refuse absurd files before allocating. Matches gvas_engine's own cap.
MAX_INPUT_BYTES = getattr(gvas_engine, "MAX_INPUT_BYTES", 512 * 1024 * 1024)


# ------------------------------------------------------------------- file io
def _list_files(folder, ext):
    folder = paths.Path(folder)
    xfolder = paths.extended_path(folder)
    if not xfolder.is_dir():
        return []
    # Filesystem calls use the extended namespace; returned paths stay logical
    # so display and reports never expose the \\?\ prefix.
    return sorted((folder / p.name for p in xfolder.iterdir()
                   if p.is_file() and p.suffix.lower() == ext),
                  key=lambda p: p.name.lower())


def _list_save_files(folder):
    """Both .sav and .gvas, sorted case-insensitively (new helper)."""
    folder = paths.Path(folder)
    xfolder = paths.extended_path(folder)
    if not xfolder.is_dir():
        return []
    return sorted((folder / p.name for p in xfolder.iterdir()
                   if p.is_file() and p.suffix.lower() in SAVE_EXTS),
                  key=lambda p: p.name.lower())


def _out_path(src, new_ext, unique=True):
    out_dir = paths.RESULT_SAVEGAMES
    paths.extended_path(out_dir).mkdir(parents=True, exist_ok=True)
    target = out_dir / (src.stem + new_ext)
    return paths.unique_path(target) if unique else target


def _atomic_write_bytes(path, data):
    """Write to a fresh sibling temp first, then replace the target atomically.

    A failed write must never leave a truncated file with a finished name;
    the next run's unique_path() would otherwise preserve the broken file.
    mkstemp() is used instead of a predictable ``name + .tmp`` path because
    a pre-existing symlink there would make the temp write land outside the
    tool tree. os.replace() then swaps the finished file into place without
    following a destination link.
    """
    path = paths.Path(path)
    xparent = paths.extended_path(path.parent)
    xtarget = paths.extended_path(path)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".",
                                    suffix=".tmp", dir=str(xparent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, xtarget)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _write_text(path, text):
    _atomic_write_bytes(path, text.encode("utf-8"))


def _read_bytes_capped(src):
    """Read a source file with a hard size cap; raises OSError on oversize."""
    xsrc = paths.extended_path(src)
    try:
        size = xsrc.stat().st_size
    except OSError:
        size = 0
    if size > MAX_INPUT_BYTES:
        raise OSError("file too large (%s)" % paths.human(size))
    with open(xsrc, "rb") as fh:
        data = fh.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise OSError("file too large")
    return data


def _sha(data):
    try:
        return hashlib.sha256(data).hexdigest()
    except Exception:
        return ""


def _sha_file(path):
    try:
        return gvas_engine.sha256_file(paths.extended_path(path))
    except Exception:
        return ""


def _report_line(label, value):
    return "%s: %s" % (label, value)


def _out_label(tgt):
    return paths.folder_label(paths.RESULT_SAVEGAMES) + "/" + tgt.name


def _frame_or_callback(vip, title, phase, progress):
    """Return (frame, emit) where emit(text) drives frame or custom callback."""
    frame = None
    if progress is None:
        try:
            from vip_ui import ProgressFrame as _PF
        except Exception:
            _PF = None
        if _PF is not None:
            try:
                frame = _PF(vip, title=title)
                frame.phase(phase)
            except Exception as exc:
                hussain_logger.log_exc("savegames.frame", exc)
                frame = None
    def emit(text, done=None, total=None):
        try:
            if progress is not None:
                progress(text, done, total)
            elif frame is not None:
                if done is not None and total is not None:
                    frame.step(done, total, cur=text)
                else:
                    frame.phase(text)
        except Exception as exc:
            hussain_logger.log_exc("savegames.progress", exc)
    return frame, emit


def _close_frame(frame, text):
    if frame is None:
        return
    try:
        frame.close(cur=text)
    except Exception as exc:
        hussain_logger.log_exc("savegames.frame.close", exc)


def _notify(log, message):
    if log is None:
        return
    try:
        log(message)
    except Exception as exc:
        hussain_logger.log_exc("savegames.log", exc)


# --------------------------------------------------------------- operations
def _paint_operation_box(vip, rows, title, role):
    theme = getattr(vip, "theme", None)
    paint = getattr(theme, "apply", lambda s, r="text": str(s))
    body = [paint(row, "text") if "\x1b[" not in row else row for row in rows]
    box = vip.box.draw_box(body, "light", title=title, color_role=role)
    try:
        vip._paint_frame(box, reset=True)
    except Exception:
        vip.write(box + "\n")


def _success(vip, title, file_name, result, elapsed, count=1, notes=()):
    name = str(title).strip().upper()
    headline = {
        "DECRYPTED": "✓ Decrypted (source ready)",
        "ENCRYPTED": "✓ Encrypted (.sav compiled)",
    }.get(name, "✓ %s" % str(title).title())
    rows = [headline, "File  : %s" % file_name, "Output: %s" % result]
    if name in ("DECRYPTED", "ENCRYPTED") and count == 1:
        rows.append("Files: %d" % int(count or 0))
    for note in (notes or ()):
        text = str(note).strip()
        if text:
            rows.append("WARN: " + text)
    vip.success_box(rows)
    try:
        vip._last_outcome = "WARN" if notes else "SUCCESS"
    except Exception:
        pass


def _error(vip, file_name, message, next_step=None):
    rows = ["✗ %s" % str(message), "File  : %s" % file_name]
    vip.error_box(rows, next_step=next_step)
    try:
        vip._last_outcome = "ERROR"
    except Exception:
        pass


def decrypt(vip, src, progress=None, log=None, wait=True, box=True):
    """.sav/.gvas -> editable .json source.

    Returns a report dict, or None on failure. ``progress(text, done, total)``
    and ``log(message)`` are optional. ``wait=False`` and ``box=False`` let a
    batch caller own the single result panel and its single continue.
    """
    t0 = time.monotonic()
    try:
        raw = _read_bytes_capped(src)
    except OSError:
        if box:
            _error(vip, src.name, "File could not be read.")
        if wait:
            vip.wait_enter()
        _notify(log, "decrypt failed: unreadable %s" % src.name)
        return None

    frame, emit = _frame_or_callback(vip, "Decrypting %s" % src.name,
                                     "parsing GVAS...", progress)
    try:
        gvas = gvas_engine.GvasFile.read(raw)
        emit("serializing JSON...")
        text = gvas_engine.dumps(gvas)
        props = list(gvas.iter_properties())
        report = {
            "operation": "decrypt", "input": str(src), "input_sha256": _sha(raw),
            "input_bytes": len(raw), "properties": len(props),
        }
    except gvas_engine.GvasError:
        _close_frame(frame, "Failed")
        if box:
            _error(vip, src.name, "Not a readable GVAS save.",
                   next_step="use a PUBG/BGMI .sav or .gvas file")
        if wait:
            vip.wait_enter()
        _notify(log, "decrypt failed: invalid GVAS %s" % src.name)
        return None
    except Exception as exc:
        hussain_logger.log_exc("savegames.decrypt", exc)
        _close_frame(frame, "Failed")
        if box:
            _error(vip, src.name, "Decrypt could not finish.")
        if wait:
            vip.wait_enter()
        _notify(log, "decrypt failed: %s" % src.name)
        return None

    tgt = _out_path(src, SRC_EXT)
    try:
        emit("writing source...")
        _write_text(tgt, text)
    except OSError:
        _close_frame(frame, "Failed")
        if box:
            _error(vip, tgt.name, "Source file could not be written.")
        if wait:
            vip.wait_enter()
        _notify(log, "decrypt failed: unwritable %s" % tgt.name)
        return None
    _close_frame(frame, "Decrypt done")

    elapsed = max(0.0, time.monotonic() - t0)
    report["output"] = str(tgt)
    report["output_sha256"] = _sha_file(tgt)
    report["output_bytes"] = len(text.encode("utf-8"))
    if box:
        _success(vip, "DECRYPTED", src.name, _out_label(tgt), elapsed, 1)
    if wait:
        vip.wait_enter()
    _notify(log, "decrypt ok: %s -> %s (%d properties, sha=%s)"
            % (src.name, tgt.name, len(props), report["output_sha256"]))
    return report


def encrypt(vip, src, progress=None, log=None, wait=True, box=True):
    """Editable .json source -> compiled .sav bytes.

    Same optional callbacks and return contract as :func:`decrypt`.
    """
    t0 = time.monotonic()
    try:
        text = _read_bytes_capped(src).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        if box:
            _error(vip, src.name, "Source file could not be read.")
        if wait:
            vip.wait_enter()
        _notify(log, "encrypt failed: unreadable %s" % src.name)
        return None

    frame, emit = _frame_or_callback(vip, "Encrypting %s" % src.name,
                                     "compiling GVAS...", progress)
    try:
        gvas = gvas_engine.loads(text)
        emit("building binary...")
        out = gvas.write()
        props = list(gvas.iter_properties())
    except (json.JSONDecodeError, gvas_engine.GvasError,
            KeyError, TypeError, ValueError):
        _close_frame(frame, "Failed")
        if box:
            _error(vip, src.name, "Source file is not valid.",
                   next_step="use a .json produced by Decrypt")
        if wait:
            vip.wait_enter()
        _notify(log, "encrypt failed: invalid source %s" % src.name)
        return None
    except Exception as exc:
        hussain_logger.log_exc("savegames.encrypt", exc)
        _close_frame(frame, "Failed")
        if box:
            _error(vip, src.name, "Encrypt could not finish.")
        if wait:
            vip.wait_enter()
        _notify(log, "encrypt failed: %s" % src.name)
        return None

    tgt = _out_path(src, SAV_EXT)
    try:
        emit("writing .sav...")
        _atomic_write_bytes(tgt, out)
    except OSError:
        _close_frame(frame, "Failed")
        if box:
            _error(vip, tgt.name, "Sav file could not be written.")
        if wait:
            vip.wait_enter()
        _notify(log, "encrypt failed: unwritable %s" % tgt.name)
        return None
    _close_frame(frame, "Encrypt done")

    elapsed = max(0.0, time.monotonic() - t0)
    sha = _sha(out)
    if box:
        _success(vip, "ENCRYPTED", src.name, _out_label(tgt), elapsed, 1)
    if wait:
        vip.wait_enter()
    report = {
        "operation": "encrypt", "input": str(src),
        "input_sha256": _sha(text.encode("utf-8")),
        "output": str(tgt), "output_sha256": sha, "output_bytes": len(out),
        "properties": len(props),
    }
    _notify(log, "encrypt ok: %s -> %s (%d properties, sha=%s)"
            % (src.name, tgt.name, len(props), sha))
    return report

# ------------------------------------------------------------------------ run
def _pick_file(vip, files, title, subtitle):
    """File picker. Returns the chosen Path or None (caller goes back)."""
    while True:
        vip.cls()
        # Name alone is ambiguous once Encrypt lists both Drop and Result, so
        # every row carries where the file came from.
        rows = []
        for i, p in enumerate(files, 1):
            try:
                detail = "%s   ·   %s" % (paths.human(paths.extended_path(p).stat().st_size),
                                           paths.folder_label(p.parent))
            except OSError:
                detail = "?   ·   %s (unreadable)" % paths.folder_label(p.parent)
            rows.append((str(i), p.name, [detail]))
        rows.append(("0", "← Back", []))
        render = getattr(vip, "premium_menu", None)
        if callable(render):
            text = render(rows, title=title, subtitle=subtitle,
                          category="SAVEGAMES")
        else:
            text = vip.box.draw_menu(rows, title=title, subtitle=subtitle)
        vip.write(text + "\n")
        got = vip.prompt_in(tuple(str(i) for i in range(1, len(files) + 1))
                            + ("0",), glyph("arrow") + " SELECT:",
                            main="SAVEGAMES CHOICE")
        if not got or got == "0":
            return None
        try:
            return files[int(got) - 1]
        except (ValueError, IndexError):
            continue


def _collect_encrypt_files():
    """Drop first, then Result sources; Drop wins on a name clash."""
    files = list(_list_files(paths.DROP_SAVEGAMES, SRC_EXT))
    have = {p.name.lower() for p in files}
    for p in _list_files(paths.RESULT_SAVEGAMES, SRC_EXT):
        if p.name.lower() not in have:
            files.append(p)
            have.add(p.name.lower())
    return files


def run_all(vip, encrypt_mode=False, progress=None, log=None,
            continue_on_error=True):
    """Batch helper: process every matching file, report totals (new helper).

    Returns a report dict with per-file results and counts. ``continue_on_error``
    controls whether a corrupt file aborts the batch or is skipped.
    """
    t0 = time.monotonic()
    folder = paths.DROP_SAVEGAMES
    paths.extended_path(folder).mkdir(parents=True, exist_ok=True)
    if encrypt_mode:
        files = _collect_encrypt_files()
    else:
        files = _list_save_files(folder)
    action = encrypt if encrypt_mode else decrypt
    results = []
    total = len(files)
    show_context = getattr(vip, "show_file_context", None)
    if callable(show_context):
        show_context(
            files[0].name if files else "-",
            [p.name for p in files[1:]],
            title="SAVEGAMES BATCH",
            mode="encrypt" if encrypt_mode else "decrypt",
            target=paths.folder_label(folder),
            output=paths.folder_label(paths.RESULT_SAVEGAMES),
            limit=12)
    for i, src in enumerate(files, 1):
        def emit(text, done=None, total=total, _i=i, _total=total):  # noqa: B023
            if progress is not None:
                try:
                    progress("[%d/%d] %s" % (_i, _total, text), done, total)
                except Exception as exc:
                    hussain_logger.log_exc("savegames.run_all.progress", exc)
        rep = action(vip, src, progress=emit, log=log,
                     wait=False, box=False)
        if rep is None:
            results.append({"input": str(src), "ok": False})
            if not continue_on_error:
                break
        else:
            rep["ok"] = True
            results.append(rep)
    # A fail-fast batch stops before the discovered end: report what was
    # actually attempted, and keep `discovered` for the full scan count.
    attempted = len(results) if not continue_on_error else total
    report = {
        "operation": "encrypt_all" if encrypt_mode else "decrypt_all",
        "attempted": attempted, "processed": len(results),
        "discovered": total,
        "succeeded": sum(1 for r in results if r.get("ok")),
        "failed": sum(1 for r in results if not r.get("ok")),
        "results": results,
    }
    failed = report["failed"]
    label = "Encrypt" if encrypt_mode else "Decrypt"
    output = paths.folder_label(paths.RESULT_SAVEGAMES)
    elapsed = max(0.0, time.monotonic() - t0)
    if not total:
        _error(vip, "-", "No %s files found." % label.lower(),
               next_step="place files in DROP/SAVEGAMES")
    elif failed == total:
        _error(vip, "%s batch" % label,
               "No %s file could be processed." % label.lower(),
               next_step="check DROP/SAVEGAMES and retry")
    elif failed:
        _success(vip, "%sED" % label.upper(), "%s batch" % label, output,
                 elapsed, report["succeeded"],
                 notes=["%d file(s) failed" % failed])
    else:
        _success(vip, "%sED" % label.upper(), "%s batch" % label, output,
                 elapsed, report["succeeded"])
    vip.wait_enter()
    _notify(log, "batch %s: %d/%d ok" % (report["operation"],
                                         report["succeeded"], total))
    return report


def run(vip):
    """SaveGames flow, dispatched from the main menu.

    Two options first (Encrypt / Decrypt, like the LUA tool), then the file
    picker for the chosen operation, then the work. A third option processes
    every discovered file in one pass (continue-on-error).
    """
    folder = paths.DROP_SAVEGAMES
    paths.extended_path(folder).mkdir(parents=True, exist_ok=True)

    while True:
        vip.cls()
        rows = [
            ("1", "Encrypt", ["compile a source .json back into a .sav",
                              "PUT IN: DROP/SAVEGAMES (.json)",
                              "OUTPUT: RESULT/SAVEGAMES/"]),
            ("2", "Decrypt", ["turn a .sav/.gvas into an editable .json source",
                              "PUT IN: DROP/SAVEGAMES (.sav/.gvas)",
                              "OUTPUT: RESULT/SAVEGAMES/"]),
            ("3", "Process all", ["batch: decrypt every .sav/.gvas",
                                  "skips bad files and keeps going",
                                  "OUTPUT: RESULT/SAVEGAMES/"]),
            ("0", "← Back", []),
        ]
        render = getattr(vip, "premium_menu", None)
        if callable(render):
            text = render(rows, title="SAVEGAMES TOOL",
                          subtitle="PICK AN OPERATION", category="SAVEGAMES")
        else:
            text = vip.box.draw_menu(rows, title="SAVEGAMES TOOL",
                                     subtitle="PICK AN OPERATION")
        vip.write(text + "\n")
        got = vip.prompt_in(("1", "2", "3", "0"), glyph("arrow") + " SELECT:",
                            main="SAVEGAMES CHOICE")
        if not got or got == "0":
            _mark_outcome(vip, "CANCEL")
            return

        if got == "3":
            run_all(vip, encrypt_mode=False)
            continue

        encrypt_mode = got == "1"
        label = "Encrypt" if encrypt_mode else "Decrypt"
        ext = SRC_EXT if encrypt_mode else SAV_EXT
        files = (_collect_encrypt_files() if encrypt_mode
                 else _list_save_files(folder))

        if not files:
            vip.cls()
            try:
                folder_has_entries = any(paths.extended_path(folder).iterdir())
            except OSError:
                folder_has_entries = True
            message = "No %s files found in %s/." % (
                ext, paths.folder_label(folder))
            next_step = None
            if not folder_has_entries:
                next_step = "drop a %s into %s/" % (
                    ".json source" if encrypt_mode else ".sav/.gvas",
                    paths.folder_label(folder))
            _error(vip, "-", message, next_step=next_step)
            vip.wait_enter()
            continue

        src = _pick_file(vip, files,
                         "SAVEGAMES TOOL",
                         "%s — PICK %s FILE" % (label.upper(), ext.upper()))
        if src is None:
            _mark_outcome(vip, "CANCEL")
            continue

        vip.cls()
        show_context = getattr(vip, "show_file_context", None)
        if callable(show_context):
            show_context(
                src.name, [p.name for p in files if p != src],
                title="SAVEGAMES FILE", mode=label,
                target=paths.folder_label(src.parent),
                output=paths.folder_label(paths.RESULT_SAVEGAMES),
                limit=12)
        action = (lambda v, _s=src: encrypt(v, _s)) if encrypt_mode \
            else (lambda v, _s=src: decrypt(v, _s))
        action(vip)

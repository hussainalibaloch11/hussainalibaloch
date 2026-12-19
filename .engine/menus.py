"""HussainTool V130 — menu handlers + canonical menu definitions.

Every real operation stays the ORIGINAL flow, run exactly as shipped:

    PAK  1 Unpack    -> hussain.pak_extract
         2 Inject    -> hussain.pak_inject
         3 Repack    -> hussain.pak_repack_folder
         4 Custom    -> hussain.pak_costom_pak
    LUA  1 Compile   -> hussain.lua_compile_one
         2 Decompile -> hussain.lua_decompile_one

Delegating (instead of re-implementing) is what guarantees Section G:
paths, prompt order, numbered displays, auto-replace, never-modify-original,
new-folder creation, example/help text, repack + costom logic and output
path behaviour are byte-identical to the shipped tool. The shell (vip_ui.py)
only adds the theme, the menu loops and the C/R/VIP utilities below.

This module is also the SINGLE SOURCE OF TRUTH for menu order + labels
(``MENU_SPECS``) and for the "one result box / one continue" contract
(``finish``). The delegated PAK/LUA operations already render their own
result panel and call ``hussain.pause()`` exactly once, so they are NOT wrapped
again here — doing so was the classic double-continue bug. Operations owned
by this module go through ``finish()``, which guarantees one box + one pause.

Public API kept backwards-compatible: all original handler names/signatures
are unchanged. New helpers are additive.

`hussain` is the module loaded by hussain_patch.py (compiled core + patched
overlay). Vip passes it in at construction time.
"""
from pathlib import Path

import paths
from theme_engine import glyph, THEMES


def mark_outcome(vip, outcome):
    """Record cancel/failure outcomes that do not raise their own result box."""
    try:
        fn = getattr(vip, "_mark_outcome", None)
        if callable(fn):
            fn(outcome)
        else:
            vip._last_outcome = outcome
    except Exception:
        pass


# ================================================================== menu specs
# Canonical order + labels. vip_ui.py may render from these instead of keeping
# its own copies; the tuples are (key, label, help_lines, target).
# ``target`` is a symbolic name resolved by ``dispatch()`` or by the shell.
CATEGORY_MAIN      = "MAIN"
CATEGORY_PAK       = "PAK"
CATEGORY_LUA       = "LUA"
CATEGORY_SAVEGAMES = "SAVEGAMES"
CATEGORY_THEMES    = "THEMES"
CATEGORY_CLEAN     = "CLEAN"
CATEGORY_SKINS     = "SKINS"

BACK_KEY = "0"

# Context shown on the top border of every menu prompt. The old shell printed
# a generic choice label on all of them, so PAK and LUA looked identical.
CHOICE_TITLES = {
    CATEGORY_MAIN: "Pick a Number",
    CATEGORY_PAK: "PAK TOOL CHOICE",
    CATEGORY_LUA: "LUA TOOL CHOICE",
    CATEGORY_SAVEGAMES: "SAVE GAMES CHOICE",
    CATEGORY_THEMES: "THEMES CHOICE",
    CATEGORY_CLEAN: "CLEAN CHOICE",
    CATEGORY_SKINS: "SKINS TOOL CHOICE",
}

MENU_SPECS = {
    CATEGORY_MAIN: [
        ("1", "📦 PAK TOOL (UNPACK, INJECT, REPACK, CUSTOMPAK)",
         ["INPUTS: DROP/PAK, DROP/INJECT, DROP/REPACK",
          "OUTPUTS: RESULT/EXTRACTED, RESULT/INJECTED",
          "         RESULT/REPACKED, RESULT/CUSTOMPAK"], "run_pak"),
        ("2", "📜 LUA TOOL (COMPILING, DECOMPILING)",
         ["INPUT: DROP/LUA", "OUTPUT: RESULT/LUA"], "run_lua"),
        ("3", "💾 SAVEGAMES (ENCRYPT, DECRYPT)",
         ["INPUT: DROP/SAVEGAMES", "OUTPUT: RESULT/SAVEGAMES"], "run_savegames"),
        ("4", "🎨 THEMES",
         ["ACTION: CHANGE THEME"], "run_themes"),
        ("5", "🧹 CLEAN",
         ["SCOPE: DROP/*, RESULT/*", "ACTION: CLEAR SELECTED FOLDER"], "run_clean"),
        ("6", "🧥 SKINS MAKER (LIST, EXTRACT)",
         ["INPUT: DROP/PAK/<skin>.pak",
          "OUTPUT: RESULT/SKINS/<ItemID>"], "run_skins"),
        ("0", "EXIT", ["ACTION: CLOSE TOOL"], "exit"),
    ],
    CATEGORY_PAK: [
        ("1", "📦 Unpack PAK",
         ["WORK: UNPACK THE SELECTED PAK"], "pak_unpack"),
        ("2", "📦 Inject File",
         ["WORK: INJECT A FILE INTO A PAK"], "pak_inject"),
        ("3", "📦 Repack PAK",
         ["WORK: CHOOSE PAK + REPACK DROP/REPACK FILES VIA CSV"], "pak_repack"),
        ("4", "📦 Custom Pak",
         ["WORK: BUILD A CUSTOM PAK"], "pak_custom"),
        ("0", "← Back", [], "back"),
    ],
    CATEGORY_LUA: [
        ("1", "📜 Compile",
         ["WORK: COMPILE LUA FILES"], "lua_compile"),
        ("2", "📜 Decompile",
         ["WORK: DECOMPILE LUA FILES"], "lua_decompile"),
        ("0", "← Back", [], "back"),
    ],
    CATEGORY_SAVEGAMES: [
        ("1", "🔒 Encrypt",
         ["WORK: ENCRYPT A SAVE GAME"], "savegames_encrypt"),
        ("2", "🔓 Decrypt",
         ["WORK: DECRYPT A SAVE GAME"], "savegames_decrypt"),
        ("0", "← Back", [], "back"),
    ],
    CATEGORY_THEMES: [
        (str(index), glyph(name) + " " + name, [], "theme_%d" % index)
        for index, name in enumerate(THEMES, 1)
    ] + [
        ("0", "← Back", [], "back"),
    ],
    CATEGORY_CLEAN: [
        ("1", "DROP",
         ["WORK: CLEAR ALL DROP FOLDERS"], "clear_all_drop"),
        ("2", "RESULT",
         ["WORK: CLEAR ALL RESULT FOLDERS"], "clear_result"),
        ("0", "← Back", [], "back"),
    ],
    CATEGORY_SKINS: [
        ("1", "🧥 List Skins",
         ["WORK: SEARCH ALL SKINS BY ID OR NAME",
          "EXAMPLE: 101004  |  M416  |  Glacier Set"], "skins_list"),
        ("2", "🎯 Extract Skin",
         ["WORK: EXTRACT ONE SKIN'S FILES FROM DROP/PAK",
          "INPUT: SKIN ID OR NAME  (e.g. 101004 / M416)",
          "OUTPUT: RESULT/SKINS/<ItemID>"], "skins_extract"),
        ("3", "📦 Extract All Skins",
         ["WORK: EXTRACT EVERY SKIN FOUND IN DROP/PAK",
          "OUTPUT: RESULT/SKINS/"], "skins_extract_all"),
        ("0", "← Back", [], "back"),
    ],
}

# CLEAN rows come from the canonical spec. Each option keeps its own WORK
# box; cached FILES/SIZE values are no longer rendered under the options.
CLEAN_BOUNDED_FILES = 4096
RESULT_PROCESSED = getattr(paths, "RESULT_PROCESSED", paths.RESULT_DIR / "PROCESSED")


def clean_menu_rows(vip):
    """Canonical CLEAN rows: name row + its WORK box, with no file counts."""
    return [(k, label, list(help_lines))
            for k, label, help_lines, _target in menu_entries(CATEGORY_CLEAN)]


def menu_entries(category):
    """Return a fresh list of (key, label, help_lines, target) for a menu.

    Always returns a NEW list so a caller mutating it cannot poison the
    canonical spec (no stale state between menu loops).
    """
    return [tuple(row) for row in MENU_SPECS.get(str(category).upper(), ())]


def menu_choices(category, include_back=True):
    """Valid input keys for a category, in canonical order."""
    out = [normalize_choice(row[0]) for row in menu_entries(category)
           if row[0] != BACK_KEY or include_back]
    return tuple(out)


def normalize_choice(raw):
    """Normalise one menu keystroke: strip, lower, drop a trailing dot.

    Returns "" for EOF/blank. Used by every loop that reads its own input so
    invalid input never becomes a stale value on the next pass.
    """
    if raw is None:
        return ""
    return str(raw).strip().lower().rstrip(".")


# ================================================================ navigation
BREADCRUMBS = {
    CATEGORY_MAIN: ("MAIN MENU",),
    CATEGORY_PAK: ("MAIN MENU", "PAK TOOL"),
    CATEGORY_LUA: ("MAIN MENU", "LUA TOOL"),
    CATEGORY_SAVEGAMES: ("MAIN MENU", "SAVEGAMES"),
    CATEGORY_THEMES: ("MAIN MENU", "THEMES"),
    CATEGORY_CLEAN: ("MAIN MENU", "CLEAN"),
    CATEGORY_SKINS: ("MAIN MENU", "SKINS MAKER"),
}

MENU_TITLES = {
    CATEGORY_MAIN: "MAIN MENU",
    CATEGORY_PAK: "PAK TOOL",
    CATEGORY_LUA: "LUA TOOL",
    CATEGORY_SAVEGAMES: "SAVEGAMES",
    CATEGORY_THEMES: "THEMES",
    CATEGORY_CLEAN: "CLEAN",
    CATEGORY_SKINS: "SKINS MAKER",
}


def breadcrumb(category):
    """Canonical category trail kept for logs. The UI does not render it."""
    return BREADCRUMBS.get(str(category).upper(), (CATEGORY_MAIN,))


def menu_title(category):
    cat = str(category).upper()
    if cat == CATEGORY_MAIN:
        return "HUSSAIN ALI %s" % paths.read_version().upper()
    return MENU_TITLES.get(cat, "MENU")


def menu_choice_title(category):
    """Top-border label for the choice prompt owned by a category."""
    return CHOICE_TITLES.get(str(category).upper(), "SELECT CHOICE")


def menu_view(category, extra_rows=()):
    """Render-ready view derived from the canonical spec: title, crumbs,
    (key, label, help_lines) rows, valid choices, and the back key.
    `extra_rows` is only for dynamic menus (THEMES) — it never mutates spec.
    """
    cat = str(category).upper()
    rows = [(k, label, list(help_lines))
            for k, label, help_lines, _target in menu_entries(cat)]
    if extra_rows:
        insert_at = len(rows) - 1 if rows and rows[-1][0] == BACK_KEY else len(rows)
        rows[insert_at:insert_at] = [
            (str(k), str(label), list(help_lines))
            for k, label, help_lines in extra_rows
        ]
    return menu_title(cat), breadcrumb(cat), rows, menu_choices(cat), BACK_KEY


# ================================================================== plumbing
def _hussain(vip):
    """Return the compiled core, or None after showing ONE error + continue.

    A missing/partial core is a broken install; never let it raise an
    AttributeError deeper in a handler (that produced a blank screen).
    """
    ik = getattr(vip, "hussain", None)
    if ik is None:
        finish(vip, [
            "✗ Hussain Ali core not loaded",
            "Run the tool through run.sh / hussain_patch.py.",
        ], ok=False)
        return None
    if not hasattr(ik, "pause"):
        # A stub without the compiled UI surface would crash every delegated
        # handler. Treat it exactly like a missing core.
        finish(vip, [
            "✗ Hussain Ali core is incomplete",
            "Reinstall the tool (compiled core is missing).",
        ], ok=False)
        return None
    return ik


def _call(vip, ik, method):
    """Call a compiled handler with a clean error box if it is missing.

    Delegated operations render their own result + pause; this helper never
    adds a second one.
    """
    fn = getattr(ik, method, None)
    if not callable(fn):
        finish(vip, [
            "✗ Operation unavailable",
            "Core is missing %s(). Reinstall the tool." % method,
        ], ok=False)
        return False
    try:
        fn()
    except Exception as exc:
        finish(vip, ["✗ Operation failed", str(exc)[:100]], ok=False)
    return True


def finish(vip, rows, ok=True, warn=False, pause=True):
    """ONE result box + ONE continue for every menus.py-owned operation.

    ``success_box``/``error_box``/``warn_box`` also set ``vip._last_outcome``
    which the main-menu "Last:" line reads. Callers must NOT add a second
    ``wait_enter()``/``pause()`` — that was the double-continue bug.
    """
    rows = [str(r) for r in rows]
    try:
        if warn:
            vip.warn_box(rows)
        elif ok:
            vip.success_box(rows)
        else:
            vip.error_box(rows)
    except Exception:
        # A shell without these primitives must still get a readable result,
        # never a blank screen or a raw traceback.
        try:
            vip.write("\n".join(rows) + "\n")
        except Exception:
            pass
        try:
            vip._last_outcome = "WARN" if warn else ("SUCCESS" if ok else "ERROR")
        except Exception:
            pass
    if pause:
        try:
            vip.wait_enter()
        except Exception:
            pass
    return ok and not warn


def finish_paged(vip, rows, title="RESULT", ok=True, warn=False,
                 page_lines=8, dump_name=None, pause=True):
    """One bounded, paged result panel + the same single continue as finish().
    Falls back to head/tail `finish()` when the shell has no pager so a long
    list can never spill outside a box."""
    rows = [str(r) for r in rows]
    pager = getattr(vip, "result_panel", None)
    if callable(pager):
        try:
            pager(rows, title=title, summary=[], ok=(ok and not warn),
                  page_lines=page_lines, dump_name=dump_name)
            if warn:
                try:
                    vip._last_outcome = "WARN"
                except Exception:
                    pass
            if pause:
                vip.wait_enter()
            return ok and not warn
        except Exception:
            pass
    head = rows[:3]
    if len(rows) > 6:
        head += ["... +%d more" % (len(rows) - 6)] + rows[-3:]
    else:
        head = rows
    return finish(vip, head, ok=ok, warn=warn, pause=pause)


def reset_runtime_state(vip=None):
    """Clear any per-loop state. menus.py is deliberately stateless, but the
    shell's remembered outcome must not leak into the next operation."""
    if vip is not None:
        try:
            vip._last_outcome = None
        except Exception:
            pass
        try:
            vip.hussain._EOF = False
        except Exception:
            pass


def _counts(targets, bounded=False):
    """Counts for a CLEAN action. Returns (total, rows, known).

    Confirm/result counts use a bounded scandir on a cold cache. The scan is
    capped, so a GB tree never blocks the UI; small folders keep their real
    count and bytes in the result box after purge invalidates the cache.
    """
    rows = []
    total = 0
    known = True
    for t in targets:
        n, b = paths.cached_count_dir(t)
        if n is None and bounded:
            qn, qb, exact = paths.count_dir_bounded(t, CLEAN_BOUNDED_FILES)
            if exact:
                n, b = qn, qb
                paths.remember_count(t, n, b)
            else:
                ln, lb = paths.last_count_dir(t)
                if ln is not None:
                    n, b = ln, lb
        if n is None:
            n, b = 0, 0
            known = False
        n = int(n)
        b = int(b or 0)
        total += n
        rows.append([paths.folder_label(t), n, b])
    return total, rows, known


# ================================================================== PAK
# Delegated: the patched/compiled handler renders its own result panel and
# calls hussain.pause() once. We intentionally add NO extra pause/box here.
def pak_unpack(vip):
    ik = _hussain(vip)
    if ik is not None:
        _call(vip, ik, "pak_extract")


def pak_inject(vip):
    ik = _hussain(vip)
    if ik is not None:
        _call(vip, ik, "pak_inject")


def pak_repack(vip):
    ik = _hussain(vip)
    if ik is not None:
        _call(vip, ik, "pak_repack_folder")


def pak_custom(vip):
    ik = _hussain(vip)
    if ik is not None:
        method = ("pak_custom_pak" if hasattr(ik, "pak_custom_pak")
                  else "pak_costom_pak")
        _call(vip, ik, method)


# ================================================================== LUA
def lua_compile(vip):
    ik = _hussain(vip)
    if ik is not None:
        _call(vip, ik, "lua_compile_one")


def lua_decompile(vip):
    ik = _hussain(vip)
    if ik is not None:
        _call(vip, ik, "lua_decompile_one")


# ================================================================== SKINS
def _prompt_text(vip, title, question):
    """Read one free-text answer using the same boxed prompt as the engine."""
    marker = glyph("arrow") + " SELECT:"
    try:
        render = getattr(vip, "path_prompt_box", None)
        writer = getattr(vip, "write_prompt_box", None)
        if callable(render) and callable(writer):
            box = render(marker, (), title=title, main=question)
            writer(box, marker, fallback=title)
            return str(vip._ask("") or "").strip()
    except Exception:
        pass
    try:
        return str(vip._ask("") or "").strip()
    except Exception:
        return ""


def _skin_line(row, skins):
    name = row.get("name") or "-"
    stem = skins.icon_stem(row.get("icon", "")) or "-"
    return "%s | %s | %s" % (row.get("id", "?"), name, stem)


def skins_list(vip):
    """List skins from the bundled catalog by ID or name."""
    try:
        import skins
    except Exception as exc:
        finish(vip, ["✗ Skins catalog unavailable", str(exc)[:100]], ok=False)
        return
    if not getattr(vip, "require_key", lambda: True)():
        return
    vip.cls()
    query = _prompt_text(vip, "SKINS LIST",
                         "Skin ID or Name  (e.g. 101004 / M416)  [blank = all]:")
    try:
        rows = skins.find_skins(query) if query else skins.load_catalog()
    except Exception as exc:
        finish(vip, ["✗ Could not read the skins catalog", str(exc)[:100]],
               ok=False)
        return
    if not rows:
        finish(vip, [
            "✗ No skin found",
            "  Query: %s" % (query or "(empty)"),
            "  Try an Item ID (e.g. 101004) or a name (e.g. M416)",
        ], ok=False)
        return
    lines = ["Found %d skin(s)%s"
             % (len(rows), (" for \"%s\"" % query) if query else ""),
             ""]
    lines.extend(_skin_line(r, skins) for r in rows)
    finish_paged(vip, lines, title="SKINS LIST", ok=True,
                 page_lines=10, dump_name="skins_list")


def skins_extract(vip):
    """Extract one skin (ID or name) from DROP/PAK into RESULT/SKINS/<ID>/."""
    try:
        import skins
    except Exception as exc:
        finish(vip, ["✗ Skins engine unavailable", str(exc)[:100]], ok=False)
        return
    if not getattr(vip, "require_key", lambda: True)():
        return
    vip.cls()
    query = _prompt_text(vip, "EXTRACT SKIN",
                         "Skin ID or Name  (e.g. 101004 / M416):")
    if not query:
        mark_outcome(vip, "CANCEL")
        return
    try:
        rows = skins.find_skins(query)
    except Exception as exc:
        finish(vip, ["✗ Could not search the skins catalog", str(exc)[:100]],
               ok=False)
        return
    if not rows:
        finish(vip, [
            "✗ No skin found",
            "  Query: %s" % query[:60],
            "  Use option 1 (List Skins) to find the exact ID/name.",
        ], ok=False)
        return
    if len(rows) > 1:
        exact = [r for r in rows
                 if (r.get("name") or "").strip().lower() == query.lower()]
        if len(exact) == 1:
            rows = exact
        else:
            hint = ["✗ Multiple skins match: %s (%d found)" % (query[:40], len(rows)),
                    "  Enter the exact Item ID or full name:"]
            for r in rows[:12]:
                hint.append("    " + _skin_line(r, skins))
            if len(rows) > 12:
                hint.append("    ... +%d more (use List Skins)" % (len(rows) - 12))
            finish(vip, hint, warn=True)
            return
    row = rows[0]
    try:
        res = skins.extract_skin(row, paths.RESULT_SKINS)
    except Exception as exc:
        msg = str(exc) or exc.__class__.__name__
        rows_out = [
            "✗ Skin was not extracted",
            "  Skin  : %s %s" % (row.get("id", "?"), row.get("name") or ""),
            "  Reason: %s" % msg[:100],
        ]
        if "no .pak" in msg or "DROP/PAK" in msg:
            rows_out.append("  Drop a .pak into DROP/PAK/ first.")
        finish(vip, rows_out, ok=False)
        return
    out_name = Path(str(res["out"])).name
    written = res.get("written") or []
    failed = res.get("failed") or []
    out_rows = [
        "✓ Skin extracted: %s %s" % (row.get("id", "?"),
                                     row.get("name") or ""),
        "  Files written : %d" % len(written),
        "  Output        : RESULT/SKINS/%s/" % out_name,
    ]
    for rel in written[:8]:
        out_rows.append("    " + rel[-70:])
    if len(written) > 8:
        out_rows.append("    ... +%d more file(s)" % (len(written) - 8))
    if failed:
        out_rows.append("  Failed        : %d file(s)" % len(failed))
        for rel, why in failed[:3]:
            out_rows.append("    %s (%s)" % (rel[-50:], why))
        finish(vip, out_rows, warn=True)
    else:
        finish(vip, out_rows, ok=True)


def skins_extract_all(vip):
    """Extract every catalog skin whose files exist in the dropped PAK."""
    try:
        import skins
    except Exception as exc:
        finish(vip, ["✗ Skins engine unavailable", str(exc)[:100]], ok=False)
        return
    if not getattr(vip, "require_key", lambda: True)():
        return
    vip.cls()
    try:
        vip.working_box([
            "Extracting all skins from DROP/PAK...",
            "  Output: RESULT/SKINS/",
        ])
    except Exception:
        pass
    try:
        res = skins.extract_all_skins(paths.RESULT_SKINS)
    except Exception as exc:
        msg = str(exc) or exc.__class__.__name__
        out = ["✗ Extract all failed", "  Reason: %s" % msg[:100]]
        if "no .pak" in msg or "DROP/PAK" in msg:
            out.append("  Drop a .pak into DROP/PAK/ first.")
        finish(vip, out, ok=False)
        return
    found = res.get("skins") or []
    total_files = res.get("total_files", 0)
    if not found:
        finish(vip, [
            "No skin files found in the dropped PAK",
            "  Output: RESULT/SKINS/ (nothing written)",
            "  The PAK may not contain skin icon assets.",
        ], warn=True)
        return
    out = [
        "✓ Extract all finished",
        "  Skins found   : %d" % len(found),
        "  Files written : %d" % total_files,
        "  Output        : RESULT/SKINS/",
    ]
    for item in found[:12]:
        r = item.get("row") or {}
        out.append("    %s | %s  (%d files)"
                   % (r.get("id", "?"), (r.get("name") or "-")[:28],
                      len(item.get("written") or [])))
    if len(found) > 12:
        out.append("    ... +%d more skin(s)" % (len(found) - 12))
    failed = sum(len(i.get("failed") or []) for i in found)
    if failed:
        out.append("  Failed        : %d file(s)" % failed)
        finish(vip, out, warn=True)
    else:
        finish(vip, out, ok=True)


# ============================================================ clear utils
def _clear(vip, targets, title, label):
    """Count -> confirm -> purge -> recount -> ONE batch result box -> continue.

    Cancel/EOF/back never leaves a blank screen: confirm_box() treats an empty
    answer as "no" and returns to the caller, which redisplays the menu.
    """
    targets = [Path(t) for t in targets]
    before, per_before, known_before = _counts(targets, bounded=True)
    if known_before and before == 0:
        finish(vip, [
            "✓ Nothing to clear",
            "  %s" % " + ".join(paths.folder_label(t) for t in targets),
        ], warn=True)
        return
    main = paths.folder_label(targets[0])
    if len(targets) > 1:
        main = paths.folder_label(targets[0].parent)
    confirm = getattr(vip, "confirm_context_box", None)
    if callable(confirm):
        # main already names the folder in the top border. A label that repeats
        # the same path is the second copy the CLEAN screen used to show.
        short_label = ("Delete all files here?"
                       if main.lower() in str(label).lower() else label)
        ok = confirm(main, paths.affected_files(targets), title=title,
                     label=short_label)
    else:
        ok = vip.confirm_box(title, label)
    if not ok:
        mark_outcome(vip, "CANCEL")
        return  # cancelled — no box, no pause, straight back to the menu
    # The confirmation prompt leaves the cursor on its marker row. A visible
    # WORKING box immediately after Y proves the purge started; a large tree
    # no longer looks frozen while scandir/rmtree do their bounded work.
    try:
        vip.working_box([
            "Removing files from:",
            "  %s" % " + ".join(paths.folder_label(t) for t in targets),
        ])
    except Exception:
        try:
            vip.info_box(["Working..."])
        except Exception:
            pass
    failures = []
    for t in targets:
        try:
            failures.extend(paths.purge(t))
        except Exception as exc:
            failures.append("%s (%s)" % (t, str(exc)[:48]))
    # CLEAR empties RESULT/EXTRACTED; put the canonical folders back so the
    # Lua destination exists after a wipe.
    if any(Path(t) == Path(paths.RESULT_EXTRACTED) for t in targets):
        try:
            paths.ensure_dirs()
        except Exception:
            pass
    after, per_after, known_after = _counts(targets, bounded=True)
    if not known_after:
        after = 0
    cleared = max(0, before - after)
    if known_before:
        before_bytes = sum(int(r[2]) for r in per_before)
        rows = ["✓ Cleared %d of %d file(s)  ·  %s"
                % (cleared, before, paths.human(before_bytes)),
                "  %s" % " + ".join(paths.folder_label(t) for t in targets)]
    else:
        rows = ["✓ Clear finished",
                "  %s" % " + ".join(paths.folder_label(t) for t in targets)]
    # Per-folder breakdown only uses counts we actually have. A fresh purge
    # invalidates the cache, so an immediate recount is expected to be pending.
    if len(targets) > 1 and known_before and known_after:
        for (name, n, _b), (_n2, n2, b2) in zip(per_before, per_after):
            rows.append("    %-24s %d left  ·  %s"
                        % (name, n2, paths.human(b2)))
    if failures:
        rows.append("✗ %d item(s) could not be removed" % len(failures))
        for f in failures[:6]:
            rows.append("    " + f[:96])
    elif known_after and after:
        rows.append("  %d file(s) could not be removed" % after)
    ok = not failures and (cleared > 0 if known_before else True)
    finish(vip, rows, ok=ok, warn=not ok)


def clear_drop_pak(vip):
    _clear(vip, [paths.DROP_PAK], "CLEAR DROP FOLDER",
           "Delete all files from DROP/PAK/?")


def clear_drop_lua(vip):
    _clear(vip, [paths.DROP_LUA], "CLEAR DROP FOLDER",
           "Delete all files from DROP/LUA/?")


def clear_drop_inject(vip):
    _clear(vip, [paths.DROP_INJ], "CLEAR DROP FOLDER",
           "Delete all files from DROP/INJECT/?")


def clear_drop_savegames(vip):
    _clear(vip, [paths.DROP_SAVEGAMES], "CLEAR DROP FOLDER",
           "Delete all files from DROP/SAVEGAMES/?")


def clear_result(vip):
    _clear(vip, [paths.RESULT_EXTRACTED, paths.RESULT_INJECTED,
                 paths.RESULT_LUA, RESULT_PROCESSED,
                 paths.RESULT_CUSTOMPAK, paths.RESULT_REPACKED,
                 paths.RESULT_SAVEGAMES, paths.RESULT_SKINS],
           "CLEAR RESULT FOLDER", "Delete everything from RESULT/?")


def clear_result_extracted(vip):
    _clear(vip, [paths.RESULT_EXTRACTED], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/EXTRACTED/?")


def clear_result_injected(vip):
    _clear(vip, [paths.RESULT_INJECTED], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/INJECTED/?")


def clear_result_lua(vip):
    _clear(vip, [paths.RESULT_LUA], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/LUA/?")


def clear_result_processed(vip):
    _clear(vip, [RESULT_PROCESSED], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/PROCESSED/?")


def clear_result_custompak(vip):
    _clear(vip, [paths.RESULT_CUSTOMPAK], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/CUSTOMPAK/?")


def clear_result_repacked(vip):
    _clear(vip, [paths.RESULT_REPACKED], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/REPACKED/?")


def clear_result_savegames(vip):
    _clear(vip, [paths.RESULT_SAVEGAMES], "CLEAR RESULT FOLDER",
           "Delete everything from RESULT/SAVEGAMES/?")


_DROP_TARGETS = (paths.DROP_PAK, paths.DROP_LUA, paths.DROP_INJ,
                 paths.DROP_REPACK, paths.DROP_SAVEGAMES)


def clear_all_drop(vip):
    _clear(vip, list(_DROP_TARGETS), "CLEAR ALL DROP FOLDERS",
           "Delete every file from all DROP folders?")


# ============================================================ CLEAN menu loop
def _draw_clean(vip):
    """Render the two CLEAN rows once. No cached file counts in the boxes."""
    rows = clean_menu_rows(vip)
    text_rows = ["%s  %s" % (k, label)
                 for k, label, _help, _target in menu_entries(CATEGORY_CLEAN)]
    try:
        vip.cls()
        render = getattr(vip, "premium_menu", None)
        if callable(render):
            text = render(rows, title=menu_title(CATEGORY_CLEAN),
                          subtitle="PICK A FOLDER", category=CATEGORY_CLEAN)
        else:
            text = vip.box.draw_menu(rows, title=menu_title(CATEGORY_CLEAN),
                                     subtitle="PICK A FOLDER")
        vip.write(text + "\n")
    except Exception:
        vip.write("CLEAN\n" + "\n".join(text_rows) + "\n")
    return text_rows, False


def run_clean(vip):
    """Self-contained CLEAN category. Renders from MENU_SPECS, validates input,
    supports 0/Esc/EOF back, and leaves no stale state between passes."""
    handlers = {
        "clear_all_drop": clear_all_drop,
        "clear_result": clear_result,
    }
    choices = menu_choices(CATEGORY_CLEAN)
    reset_runtime_state(vip)
    while True:
        _draw_clean(vip)
        try:
            got = normalize_choice(vip.prompt_in(
                choices, glyph("arrow") + " SELECT:",
                main=menu_choice_title(CATEGORY_CLEAN)))
        except Exception:
            mark_outcome(vip, "CANCEL")
            return
        if not got or got == BACK_KEY:
            mark_outcome(vip, "CANCEL")
            return
        target = next((t for k, _l, _h, t in menu_entries(CATEGORY_CLEAN)
                       if k == got), None)
        fn = handlers.get(target)
        if fn is None:
            try:
                vip.invalid_box(got)
            except Exception:
                pass
            continue
        fn(vip)


# ========================================================= SAVEGAMES / THEMES
def savegames_run(vip):
    """Delegate to the SAVEGAMES engine (savegames.run owns its result boxes)."""
    try:
        import savegames
        savegames.run(vip)
    except Exception as exc:
        finish(vip, ["✗ SAVEGAMES could not start", str(exc)[:80]], ok=False)


def themes_open(vip):
    """Open the shell theme switcher (it owns its own screen + continue)."""
    fn = getattr(vip, "run_themes", None)
    if callable(fn):
        fn()
        return
    try:
        from theme_engine import THEMES
        finish(vip, ["🎨 Themes: " + ", ".join(THEMES),
                     "Theme switcher is not available in this shell."], warn=True)
    except Exception:
        finish(vip, ["🎨 Theme switcher is not available in this shell."], warn=True)


def dispatch(vip, category, raw_choice):
    """Optional single-entry dispatcher for shells that want one route table.

    Returns one of "OK", "BACK", "INVALID", "EXIT". Handlers own their own
    result/continue; this function never adds one.
    """
    key = normalize_choice(raw_choice)
    choices = menu_choices(category)
    if not key:
        return "BACK"  # EOF / blank = graceful exit, no loop spinning
    if key not in choices:
        try:
            vip.invalid_box(key)
        except Exception:
            pass
        return "INVALID"
    target = next((t for k, _l, _h, t in menu_entries(category) if k == key), None)
    if target in (None, "back"):
        return "BACK"
    if target == "exit":
        return "EXIT"
    _LOCAL = {
        "pak_unpack": pak_unpack, "pak_inject": pak_inject,
        "pak_repack": pak_repack, "pak_custom": pak_custom,
        "lua_compile": lua_compile, "lua_decompile": lua_decompile,
        "clear_drop_pak": clear_drop_pak, "clear_drop_lua": clear_drop_lua,
        "clear_drop_inject": clear_drop_inject,
        "clear_drop_savegames": clear_drop_savegames,
        "clear_all_drop": clear_all_drop, "clear_result": clear_result,
        "clear_result_extracted": clear_result_extracted,
        "clear_result_injected": clear_result_injected,
        "clear_result_lua": clear_result_lua,
        "clear_result_processed": clear_result_processed,
        "clear_result_custompak": clear_result_custompak,
        "clear_result_repacked": clear_result_repacked,
        "clear_result_savegames": clear_result_savegames,
        "savegames_encrypt": savegames_run, "savegames_decrypt": savegames_run,
        "run_clean": run_clean,
        "skins_list": skins_list, "skins_extract": skins_extract,
        "skins_extract_all": skins_extract_all,
    }
    fn = _LOCAL.get(target)
    if fn is None:
        fn = getattr(vip, target, None)
    if callable(fn):
        fn(vip) if fn in _LOCAL.values() else fn()
        return "OK"
    finish(vip, ["✗ Action unavailable: %s" % target], ok=False)
    return "INVALID"

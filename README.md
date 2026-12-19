# HUSSAIN ALI — Premium Engine Tool (V7)

**HUSSAIN ALI** is a premium, terminal-based engine tool for PAK, LUA and SaveGames work, with a themed TUI and a persistent side status frame.

**Tool Key:** `BALOCH` *(case-sensitive)*

---

## Features

| # | Module | Work |
|---|--------|------|
| 1 | **PAK TOOL** | Unpack, Inject, Repack, Custom PAK |
| 2 | **LUA TOOL** | Compile, Decompile |
| 3 | **SAVEGAMES** | Encrypt, Decrypt (.sav / .gvas / .json) |
| 4 | **THEMES** | 10 built-in colour themes |
| 5 | **CLEAN** | Clear DROP / RESULT folders |
| 6 | **SKINS MAKER** | List all skins by ID/name, extract one skin or all skins from `DROP/PAK` |

- Premium block-letter hero banner and rounded menu cards
- Side status frame: session, workspace counts, last action, quick tips
- Responsive layout (side-by-side on wide terminals, stacked on narrow ones)
- Folder layout:
  - `DROP/` — input files (`PAK`, `INJECT`, `REPACK`, `LUA`, `SAVEGAMES`)
  - `RESULT/` — output files (`EXTRACTED`, `INJECTED`, `REPACKED`, `CUSTOMPAK`, `LUA`, `SAVEGAMES`, `SKINS`)
  - `.engine/` — runtime engine

---

## Installation

### Termux / Linux / macOS

```bash
git clone https://github.com/hussainalibaloch11/hussainalibaloch.git
cd hussainalibaloch
bash install.sh
```

The installer sets up the launcher command `hussain` in your PATH. It needs **CPython 3.14**; the installer checks for it and sets it up when missing.

### Run

```bash
hussain
```

Enter the key: `BALOCH`

You can also run without installing the command:

```bash
bash run.sh
```

> On Windows, `install.bat` and `run.bat` are available inside `.engine/`.

---

## Key

```
BALOCH
```

The key is case-sensitive.

---

## Skins Maker

1. Search all skins (by Item ID or name) from menu **6 → 1** — examples: `101004`, `M416`, `Glacier Set`.
2. Drop a `.pak` file into `DROP/PAK/`.
3. Use **6 → 2** to extract one skin by ID or name, or **6 → 3** to extract every skin found in the PAK.
4. Extracted files are written to `RESULT/SKINS/<ItemID>/`, keeping the PAK-internal folder layout.

The skin catalog (`dump_items.txt`) is bundled inside `.engine/data/`.

---

## Notes

- Use this tool only on files you own or are authorised to modify.
- Keep a backup of your original files before unpacking, injecting or repacking.
- Version: **V7**

# c2-to-bitwarden

Convert a **Synology C2 Password** export (CSV) into a **JSON file importable by Bitwarden / Vaultwarden**.

Synology is shutting down C2 Password and provides no migration tool, and Bitwarden has no
"C2 Password" importer. This script bridges the gap: it reads the CSV exported by C2,
reconstructs each entry type (login, payment card, identity, secure note, email account,
autofill custom fields) and produces a clean `bitwarden.json`.

> ⚠️ **Tested against a single real export (~520 entries).** Your data may contain types or
> fields I never came across. **Run `--inspect` first** (see below): any unrecognized type is
> kept losslessly in a `C2: ...` custom field and reported at the end of the run — but check anyway.

## Security — read this

The exported CSV and the generated `bitwarden.json` contain **all your passwords in clear text**.

- Everything runs **locally**: the script makes no network connection.
- **Delete** the CSV and the JSON once the import is verified (`shred -u file`).
- **Never commit** these files — the provided `.gitignore` already excludes them.

## Requirements

Python 3 (standard library only, nothing to install).

## Usage

1. **Export from C2 Password**: web UI → profile icon (top right) → *Export* → *Download*.
   You get a `C2Password_Export_YYYYMMDD.csv`.

2. **Inspect first** (no secret value is printed, only the structure):
   ```bash
   python3 c2_to_bitwarden.py export.csv --inspect
   ```
   Look at the `Type (1er niveau)` line: if a type is unfamiliar, confirm it is handled.

3. **Convert**:
   ```bash
   python3 c2_to_bitwarden.py export.csv          # -> bitwarden.json
   python3 c2_to_bitwarden.py export.csv -o vault.json
   ```

4. **Import** into Bitwarden / Vaultwarden: *Tools → Import data →
   format **"Bitwarden (json)"*** → select the file.

## The "memory access out of bounds" error

If the import (web vault **or** CLI) crashes with `memory access out of bounds`, that is a crash
of the Bitwarden client's encryption module (WebAssembly). Two causes seen in practice:

- **A malformed field**: an object where Bitwarden expects a string (e.g. an identity's address).
  The client crashes instead of reporting a clean error. → This script now guarantees that **no
  object** ever lands in a typed field; if you still hit this crash, isolate the offending entry
  (see *Diagnostics*).
- **A web import that is too large**: the **web** vault chokes on big imports. The Bitwarden
  **CLI** has no such limit:
  ```bash
  bw config server https://your-vaultwarden
  export BW_SESSION=$(bw login YOUR_EMAIL --raw)
  bw import bitwardenjson bitwarden.json
  ```
  Or split it: `python3 c2_to_bitwarden.py export.csv --split 100`.

## What gets converted

| C2 type | → Bitwarden |
|---|---|
| Login + autofill (`Custom`) | Login (type 1) + custom fields |
| Payment card (`Card_*`) | Card (type 3), PIN as a custom field |
| Contact / identity (`Contact_*`) | Identity (type 4), address split into fields |
| Secure note (`Secure_Note`) | Secure note (type 2) |
| Email account (`Email_*`) | Login (type 1) |
| Tag | Folder |
| **Any unrecognized type/field** | **`C2: ...` custom field + warning** |

## Options

| Option | Effect |
|---|---|
| `--inspect` | Print the structure (types, counts) — no secret value |
| `--sizes` | List the largest entries |
| `--lint` | Look for characters likely to break the import |
| `--split N` | Write files of N entries each (works around large web imports) |
| `--skip-autofill` | Drop captured autofill fields (the noise) |
| `--anonymize` | Write a scrubbed copy of the CSV (real structure, fake values), shareable |

## Diagnostics (isolate an entry that crashes the import)

If a batch refuses to import:

```bash
python3 c2_to_bitwarden.py export.csv --split 25     # split
python3 explode.py bitwarden_007.json                # explode a batch into one file per entry
python3 probe.py bitwarden_007_item05.json           # analyze one entry WITHOUT printing values
```
`probe.py` shows, per field, length and exotic characters, and reveals a nested object where a
string is expected.

## Known limitations

- Validated against **one** C2 export (~520 entries, FR locale).
- The TOTP field is passed through but **was not tested** with real 2FA data.
- Bank accounts (a distinct C2 type) are not mapped to a dedicated Bitwarden type: their fields
  are kept in `C2: ...` custom fields (lossless, but to reorganize by hand).
- An address's `Location` is mapped to `country` (a guess).

## License

MIT — see [LICENSE](LICENSE).

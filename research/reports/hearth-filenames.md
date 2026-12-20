# Filename and locale compatibility journal

## Before changes

On 20 December 2026, starting from `b60da67`, I extended the I39 watch
setup finding to the document pipeline. The prior change at `34075d4`
is present. All inputs below are synthetic ordinary documents inside
fresh private temporary homes. No host profile, service, real scan job,
network or automatic response participates.

### F1. Valid desktop directory settings fail with an ASCII filesystem codec

A mode-0600 UTF-8 `.config/user-dirs.dirs` named `$HOME/Téléchargements`
and `$HOME/文書`. Each directory held one inert text file. CPython 3.10.12
used the byte names supplied by the fixture. The UTF-8 control runs
found one document on each route. The explicit ASCII run raised
`UnicodeEncodeError` three times before completing the corresponding
lookup. The first setup attempt inherited a group-writable configuration
mode. Strict checks correctly rejected it, so I corrected the fixture and
repeated all cases before recording results.

| Locale | Filesystem codec | Quick scan root walk | Strict Downloads lookup and walk | Strict Documents lookup and walk |
| --- | --- | --- | --- | --- |
| C.utf8 | UTF-8 | 1 | 1 | 1 |
| de_DE.utf8 | UTF-8 | 1 | 1 | 1 |
| ja_JP.utf8 | UTF-8 | 1 | 1 | 1 |
| C | ASCII | Exception | Exception | Exception |

These runs set `PYTHONUTF8=0` and `PYTHONCOERCECLOCALE=0`. The last
row explicitly requests older-locale behavior. Normal Python UTF-8
mode can mask the issue. The failure occurs because `scanner._user_dirs`
parses the UTF-8 settings and returns Unicode components even if the
filesystem codec represents those same bytes through surrogate escapes.
In the strict Downloads path, the length check itself attempts to encode
the incompatible string. Elsewhere it fails while opening a component.

**Acceptance.** Keep validation of the entire UTF-8 settings file and
all existing strict location, ownership and mode checks. Use the original
settings bytes for the path component and the filesystem representation
of the home. Both absolute and home-relative settings must locate the
same existing byte names as directory enumeration. Strict checks must
still reject an invalid settings file. Require every expected test file
to be enumerated exactly once per root without errors.

### Additional matrix planned before correction

Use a bounded set of ordinary names with accented, decomposed, CJK,
Arabic, Cyrillic, emoji and older non-UTF-8 bytes, including nested
directories. Use harmless text and tiny document archives. Include
explicit ASCII, C with Python UTF-8 mode, and available UTF-8 locales.
Use the scanner's actual reader and static inspection paths with a
recording signature stub. Check archive handling, learning features,
authenticated checkpoint reload, ordinary document tracking and a
synthetic local history. Use fabricated review records to check event
byte identity and private report export separately from clean verdicts.
Require no names in the default external review views, exported report
or instructions, or learning checkpoint. Local history and explicitly
requested local details intentionally contain identifying information.
No threshold, signature, authority or notification change is proposed.

### F1 reproduction in the broader matrix

CPython 3.10.12 ran with locale coercion off in C with UTF-8 mode disabled
and enabled, and in C.utf8, de_DE, fr_FR, ja_JP, ar_EG, ru_RU, zh_CN and
en_IN UTF-8 locales with that mode disabled. Every run used a fresh home.
It contained 23 text files, one ZIP and one PAX tar containing only text.
The explicit ASCII run missed all 25 configured location hints. The direct
paths still enumerated and scanned correctly. All nine UTF-8 configurations
resolved both configured roots and all 25 hints. These are repeated
compatibility checks of a single corpus. There are no independent device
or user observations.

### F2. Restarting in another filesystem encoding fabricates changes

Using `behavior.Startup` with just a temporary document directory and an
inert submission callback, I scanned seven unchanged text files through
UTF-8 → ASCII → UTF-8 and the reverse sequence. One name was plain ASCII,
five were valid UTF-8 (including separate composed and decomposed accents)
and one had a Latin-1 byte. The fresh baselines contained seven entries.
Every switch reported ten changes. Going into ASCII, five attempts to log
the old names raised `UnicodeEncodeError`. A recording callback caught
each error to finish counting. A direct emitter could stop on the first.
Repeating the ASCII to UTF-8 switch with an accented UTF-8 home path
generated fourteen changes, affecting every document.

The same filesystem bytes appear as Unicode text or as escaped bytes
depending on Python's filesystem codec. JSON faithfully records either
representation. Comparing those strings directly makes the same name
appear to be both removed and added.

**Acceptance.** Keep the existing JSON format and comparisons for same-locale
snapshots. Read ASCII and UTF-8 snapshot names into the current filesystem
representation without folding distinct byte names. Cover linked target
text in stored snapshots without following links. Preserve all ordinary
edit, addition and removal notifications and their decision identities.
Require no false changes on either locale switch and a genuine change
afterward. Keep malformed or ambiguous input visible. Existing snapshots
do not record their originating codec. Do not guess a conversion for
other filesystem codecs.

## Corrections and verification

The focused [regressions](../../HearthAV/test_filename_portability.py)
first failed in three subcases at `915cbc2`. One was the ASCII directory
walk and two were opposite restart directions.

* **F1, `a88a341`.** After validating the settings as UTF-8, the parser
  converts the configured path bytes to the filesystem representation
  before expanding the home. It requires an exact byte round trip.
  Home-relative and absolute roots now locate the expected files. A
  writable config and malformed UTF-8 still fail strict validation.
* **F2, `913a824`.** Restore path keys and stored link-target text in
  the current ASCII or UTF-8 representation on startup. Earlier JSON
  remains byte-identical when the files stay unchanged. Both three-step
  sequences gave zero spurious changes, zero logging errors and a valid
  ledger. The accented-home tests observed exactly the expected edit,
  removal and addition, including the expected decision context. Distinct
  byte spellings of accented text remain separate. Ambiguous aliases
  for the same bytes raise a visible error instead of merging. A
  contradictory hand-edited snapshot can therefore require repair.
  There is no new checkpoint format, rule or approval migration.

### Ten-configuration matrix after correction

Each run used a fresh private home. The same 23 text documents included
composed and decomposed accents, RTL scripts, Greek, Japanese, Chinese,
Devanagari, emoji, spaces, tabs, newlines, a long basename and byte names
encoded in Latin-1, Shift JIS and Windows-1251. Some were below a nested
Latin-1 folder. ZIP and PAX tar each held three tiny ordinary text members.
The two configured scan roots used French and Arabic names. The separate
Documents location used Japanese characters. These are filename bytes
on one Linux host. No legacy national locale other than the ASCII mode
was installed or tested as the Python filesystem codec.

| Check | Result across ten configurations |
| --- | --- |
| Direct and configured-root enumeration | 250/250 files each, no extra files or errors |
| Strict Downloads and Documents resolution | 20/20 correct |
| Downloads and Desktop location hints | 250/250 correct |
| Pinned scan with an independent stub reading the complete file descriptor | 250/250 stable, no findings or incomplete inspections |
| Direct HearthProbe and offline static inspection | 250/250 each with no warnings or gaps |
| SHA-256 readback | 250/250 matched the generated bytes |
| Adaptive observation | 250/250 reached the observer, identical text features across spellings |
| Authenticated checkpoint reload | 10/10 restored the same sample count, 18 per run under the existing group limits |
| Document trackers | Both retained all 24 recognized files per run. The tar suffix is outside the document set |
| Private local history | 250 exact byte identities and 250 distinct per-run subject references in total |
| Export | 30 report and instruction pairs, 60 owner-only files with no fixture name marker |

The privacy check placed a shared distinctive ASCII marker on every
synthetic basename, including member names. It was present in intentionally
requested local details and absent from default event lists, default
single-event views, the learning checkpoint, HearthProbe verdicts and
both exported texts. Each home received a triage export and two focused
exports. These reports used fabricated review entries after the clean
scan. Report health was stubbed unavailable and the local guard anchor
was mocked. This checks these outputs for that marker, without claiming
anonymity of all possible data or of the private local event database.

### Cost of restart conversion

A separate in-memory check compared JSON decoding to decoding plus
normalization over 12 rotating rounds on CPython 3.10.12. Measured once
at startup, 64 ASCII entries took median process CPU 0.037 → 0.057 ms
and 256 entries with one in ten multilingual names took 0.151 → 0.247 ms.
At the 10,000-entry cap, all multilingual, it took 10.63 → 21.57 ms.
Peak allocations recorded separately with tracemalloc rose from 4.83
to 6.41 MiB in the cap case. A scratch alternative reused unchanged
Unicode strings. Its 256-entry times were essentially identical and it
saved about 4 KiB in that fixture. Keep the simpler correction. These are
local load costs without disk I/O or directory traversal.

### Limits and focused reproduction

The scanner used its real file reader, static parser and learning APIs,
with a descriptor-reading stub replacing signature services. No live
monitor, signature database, desktop session or security action ran.
A separate direct CLI check found that explicitly forcing both ASCII
filesystem and ASCII stdout in a non-isolated Python process fails on
the fixed loading ellipsis before any file access. In an isolated
`-I` interpreter matching the launcher here, the C locale chose UTF-8
and the one-file fixture completed with exit zero. This CLI distinction
was reported to integration. No command-line or UI files were changed.

Run the committed regressions and four related mocked folder checks
from the checkout root. The larger ten-configuration matrix was a
separate temporary diagnostic. The focused tests retain the two codec
boundaries, genuine change checks and configuration validation.

```sh
cd HearthAV
scratch=$(mktemp -d)
HOME="$scratch" python3 -BS -W error::ResourceWarning -m unittest \
  test_filename_portability \
  test_downloads_mount.DownloadsMount.test_custom_folder_flags_and_bind_mount_id \
  test_downloads_mount.DownloadsMount.test_config_on_unverified_mount_never_falls_back_to_default \
  test_downloads_mount.DownloadsMount.test_config_changed_during_observation_is_unknown \
  test_downloads_mount.DownloadsMount.test_renamed_during_observation_is_unknown
```

All six tests passed at `913a824`.

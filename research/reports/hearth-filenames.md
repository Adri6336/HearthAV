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

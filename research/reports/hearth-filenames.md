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

# SPDX-License-Identifier: GPL-2.0-only
"""Bounded data transforms and binary checks. Never load the file as code."""
import base64
import binascii
import os
import re
import struct

OBSCURED = "High-risk script indicators recovered after joining or unescaping text"
EMBEDDED = "Encoded script text contains high-risk behavior indicators"
LAYER_STORES = "Embedded content references a private credential store and outbound transfer"
RECURSIVE_WRITE = "Combines recursive file search, encryption and file rewriting"
LAYER_CHANGES = "Embedded content combines recursive file search, encryption and deletion"
LAYER_PARTIAL = "Embedded content review reached a layer or byte limit or could not read a layer"
REMOTE_CODE = "Script combines a remote data source with dynamic execution"
SECRET_BUNDLE = "Script combines credential store references with collection and archiving"
ARCHIVE_STORES = "ZIP lists several types of private credential files. Check that this collection is expected."
FAST_ONLY = "Only the quick rules ran. File verdict unknown until a full signature scan."
ARCHIVE_PARTIAL = "Could not finish reading ZIP directory metadata for the private-store check."
IDENTITY_UNAVAILABLE = "Could not verify the file at this location. Rescan required."
EXTRA_UNAVAILABLE = "Could not read the additional file sample. Rescan required."
SECRET_STORES = "Binary references multiple credential families and network transfer functions"
WX_LOADER = "ELF has a writable executable segment and unusual runtime loading indicators"
OVERSIZE = "File exceeds 256 MiB. Only eight static content windows were inspected."
SCRIPT_GAP = "Script exceeds 4 MiB. Static rules inspected eight spaced windows including both ends."
BINARY_GAP = "Binary exceeds 8 MiB. Static rules inspected eight spaced windows including both ends."
DOWNLOAD_SCRIPT = "Interpreter arguments refer to a script in Downloads"
LAUNCH_TCP = "Previously flagged launch now has a non-loopback TCP connection"
STDIO_TCP = "Interpreter standard input and output share a non-loopback TCP connection"
ORIGIN_TCP = "Unusual executable origin or mapping with a non-loopback TCP connection"
CREDENTIAL_TCP = "Interpreter, transfer utility or unusual executable has a credential file and non-loopback TCP connection"
CREDENTIAL_CLIENT = "Transfer utility arguments refer to a private credential file and upload options"
EXTENSION_RUSH = "Several documents rapidly gained the same new extension. Check for unexpected encryption."
DESTRUCTIVE_RUSH = "Multiple document types rapidly removed or moved. Check for unexpected bulk changes."
SIGNALS = {
    OBSCURED: "script.obscured",
    EMBEDDED: "script.embedded",
    LAYER_STORES: "embedded.credential_transfer",
    RECURSIVE_WRITE: "script.recursive_rewrite",
    LAYER_CHANGES: "embedded.recursive_encryption",
    LAYER_PARTIAL: "coverage.embedded",
    REMOTE_CODE: "script.remote_code",
    SECRET_BUNDLE: "script.credential_archive",
    ARCHIVE_STORES: "archive.private_stores",
    FAST_ONLY: "coverage.quick_only",
    ARCHIVE_PARTIAL: "coverage.archive_directory",
    SECRET_STORES: "file.secret_stores",
    WX_LOADER: "file.executable_segments",
    OVERSIZE: "coverage.size",
    "File digest unavailable. Rescan required.": "coverage.digest",
    IDENTITY_UNAVAILABLE: "coverage.identity",
    EXTRA_UNAVAILABLE: "coverage.deep_review",
    SCRIPT_GAP: "coverage.script_sampling",
    BINARY_GAP: "coverage.binary_sampling",
    ORIGIN_TCP: "process.remote_origin",
    DOWNLOAD_SCRIPT: "process.download_script",
    LAUNCH_TCP: "process.remote_launch",
    STDIO_TCP: "process.remote_stdio",
    CREDENTIAL_TCP: "process.remote_credentials",
    CREDENTIAL_CLIENT: "process.credential_client",
    EXTENSION_RUSH: "activity.extension_rush",
    DESTRUCTIVE_RUSH: "activity.destructive_rush",
}

# These are textual projections, not a parser or a claim about program semantics.
# Limits on substitutions also bound re.sub's temporary list of pieces.
_ESCAPE = re.compile(rb"(?:\\[xX]|\\[uU]00|%)([a-fA-F0-9]{2})")
_JOIN = re.compile(rb"""['"\x60][ \t]{0,24}(?:[+&.][ \t]{0,24})?['"\x60]""")
_INVISIBLE = re.compile(rb"\xe2(?:\x80[\x8b-\x8f\xaa-\xae]|\x81[\xa0\xa6-\xa9])|\xef\xbb\xbf")
# An initial run-length check and non-overlapping greedy tail avoid retrying
# the same long run from every starting byte. Both transforms shrink their input.
_TOKEN = re.compile(rb"(?<![a-zA-Z0-9+/_-])[a-zA-Z0-9+/_-]{24,}={0,2}")
_PRINTABLE = bytes(range(32, 127)) + b"\n\t\r"
MAX_TOKEN = 65536
MAX_TOKENS = 12
MAX_ATTEMPTS = 512
MAX_ENCODED = 1024 * 1024
MAX_DECODED = 131072
MAX_LAYERS = 3


def unescape(m):
    n = int(m.group(1), 16)
    return bytes([n]) if 32 <= n <= 126 or n in (9, 10, 13) else m.group(0)


def normalized(data):
    """Project common byte escapes, continuations, hidden marks and literal joins."""
    if b"\xe2" in data or b"\xef\xbb\xbf" in data:
        data = _INVISIBLE.sub(b"", data, 8192)
    if b"\\" in data or b"%" in data:
        data = data.replace(b"\\\r\n", b"").replace(b"\\\n", b"")
        data = _ESCAPE.sub(unescape, data, 8192)
    if any(c in data for c in (b"+", b"&", b"''", b'""', b"' ", b'" ', b"'.", b'".')):
        data = _JOIN.sub(b"", data, 8192)
    return data


def literals(data):
    """Breadth-first, with one global work budget across all branches and depths."""
    tried = accepted = encoded = total = 0
    pending = [(data, 1)]
    for content, depth in pending:
        for candidate in _TOKEN.finditer(content):
            length = candidate.end() - candidate.start()
            if length > MAX_TOKEN:
                continue
            if accepted >= MAX_TOKENS or tried >= MAX_ATTEMPTS or encoded + length > MAX_ENCODED:
                return
            tried += 1
            encoded += length
            token = candidate.group()
            hex_text = length % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", token)
            bound = length // 2 if hex_text else len(token.rstrip(b"=")) * 3 // 4
            if total + bound > MAX_DECODED:
                continue
            try:
                if hex_text:
                    decoded = binascii.unhexlify(token)
                else:
                    decoded = base64.b64decode(token + b"=" * (-length % 4), altchars=b"-_", validate=True)
            except (binascii.Error, ValueError):
                continue
            if decoded and len(decoded.translate(None, _PRINTABLE)) * 5 < len(decoded):
                accepted += 1
                total += len(decoded)
                projected = normalized(decoded)
                yield projected
                if depth < MAX_LAYERS:
                    pending.append((projected, depth + 1))


def wx_segment(prefix):
    """Check the program table only inside the first contiguous 512 KiB."""
    if (len(prefix) < 64 or not prefix.startswith(b"\x7fELF")
            or prefix[4] not in (1, 2) or prefix[5] not in (1, 2) or prefix[6] != 1):
        return False
    endian = "<" if prefix[5] == 1 else ">"
    wide = prefix[4] == 2
    offset, = struct.unpack_from(endian + ("Q" if wide else "I"), prefix, 32 if wide else 28)
    width, count = struct.unpack_from(endian + "HH", prefix, 54 if wide else 42)
    if (width != (56 if wide else 32) or offset < (64 if wide else 52)
            or count > 256 or offset + width * count > min(len(prefix), 524288)):
        return False
    for pos in range(offset, offset + width * count, width):
        kind, = struct.unpack_from(endian + "I", prefix, pos)
        flags, = struct.unpack_from(endian + "I", prefix, pos + (4 if wide else 24))
        if kind == 1 and flags & 3 == 3:  # PT_LOAD with both PF_W and PF_X
            return True
    return False


STORES = (
    (b"login data", b"cookies.sqlite", b"logins.json", b"key4.db", b"local state\x00"),
    (b".ssh/id_", b".gnupg/private-keys", b"wallet.dat"),
    (b".aws/credentials", b".kube/config", b".config/gcloud/", b".azure/accesstokens"),
    (b".npmrc", b".pypirc", b".docker/config.json", b".git-credentials", b".netrc"),
)


def multiple_stores(content):
    found = 0
    for family in STORES:
        if any(name in content for name in family):
            found += 1
            if found >= 2:
                return True
    return False


# A narrow, read-only subset of PKWARE APPNOTE 4.3. No zipfile import on the
# scan path, decompression, filesystem lookup of member names or extraction.
_ZIP_END = struct.Struct("<4s4H2IH")
_ZIP_CENTRAL = struct.Struct("<4s6H3I5H2I")
_ZIP_LOCAL = struct.Struct("<4s5H3I2H")
_ZIP_ENTRIES = 32
_ZIP_DIRECTORY = 65536
_ZIP_NAME = 1024
_KEYS = {b"id_ed25519", b"id_ed25519_sk", b"id_ecdsa", b"id_ecdsa_sk", b"id_rsa"}


def _private_collection(files):
    """Count a family once. Extra copies cannot outweigh unrelated files."""
    names = set()
    profiles = {}
    for path, size in files:
        if not size:
            continue
        parent, _, name = path.rpartition(b"/")
        folder = parent.rpartition(b"/")[2]
        if folder == b".ssh" and name in _KEYS:
            names.add("ssh")
        elif folder == b".aws" and name == b"credentials":
            names.add("cloud")
        elif name == b".git-credentials" or (b"/" + path).endswith(b"/.config/git/credentials"):
            names.add("git")
        elif name == b".pypirc":
            names.add("publishing")
        elif name in (b"key4.db", b"logins.json"):
            profiles.setdefault(parent, set()).add(name)
    paired = any(len(pair) == 2 for pair in profiles.values())
    families = len(names) + paired
    # Require an SSH private-key name or a browser key/login pair, independent
    # families, and at least half of all file entries explained by those names.
    return (paired or "ssh" in names) and families >= 3 and 2 * (families + paired) >= len(files)


def archive_stores(fd, size, head, *, require_complete=False):
    """A missing review signal alone never establishes inspection coverage."""
    result = _archive_stores(fd, size, head)
    if require_complete and result is None:
        raise OSError(ARCHIVE_PARTIAL)
    return bool(result)


def _archive_stores(fd, size, head):
    """Review only compact, internally consistent classic ZIP directories.

    The scanner already holds a regular read-only descriptor and head sample.
    An unsupported layout supplies no evidence. A short read is a coverage gap.
    """
    if not head.startswith(b"PK\x03\x04") or size < _ZIP_END.size:
        return None

    def read(offset, length):
        if offset + length <= len(head):
            return head[offset:offset + length]
        data = os.pread(fd, length, offset)
        if len(data) != length:
            raise OSError("Short ZIP metadata read")
        return data

    # No spanned volumes, ZIP64, prefixed data or directory signatures.
    tail = min(size, _ZIP_END.size + 4096)
    end = read(size - tail, tail)
    at = end.rfind(b"PK\x05\x06")
    if at < 0 or at + _ZIP_END.size > tail:
        return None
    _, disk, start, here, count, length, offset, comment = _ZIP_END.unpack_from(end, at)
    if (at + _ZIP_END.size + comment != tail or disk or start or here != count
            or not 1 <= count <= _ZIP_ENTRIES or not count * _ZIP_CENTRAL.size <= length <= _ZIP_DIRECTORY
            or offset + length != size - tail + at):
        return None
    directory = read(offset, length)
    cursor = 0
    entries = {}
    paths = set()
    files = []
    for _ in range(count):
        if cursor + _ZIP_CENTRAL.size > length:
            return None
        row = _ZIP_CENTRAL.unpack_from(directory, cursor)
        sign, _, version, flags, method, _, _, _, packed, plain, n, extra, note, volume, _, attrs, pos = row
        cursor += _ZIP_CENTRAL.size
        # Support ordinary stored/deflated entries with known sizes, no encryption
        # or trailing descriptors. Reject ambiguous paths and special-file entries.
        if (sign != b"PK\x01\x02" or volume or not 10 <= version <= 20 or flags & ~0x806
                or method not in (0, 8) or (method == 0 and packed != plain)
                or (plain and not packed) or plain == 0xffffffff or not 0 < n <= _ZIP_NAME
                or cursor + n + extra + note > length or pos in entries
                or pos + _ZIP_LOCAL.size + n + packed > offset):
            return None
        raw = bytes(directory[cursor:cursor + n])
        cursor += n + extra + note
        folder = raw.endswith(b"/")
        kind = (attrs >> 16) & 0o170000
        path = raw.removesuffix(b"/")
        if (b"\x00" in path or b"\\" in path or path in paths
                or any(p in (b"", b".", b"..") for p in path.split(b"/"))
                or kind not in (0, 0o040000 if folder else 0o100000)
                or (attrs & 0x10 and not folder) or (folder and plain)):
            return None
        paths.add(path)
        entries[pos] = row[2:11], raw
        if not folder:
            files.append((path, plain))
    if cursor != length:
        return None

    # Corroborate every name with its local header. Distinct file offsets,
    # matching sizes and contiguous ranges are required before any review.
    expected = 0
    for pos in sorted(entries):
        if pos != expected:
            return None
        fields, raw = entries[pos]
        header = read(pos, _ZIP_LOCAL.size + len(raw))
        local = _ZIP_LOCAL.unpack_from(header)
        if (local[0] != b"PK\x03\x04" or local[1:10] != fields or header[_ZIP_LOCAL.size:] != raw):
            return None
        expected = pos + len(header) + local[10] + local[7]
    return bool(_private_collection(files)) if expected == offset else None


def binary(data):
    """String co-occurrence or ELF layout alone can be benign. Use multiple signals."""
    content = data.lower()
    if b"memfd_create" in content and (b"fexecve" in content or b"/proc/self/fd/" in content):
        yield "Binary contains indicators of in-memory execution"
    if wx_segment(data) and (
        b"memfd_create" in content or b"/proc/self/fd/" in content
        or (b"mprotect" in content and b"dlopen" in content)
    ):
        yield WX_LOADER
    if multiple_stores(content) and any(x in content for x in (
        b"curl_easy_perform", b"multipart/form-data", b"net/http.(*client).post",
        b"post /", b"reqwest::", b"senddocument", b"/api/webhooks/",
    )):
        yield SECRET_STORES

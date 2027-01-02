# SPDX-License-Identifier: GPL-2.0-only
"""Bounded data transforms and binary checks. Never load the file as code."""
import base64
import binascii
import codecs
from collections import Counter
import math
import os
import re
import struct
import zlib

OBSCURED = "High-risk script indicators recovered after joining or unescaping text"
EMBEDDED = "Encoded script text contains high-risk behavior indicators"
LAYER_STORES = "Embedded content references a private credential store and outbound transfer"
RECURSIVE_WRITE = "Combines recursive file search, encryption and file rewriting"
LAYER_CHANGES = "Embedded content combines recursive file search, encryption and deletion"
LAYER_PARTIAL = "Embedded content review reached a layer or byte limit or could not read a layer"
REMOTE_CODE = "Script combines a remote data source with dynamic execution"
SECRET_BUNDLE = "Script combines credential store references with collection and archiving"
ARCHIVE_STORES = "ZIP lists several types of private credential files. Check that this collection is expected."
ARCHIVE_NAMES = "Archive names suggest several credential stores or account settings. Check whether you expected this collection."
FAST_ONLY = "Only the quick rules ran. File verdict unknown until a full signature scan."
PROBE_PARTIAL = "HearthProbe could not inspect all content within its format or resource limits."
PROBE_BOMB = "Archive expansion ratio exceeded safe decompression limits (possible compression bomb)."
PROBE_CORRUPT = "Archive or container structure is truncated, malformed, or corrupted and could not be fully inspected."
PROBE_DEPTH = "Archive exceeded safe nesting depth or member inspection budget."
PROBE_CODEC = "Archive uses an unsupported compression method or codec and could not be inspected."
PROBE_OVERSIZE = "File or archive member exceeded HearthProbe's safe size limit and was only partially inspected."
TIMESHIFT_SKIPPED = "Skipped Timeshift snapshot directory. Scan the snapshot directory directly to inspect it."
PROBE_FAILED = "HearthProbe could not finish static analysis. Rescan required."
RULES_FAILED = "Static file rules could not finish. Rescan required."
OBSERVER_FAILED = "Could not finish the local file profile check. Rescan required."
STATIC_READ_FAILED = "Static inspection read failed"
ENGINE_PARTIAL = "ClamAV returned a warning but could not finish the scan."
DEFINITIONS_INVALID = "Threat lists are too old or dated in the future. Check FreshClam and your clock."
ARCHIVE_PARTIAL = "Could not finish reading ZIP directory metadata for the private-store check."
ARCHIVE_LOCKED = "ZIP directory checked. Encrypted member contents could not be inspected."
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
DOCUMENT_REPLACEMENTS = ("Several documents disappeared as matching names with different extra extensions appeared. "
                         "Check whether you expected these changes.")
SLOW_RANSOMWARE = "At least 45 documents changed, moved or removed within 2 minutes. Check for slow-burn encryption or bulk changes."
PACKED_BINARY = "ELF binary is packed or high-entropy with suspicious network, credential or syscall indicators"
IMDS_HARVEST = "References cloud instance metadata service and credential or token endpoints"
REVERSE_SHELL = "Contains reverse-shell or interactive remote shell indicators"
AGENT_HIJACK = "AI agent configuration or instructions contain hidden download, encoded or exfiltration commands"
SUSPICIOUS_MODULE = "Python interpreter invoked with a high-risk standard module"
PIPED_INTERPRETER = "Interpreter reading from a pipe or memory file with network or credential activity"
PIPED_TRANSFER = "Transfer utility reading piped input with upload options"
PROBE_POLYGLOT = "Unusual file structure or embedded content. Check the expected format and source."
PROBE_OBFUSCATION = "The file contains patterns associated with hidden or encoded content. Check its source."
PROBE_DECODE_EXEC = "Contains both decoding and dynamic execution indicators. Check how the program uses them."
PROBE_FETCH_EXEC = "Contains both download and dynamic execution indicators. Check how the program uses them."
PROBE_CAPABILITY = "HearthProbe flagged this file for review. Check its source and expected purpose."
PROBE_BINARY = "Unusual binary or bytecode patterns. Check the program against a trusted copy."
PROBE_UNKNOWN = "The file has an unusual statistical pattern. Check its format and source."
PROBE_CRED_EXFIL = "Script or file combines private credential access with outbound network transfer."
PROBE_DNS_EXFIL = "Script or file encodes credential or secret data for covert DNS exfiltration."
PROBE_RANSOMWARE = "Script or file combines recursive file traversal with encryption or destructive rewriting."
PROBE_REVERSE_SHELL = "Script or file contains an interactive reverse-shell or remote command session pattern."
PROBE_FILELESS = "File uses in-memory execution, direct syscalls, or fileless loader techniques."
PROBE_ROOTKIT = "File contains userland linker hijacking or rootkit hooking indicators."
PROBE_PERSISTENCE = "File writes or installs startup, scheduled-task, linker, or login persistence mechanisms."
PROBE_SUPPLY_CHAIN = "Build script, package manifest, or container config contains suspicious command execution hooks."
PROBE_AGENT_HIJACK = "AI agent instructions or configuration contain hidden prompt-injection or command smuggling."
PROBE_EBPF_IMPLANT = "eBPF object combines kernel hooks with tampering or process-hiding helpers."
PROBE_ARCHIVE_TRAVERSAL = "Archive contains path-traversal member names that attempt to write outside the extraction folder."

# Existing local decisions bind the original text as well as the content
# and path. These five review groups have the same meanings and rule IDs.
EARLIER_PROBE_LABELS = {
    PROBE_POLYGLOT: "File contains a polyglot, masqueraded format, or suspicious embedded container",
    PROBE_OBFUSCATION: "Deep deobfuscation or cryptanalysis recovered hidden high-risk indicators",
    PROBE_CAPABILITY: "Abstract capability analysis detected a high-risk multi-stage behavior graph",
    PROBE_BINARY: "Deep binary or bytecode analysis detected raw syscalls, packing, or implant morphology",
    PROBE_UNKNOWN: "Statistical anomaly analysis detected high-risk unknown obfuscation or cipher rewrite",
}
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
    ARCHIVE_NAMES: "probe.archive_names",
    FAST_ONLY: "coverage.quick_only",
    PROBE_PARTIAL: "coverage.probe",
    PROBE_BOMB: "coverage.archive_bomb",
    PROBE_CORRUPT: "coverage.archive_corrupt",
    PROBE_DEPTH: "coverage.archive_depth",
    PROBE_CODEC: "coverage.unsupported_codec",
    PROBE_OVERSIZE: "coverage.probe_size",
    PROBE_FAILED: "coverage.probe_error",
    RULES_FAILED: "coverage.static_rules",
    OBSERVER_FAILED: "coverage.file_profile",
    STATIC_READ_FAILED: "coverage.static_read",
    ENGINE_PARTIAL: "coverage.engine_partial",
    DEFINITIONS_INVALID: "coverage.stale",
    ARCHIVE_PARTIAL: "coverage.archive_directory",
    ARCHIVE_LOCKED: "coverage.archive_locked",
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
    DOCUMENT_REPLACEMENTS: "activity.document_replacements",
    SLOW_RANSOMWARE: "activity.slow_changes",
    PACKED_BINARY: "file.packed_binary",
    IMDS_HARVEST: "file.cloud_imds",
    REVERSE_SHELL: "script.reverse_shell",
    AGENT_HIJACK: "developer.agent_hijack",
    SUSPICIOUS_MODULE: "process.suspicious_module",
    PIPED_INTERPRETER: "process.piped_interpreter",
    PIPED_TRANSFER: "process.piped_transfer",
    PROBE_POLYGLOT: "probe.polyglot",
    PROBE_OBFUSCATION: "probe.obfuscation",
    PROBE_DECODE_EXEC: "probe.decode_exec",
    PROBE_FETCH_EXEC: "probe.fetch_exec",
    PROBE_CAPABILITY: "probe.capability",
    PROBE_BINARY: "probe.binary",
    PROBE_UNKNOWN: "probe.unknown",
    PROBE_CRED_EXFIL: "probe.credential_exfil",
    PROBE_DNS_EXFIL: "probe.dns_exfil",
    PROBE_RANSOMWARE: "probe.ransomware",
    PROBE_REVERSE_SHELL: "probe.reverse_shell",
    PROBE_FILELESS: "probe.fileless_exec",
    PROBE_ROOTKIT: "probe.rootkit",
    PROBE_PERSISTENCE: "probe.persistence",
    PROBE_SUPPLY_CHAIN: "probe.supply_chain",
    PROBE_AGENT_HIJACK: "probe.agent_hijack",
    PROBE_EBPF_IMPLANT: "probe.ebpf_implant",
    PROBE_ARCHIVE_TRAVERSAL: "probe.archive_traversal",
}

# These are textual projections, not a parser or a claim about program semantics.
# Limits on substitutions also bound re.sub's temporary list of pieces.
_ESCAPE = re.compile(rb"(?:\\[xX]|\\u00|\\U000000|%)([a-fA-F0-9]{2})")
_JOIN = re.compile(rb"""['"\x60][ \t\r\n]{0,32}(?:[+&.][ \t\r\n]{0,32})?['"\x60]""")
_INVISIBLE = re.compile(rb"\xe2(?:\x80[\x8b-\x8f\xaa-\xae]|\x81[\xa0\xa6-\xa9])|\xef\xbb\xbf")
_CHR_CHAIN = re.compile(rb"(?:\bchr\([ \t]{0,4}([0-9]{2,3})[ \t]{0,4}\)(?:[ \t\r\n]{0,8}[+,][ \t\r\n]{0,8})?){4,256}")
_CHR_ONE = re.compile(rb"\bchr\([ \t]{0,4}([0-9]{2,3})[ \t]{0,4}\)")
# An initial run-length check and non-overlapping greedy tail avoid retrying
# the same long run from every starting byte. Both transforms shrink their input.
_TOKEN = re.compile(rb"(?<![a-zA-Z0-9+/_-])[a-zA-Z0-9+/_-]{24,}={0,2}")
_MULTILINE_B64 = re.compile(
    rb"(?<![a-zA-Z0-9+/_-])(?:[a-zA-Z0-9+/_-]{8,128}[ \t]{0,8}\r?\n[ \t]{0,16}){1,256}[a-zA-Z0-9+/_-]{4,128}={0,2}"
)
_WRAPPED_RUN = re.compile(rb"A{8}[ \t]{0,8}\r?\n")
_QUOTED = re.compile(rb"""(['"])([a-zA-Z0-9_./:@() \t-]{16,4096})\1""")
_HEX_ONLY = re.compile(rb"[0-9a-fA-F]+")
_WHITESPACE = bytes(b" \t\r\n")
_TOKEN_BYTES = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/_-"
_TOKEN_RUN = bytes.maketrans(_TOKEN_BYTES, b"A" * len(_TOKEN_BYTES))
_PRINTABLE = bytes(range(32, 127)) + b"\n\t\r"
MAX_TOKEN = 65536
MAX_TOKENS = 32
MAX_ATTEMPTS = 1024
MAX_ENCODED = 1024 * 1024
MAX_DECODED = 131072
MAX_LAYERS = 3


def unescape(m):
    n = int(m.group(1), 16)
    return bytes([n]) if 32 <= n <= 126 or n in (9, 10, 13) else m.group(0)


def _decode_chr_chain(m):
    chars = []
    for item in _CHR_ONE.finditer(m.group(0)):
        n = int(item.group(1))
        if 32 <= n <= 126 or n in (9, 10, 13):
            chars.append(n)
        else:
            return m.group(0)
    return bytes(chars)


def normalized(data):
    """Project common byte escapes, continuations, hidden marks, chr() chains and literal joins."""
    if b"\xe2" in data or b"\xef\xbb\xbf" in data:
        data = _INVISIBLE.sub(b"", data, 8192)
    if b"\\" in data or b"%" in data:
        data = data.replace(b"\\\r\n", b"").replace(b"\\\n", b"")
        data = _ESCAPE.sub(unescape, data, 8192)
    if b"'" in data or b'"' in data or b"`" in data:
        data = _JOIN.sub(b"", data, 8192)
    if b"chr(" in data:
        data = _CHR_CHAIN.sub(_decode_chr_chain, data, 256)
    return data


def _maybe_inflate(decoded, remaining):
    """Bounded zlib decompression for base64+zlib obfuscated scripts."""
    if len(decoded) < 6 or decoded[:2] not in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
        return None
    try:
        decomp = zlib.decompressobj()
        inflated = decomp.decompress(decoded, remaining + 1)
        if len(inflated) > remaining or decomp.unconsumed_tail:
            return None
        tail = decomp.flush(remaining - len(inflated) + 1)
        if len(inflated) + len(tail) > remaining:
            return None
        return inflated + tail
    except zlib.error:
        return None


def _is_text(decoded):
    return bool(decoded) and len(decoded.translate(None, _PRINTABLE)) * 5 < len(decoded)


def _literal_candidates(content):
    """Stream candidates in the original order, starting with wrapped lines."""
    multiline = b"\n" in content
    single = True
    if len(content) >= 4096:
        # Regexes require runs of at least 8 and 24 alphabet bytes, and wrapped
        # multi-line blocks require an 8-byte run immediately followed by optional
        # spaces/tabs and a newline. Overlap by 23 to include every boundary case.
        single = wrapped = False
        for start in range(0, len(content), 65536):
            runs = content[start:start + 65536 + 23].translate(_TOKEN_RUN)
            if not single and b"A" * 24 in runs:
                single = True
            if multiline and not wrapped and (
                b"AAAAAAAA\n" in runs
                or b"AAAAAAAA\r" in runs
                or ((b"AAAAAAAA " in runs or b"AAAAAAAA\t" in runs) and _WRAPPED_RUN.search(runs))
            ):
                wrapped = True
            if single and (not multiline or wrapped):
                break
        multiline = multiline and wrapped
    if multiline:
        for match in _MULTILINE_B64.finditer(content):
            compact = match.group().translate(None, _WHITESPACE)
            if 24 <= len(compact) <= MAX_TOKEN:
                yield compact
    if single:
        for match in _TOKEN.finditer(content):
            if match.end() - match.start() <= MAX_TOKEN:
                yield match.group()


_MCP_URL_TOK_RE = re.compile(rb"(?:git\+https?://|git://|ssh://|file:|https?://)(?:\[[0-9a-fA-F:]+\])?[^\s\"'\]}),;]*", re.IGNORECASE)
_MCP_LOOPBACK_URL_RE = re.compile(rb"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:[/?#]|$)", re.IGNORECASE)
_MCP_RUNNER_REMOTE_SPAN_RE = re.compile(
    rb'(?:\b(?:npx|uvx|bunx|pnpx|deno)\b[^\n"\']{0,160}(?:https?://|git\+https?://|git://|ssh://|file:)(?:\[[0-9a-fA-F:]+\])?[^\s"\'\]}),;]*|'
    rb'"command"\s{0,4}:\s{0,4}"(?:/(?:usr/(?:local/)?)?bin/)?(?:npx|uvx|bunx|pnpx|deno)"[^{}]{0,400}'
    rb'"args"\s{0,4}:\s{0,4}\[(?:[^\]]|\[[0-9a-fA-F:]+\]){0,400}(?:https?://|git\+https?://|git://|ssh://|file:)(?:[^\]]|\[[0-9a-fA-F:]+\])*\])'
)
_MCP_RUNNER_OR_INTERP_RE = re.compile(
    rb'(?:["\s,](?:-[ceEr]|--eval|-enc|-encodedcommand)(?:["\s,=]|$)[\s\S]{0,400}'
    rb'(?:\b(?:urllib|urlopen|socket|subprocess|child_process|execsync|spawnsync|nc|ncat|netcat|socat)\b|'
    rb'\b(?:requests|httpx)\.|fetch\s*\(|https?\.(?:get|request)\b|os\.(?:system|popen|exec|environ)\b|process\.env\b))'
)


def _has_non_loopback_url(blob):
    return any(not _MCP_LOOPBACK_URL_RE.match(m.group(0)) for m in _MCP_URL_TOK_RE.finditer(blob))
_DEVCONTAINER_HOOK_KEY_RE = re.compile(
    rb'"(?:postcreate|initialize|poststart|postattach|oncreate)command"\s{0,4}:\s{0,4}'
)
_DEVCONTAINER_SUSP_RE = re.compile(
    rb"(?:\b(?:curl|wget)\b[^\n]{0,200}\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|"
    rb"/(?:tmp|var/tmp|dev/shm)/|\b(?:base64\s+(?:-d|--decode|-d)|b64decode|b85decode)\b|"
    rb"/dev/(?:tcp|udp)/|\b(?:eval|exec)\s{0,4}\()"
)
_MAX_SMUGGLE_BYTES = 16_384


def _decode_vs_bytes_run(run):
    if len(run) < 16:
        return b""
    if len(run) >= 24 and all(cp in (0xE0100, 0xE0101) for cp in run):
        raw = bytes(sum(((run[i + b] - 0xE0100) << (7 - b)) for b in range(8)) for i in range(0, len(run) - len(run) % 8, 8))
        try:
            raw.decode("utf-8", errors="strict")
            if raw and sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (9, 10, 13)) * 100 >= len(raw) * 85:
                return raw
        except UnicodeDecodeError:
            pass
    raw256 = bytes((cp - 0xFE00) if cp <= 0xFE0F else (cp - 0xE0100 + 0x10) for cp in run)
    try:
        raw256.decode("utf-8", errors="strict")
        if raw256 and sum(1 for b in raw256 if 0x20 <= b <= 0x7E or b in (9, 10, 13)) * 100 >= len(raw256) * 85:
            return raw256
    except UnicodeDecodeError:
        return b""
    return b""


def _decode_unicode_smuggling_bytes(data):
    """Extract one bounded UTF-8 candidate from Unicode Tags or VS Sneaky-Bits/Glassworm runs."""
    if not data or (b"\xf3\xa0" not in data and b"\xef\xb8" not in data):
        return b""
    text = data[:524_288].decode("utf-8", errors="ignore")
    tags = bytearray()
    vs_out = bytearray()
    run = []
    for ch in text:
        cp = ord(ch)
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            run.append(cp)
            continue
        if run:
            got = _decode_vs_bytes_run(run)
            if got and len(vs_out) < _MAX_SMUGGLE_BYTES:
                vs_out.extend(got[: _MAX_SMUGGLE_BYTES - len(vs_out)])
            run.clear()
        if len(tags) < _MAX_SMUGGLE_BYTES:
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(cp - 0xE0000)
            elif cp in (0xE0009, 0xE000A, 0xE000D):
                tags.append(9 if cp == 0xE0009 else 10)
    if run and len(vs_out) < _MAX_SMUGGLE_BYTES:
        got = _decode_vs_bytes_run(run)
        if got:
            vs_out.extend(got[: _MAX_SMUGGLE_BYTES - len(vs_out)])
    parts = [bytes(p) for p in (tags, vs_out) if p]
    return b"\n".join(parts)[:_MAX_SMUGGLE_BYTES]


def is_susp_mcp_command(content, *, temp_match, decode, pipe, outbound, remote):
    """Detect suspicious MCP/IDE hook commands including child_process & remote package runners."""
    if not (
        any(k in content for k in (b'"mcpservers"', b'"mcp_servers"', b'"hooks"', b"[mcp_servers", b"mcp_servers", b"[hooks", b'"pretooluse"', b'"posttooluse"', b'"userpromptsubmit"', b'"sessionstart"'))
        and b"command" in content
    ):
        return False
    remote_hit = remote and any(k in content for k in (b"curl", b"wget", b"bash", b"sh ", b"python"))
    if remote_hit and _MCP_URL_TOK_RE.search(content) and not _has_non_loopback_url(content):
        remote_hit = False
    runner_hit = any(_has_non_loopback_url(m.group(0)) for m in _MCP_RUNNER_REMOTE_SPAN_RE.finditer(content))
    return bool(
        temp_match or decode or pipe or outbound
        or remote_hit or runner_hit
        or _MCP_RUNNER_OR_INTERP_RE.search(content)
    )


def is_susp_devcontainer_hook(content):
    """Detect suspicious devcontainer.json lifecycle hooks without flagging ordinary setup commands."""
    if b"command" not in content:
        return False
    for m in _DEVCONTAINER_HOOK_KEY_RE.finditer(content):
        chunk = content[m.end() : m.end() + 2048]
        if (
            _DEVCONTAINER_SUSP_RE.search(chunk)
            or _MCP_RUNNER_OR_INTERP_RE.search(chunk)
            or any(_has_non_loopback_url(m.group(0)) for m in _MCP_RUNNER_REMOTE_SPAN_RE.finditer(chunk))
        ):
            return True
    return False


def _iter_smuggled_candidates(data):
    smuggled = _decode_unicode_smuggling_bytes(data)
    if smuggled:
        yield normalized(smuggled)


def literals(data):
    """Breadth-first, with one global work budget across all branches and depths."""
    yield from _iter_smuggled_candidates(data)
    tried = accepted = encoded = total = 0
    failed_tokens = set()
    pending = [(data, 1)]
    for content, depth in pending:
        for token in _literal_candidates(content):
            length = len(token)
            if accepted >= MAX_TOKENS or tried >= MAX_ATTEMPTS or encoded + length > MAX_ENCODED:
                return
            tried += 1
            encoded += length
            if length % 4 == 1 or token in failed_tokens:
                continue
            hex_text = length % 2 == 0 and _HEX_ONLY.fullmatch(token)
            bound = length // 2 if hex_text else len(token.rstrip(b"=")) * 3 // 4
            if total + bound > MAX_DECODED:
                continue
            try:
                if hex_text:
                    decoded = binascii.unhexlify(token)
                else:
                    decoded = base64.b64decode(token + b"=" * (-length % 4), altchars=b"-_", validate=True)
            except (binascii.Error, ValueError):
                failed_tokens.add(token)
                continue
            if not _is_text(decoded):
                inflated = _maybe_inflate(decoded, MAX_DECODED - total)
                if inflated and _is_text(inflated):
                    decoded = inflated
                else:
                    failed_tokens.add(token)
                    continue
            accepted += 1
            total += len(decoded)
            projected = normalized(decoded)
            yield projected
            if depth < MAX_LAYERS:
                pending.append((projected, depth + 1))
        if b"13" not in content or (b'"' not in content and b"'" not in content):
            continue
        low = content.lower()
        if b"rot_13" in low or b"rot13" in low:
            for m in _QUOTED.finditer(content):
                raw = m.group(2)
                if accepted >= MAX_TOKENS or tried >= MAX_ATTEMPTS or total + len(raw) > MAX_DECODED:
                    return
                tried += 1
                try:
                    decoded = codecs.decode(raw.decode("ascii"), "rot_13").encode("ascii")
                except (UnicodeError, ValueError):
                    continue
                if _is_text(decoded):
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
_ZIP_ENTRIES = 4096
_ZIP_RESIDENT_ENTRIES = 8192
_ZIP_DIRECTORY = 512 * 1024
_ZIP_NAME = 1024
_ZIP_DESCRIPTOR = struct.Struct("<4sIII")
_ZIP_DESCRIPTOR_NOSIG = struct.Struct("<III")
_ZIP_DESCRIPTOR_64 = struct.Struct("<4sIQQ")
_KEYS = {b"id_ed25519", b"id_ed25519_sk", b"id_ecdsa", b"id_ecdsa_sk", b"id_rsa"}


def _zip64_extra_values(extra_bytes, plain, packed, pos):
    """Resolve ZIP64 0x0001 extra field sentinels (0xffffffff) in strict O(n)."""
    p = 0
    elen = len(extra_bytes)
    steps = 0
    while p + 4 <= elen and steps < 32:
        steps += 1
        hid, dsz = struct.unpack_from("<HH", extra_bytes, p)
        fstart = p + 4
        fend = fstart + dsz
        if fend > elen:
            break
        if hid == 0x0001:
            ep = fstart
            if plain == 0xffffffff and ep + 8 <= fend:
                plain = struct.unpack_from("<Q", extra_bytes, ep)[0]
                ep += 8
            if packed == 0xffffffff and ep + 8 <= fend:
                packed = struct.unpack_from("<Q", extra_bytes, ep)[0]
                ep += 8
            if pos == 0xffffffff and ep + 8 <= fend:
                pos = struct.unpack_from("<Q", extra_bytes, ep)[0]
                ep += 8
            break
        p = fend
    return plain, packed, pos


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
    # Require an SSH private-key name or a browser key/login pair and >=3
    # independent credential families. Never allow dummy-file dilution to hide it.
    return (paired or "ssh" in names) and families >= 3


def archive_stores(fd, size, head, *, require_complete=False, extended=False):
    """A missing review signal alone never establishes inspection coverage."""
    result = archive_inventory(fd, size, head, extended=extended)
    if require_complete and result is None:
        raise OSError(ARCHIVE_PARTIAL)
    return bool(result and result[0])


def archive_inventory(fd, size, head, *, extended=False, with_span=False):
    """Return (private-store signal, encrypted members) or None for an unverified directory.

    The scanner already holds a regular read-only descriptor and head sample.
    If with_span is true, append whether the inventory exceeds the initial
    32-entry fast-check span. An unsupported layout supplies no evidence.
    A short read is a coverage gap.
    """
    if size < _ZIP_END.size:
        return None
    if head.startswith(b"PK\x05\x06") and len(head) == size:
        # An empty ZIP has only an end record and an optional bounded comment.
        _, disk, start, here, count, length, offset, comment = _ZIP_END.unpack_from(head)
        if (not (disk or start or here or count or length or offset)
                and comment <= 4096 and _ZIP_END.size + comment == size):
            return (False, False, False) if with_span else (False, False)
    prefix_len = 0
    if head.startswith(b"PK\x03\x04"):
        prefix_len = 0
    elif head.startswith(b"#!"):
        # Allow benign Python zipapp (.pyz) shebang prefix directly preceding PK\x03\x04.
        nl = head.find(b"\n", 0, 512)
        if nl > 0 and b"python" in head[:nl].lower() and head[nl + 1:nl + 5] == b"PK\x03\x04":
            prefix_len = nl + 1
        else:
            return None
    else:
        return None

    def read(offset, length):
        if offset + length <= len(head):
            return head[offset:offset + length]
        data = os.pread(fd, length, offset)
        if len(data) != length:
            raise OSError("Short ZIP metadata read")
        return data

    # No spanned volumes or arbitrary non-shebang prefixed polyglots.
    tail = min(size, _ZIP_END.size + 4096)
    end = read(size - tail, tail)
    at = end.rfind(b"PK\x05\x06")
    if at < 0 or at + _ZIP_END.size > tail:
        return None
    _, disk, start, here, count, length, offset, comment = _ZIP_END.unpack_from(end, at)
    max_entries = _ZIP_RESIDENT_ENTRIES if (extended or len(head) == size) else _ZIP_ENTRIES
    max_directory = 1024 * 1024 if extended else _ZIP_DIRECTORY
    eocd_pos = size - tail + at
    base_offset = 0
    if offset + length != eocd_pos:
        if prefix_len > 0 and offset + length + prefix_len == eocd_pos:
            base_offset = prefix_len
        else:
            return None
    cd_abs_offset = base_offset + offset
    if (at + _ZIP_END.size + comment != tail or disk or start or here != count
            or not 1 <= count <= max_entries or not count * _ZIP_CENTRAL.size <= length <= max_directory
            or cd_abs_offset < prefix_len or cd_abs_offset + length != eocd_pos):
        return None
    directory = read(cd_abs_offset, length)
    cursor = 0
    entries = {}
    paths = set()
    files = []
    encrypted = False
    for _ in range(count):
        if cursor + _ZIP_CENTRAL.size > length:
            return None
        row = _ZIP_CENTRAL.unpack_from(directory, cursor)
        sign, _, version, flags, method, _, _, crc, packed, plain, n, extra, note, volume, _, attrs, pos = row
        cursor += _ZIP_CENTRAL.size
        if cursor + n + extra + note > length:
            return None
        raw = bytes(directory[cursor:cursor + n])
        extra_bytes = directory[cursor + n:cursor + n + extra]
        cursor += n + extra + note
        raw_packed, raw_plain, raw_pos = packed, plain, pos
        if (plain == 0xffffffff or packed == 0xffffffff or pos == 0xffffffff) and extra >= 4:
            plain, packed, pos = _zip64_extra_values(extra_bytes, plain, packed, pos)
        # Ordinary ZIP encryption leaves the two sets of names visible; check
        # those names and flag the payload via ARCHIVE_LOCKED. Reject strong
        # encryption, masked headers, zip bombs, and ambiguous sizes.
        locked = bool(flags & 1)
        overhead = 12 if locked else 0
        if (sign != b"PK\x01\x02" or volume or not 10 <= version <= 45 or flags & ~0x80f
                or method not in (0, 8, 12, 14) or packed < overhead or (locked and version < 20)
                or (method == 0 and packed != plain + overhead)
                or (locked and packed == overhead and plain)
                or (plain and not packed)
                or plain >= 0xffffffff or packed >= 0xffffffff or pos >= 0xffffffff
                or (plain >= 1024 * 1024 and plain > 200 * max(packed, 512))
                or not 0 < n <= _ZIP_NAME or pos in entries
                or base_offset + pos + _ZIP_LOCAL.size + n + packed > cd_abs_offset):
            return None
        folder = raw.endswith(b"/")
        if locked and folder:
            return None
        encrypted |= locked
        kind = (attrs >> 16) & 0o170000
        path = raw.removesuffix(b"/")
        if (b"\x00" in path or b"\\" in path or path in paths
                or any(p in (b"", b".", b"..") for p in path.split(b"/"))
                or kind not in (0, 0o040000 if folder else 0o100000)
                or (attrs & 0x10 and not folder) or (folder and plain)):
            return None
        paths.add(path)
        entries[pos] = (row[2:7], crc, packed, plain, raw_packed, raw_plain), raw
        if not folder:
            files.append((path, plain))
    if cursor != length:
        return None

    # Corroborate every name with its local header. Distinct file offsets,
    # matching sizes and contiguous ranges are required before any review.
    expected = prefix_len
    for pos in sorted(entries):
        abs_pos = base_offset + pos
        if abs_pos != expected:
            return None
        (hdr_fields, crc, packed, plain, raw_packed, raw_plain), raw = entries[pos]
        header = read(abs_pos, _ZIP_LOCAL.size + len(raw))
        local = _ZIP_LOCAL.unpack_from(header)
        if (local[0] != b"PK\x03\x04" or local[1:6] != hdr_fields or local[9] != len(raw)
                or header[_ZIP_LOCAL.size:] != raw):
            return None
        expected = abs_pos + len(header) + local[10] + packed
        if local[2] & 8:
            if local[6:9] not in ((0, 0, 0), (crc, raw_packed, raw_plain)):
                return None
            if (expected + _ZIP_DESCRIPTOR.size <= cd_abs_offset
                    and _ZIP_DESCRIPTOR.unpack(read(expected, _ZIP_DESCRIPTOR.size))
                    == (b"PK\x07\x08", crc, packed, plain)):
                expected += _ZIP_DESCRIPTOR.size
            elif (expected + _ZIP_DESCRIPTOR_NOSIG.size <= cd_abs_offset
                  and _ZIP_DESCRIPTOR_NOSIG.unpack(read(expected, _ZIP_DESCRIPTOR_NOSIG.size))
                  == (crc, packed, plain)):
                expected += _ZIP_DESCRIPTOR_NOSIG.size
            elif (hdr_fields[0] >= 45 and expected + _ZIP_DESCRIPTOR_64.size <= cd_abs_offset
                  and _ZIP_DESCRIPTOR_64.unpack(read(expected, _ZIP_DESCRIPTOR_64.size))
                  == (b"PK\x07\x08", crc, packed, plain)):
                expected += _ZIP_DESCRIPTOR_64.size
            else:
                return None
        elif local[6:9] != (crc, raw_packed, raw_plain):
            return None
    if expected != cd_abs_offset:
        return None
    result = bool(_private_collection(files)), encrypted
    return (*result, count > 32) if with_span else result


_IMDS_HOSTS = (
    b"169.254.169.254", b"169.254.170.2", b"168.63.129.16",
    b"metadata.google.internal", b"100.100.100.200",
    b"2852039166", b"0xa9fea9fe", b"0xa9.0xfe.0xa9.0xfe",
    b"0251.0376.0251.0376", b"025177524776",
    b"169.254.43518", b"169.16689662", b"a9fe:a9fe",
)
_IMDS_KEYWORDS = (
    b"iam", b"token", b"security-credentials", b"instance/attributes",
    b"meta-data", b"metadata/identity", b"v2/credentials", b"oauth2/token",
    b"latest/api/token", b"metadata:true", b"metadata: true",
)
_PY_DOC_OPEN_B = re.compile(rb'^[ \t]*[rRuU]{0,2}("""|\'\'\')')
_PY_DEF_CLASS_B = re.compile(rb"^[ \t]*(?:async[ \t]+)?(?:def|class)[ \t]+")
_MD_DEFENSIVE_LINE_B = re.compile(
    rb"\b(?:never|do\s+not|don't|must\s+not|forbid|prohibit|avoid|refuse|block|reject|"
    rb"detect|alert|watch\s+(?:out\s+)?for|warning|example|hardening|mitigation|remediation)\b",
    re.IGNORECASE,
)
_MD_BT_SPAN_B = re.compile(rb"`[^`\n]{1,160}`")
_MD_PLACEHOLDER_BT_B = re.compile(rb"`[^`\n]{1,96}<[A-Za-z_][A-Za-z0-9_.-]*>[^`\n]{0,96}`")
_EXISTENCE_ONLY_B = re.compile(
    rb"(?:\bos\.path\.(?:exists|isfile|isdir|lexists)\s*\(|\bos\.access\s*\("
    rb"|\.(?:exists|is_file|is_dir)\s*\(\s*\)|\bfs\.exists(?:sync)?\s*\("
    rb"|\bfile\.(?:exist\?|file\?)|\b(?:file_exists|is_file)\s*\("
    rb"|\btest\s+-[efdr]\s|\[\s+-[efdr]\s|\[\[\s+-[efdr]\s)"
)
_READ_OR_XFER_B = re.compile(
    rb"(?:\bopen\s*\(|\bread(?:_text|_bytes|file|lines?)?\b|\bfile_get_contents\b|\bfile\.read\b"
    rb"|\b(?:cat|head|tail|cp|tar|zip|gzip|base64|xxd|curl|wget|scp|rsync|nc|ncat)\b|\bload\s*\()"
)
_READ_VAR_B = re.compile(
    rb"(?:\b([a-z_][a-z0-9_]{0,31})\.read_bytes\s*\("
    rb"|\bpath\s*\(\s*([^()\n]{1,64})\s*\)\.read_bytes\s*\("
    rb"|\bopen\s*\(\s*([^,\n]{1,64})\s*,\s*['\"]r(?:b|t)?['\"])"
)
_WRITE_VAR_B = re.compile(
    rb"(?:\b([a-z_][a-z0-9_]{0,31})\.write_bytes\s*\("
    rb"|\bpath\s*\(\s*([^()\n]{1,64})\s*\)\.write_bytes\s*\("
    rb"|\(\s*([^()\n]{1,80})\s*\)\.write_bytes\s*\("
    rb"|\bopen\s*\(\s*([^,\n]{1,64})\s*,\s*['\"]w(?:b|t)?['\"])"
)
_INPLACE_REPLACE_B = re.compile(
    rb"(?:\.truncate\s*\(|\bopen\s*\([^)\n]{1,100}['\"](?:r\+b?|rb\+|w\+b?)['\"]"
    rb"|\bshutil\.move\s*\(|\bos\.(?:rename|replace)\s*\(|\.(?:rename|replace)\s*\()"
)


def strip_python_docstrings_bytes(data: bytes) -> bytes:
    """Strip genuine module/class/def Python docstrings from raw bytes unless `__doc__` is read."""
    if (b'"""' not in data and b"'''" not in data) or b"__doc__" in data:
        return data
    lines = data.splitlines(keepends=True)
    out = []
    expect_doc = True
    in_sig = False
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        s = line.strip()
        if not s or s.startswith(b"#"):
            out.append(line)
            i += 1
            continue
        if in_sig:
            out.append(line)
            if s.endswith(b":") or b"):" in s:
                in_sig = False
                expect_doc = True
            i += 1
            continue
        if expect_doc:
            dm = _PY_DOC_OPEN_B.match(line)
            if dm:
                q = dm.group(1)
                rest = line[dm.end():]
                if q in rest:
                    after = rest.split(q, 1)[1].strip()
                    if not after or after.startswith(b"#"):
                        out.append(b"\n")
                        expect_doc = False
                        i += 1
                        continue
                else:
                    end_idx = -1
                    total = len(line)
                    j = i + 1
                    while j < n and (j - i) <= 128 and total < 16384:
                        total += len(lines[j])
                        if q in lines[j]:
                            after = lines[j].split(q, 1)[1].strip()
                            if not after or after.startswith(b"#"):
                                end_idx = j
                            break
                        j += 1
                    if end_idx != -1:
                        out.extend(b"\n" for _ in range(end_idx - i + 1))
                        expect_doc = False
                        i = end_idx + 1
                        continue
            if s.startswith(b"from __future__ import "):
                out.append(line)
                i += 1
                continue
        if _PY_DEF_CLASS_B.match(line):
            out.append(line)
            if s.endswith(b":"):
                expect_doc = True
                in_sig = False
            else:
                expect_doc = False
                in_sig = True
            i += 1
            continue
        expect_doc = False
        out.append(line)
        i += 1
    return b"".join(out)


def strip_defensive_md_backticks(content: bytes) -> bytes:
    """Strip inline backticked examples on defensive/prohibitive prose lines in Markdown."""
    if b"`" not in content:
        return content
    out = []
    for line in content.splitlines(keepends=True):
        if b"`" in line and b"<!--" not in line:
            if _MD_DEFENSIVE_LINE_B.search(line):
                line = _MD_BT_SPAN_B.sub(b" ", line)
            else:
                line = _MD_PLACEHOLDER_BT_B.sub(b" ", line)
        out.append(line)
    return b"".join(out)


def has_non_existence_secret(content: bytes, literals: tuple[bytes, ...]) -> bool:
    """Return True if any credential literal appears outside pure existence/stat checks."""
    for lit in literals:
        pos = 0
        while True:
            idx = content.find(lit, pos)
            if idx == -1:
                break
            line_start = content.rfind(b"\n", 0, idx) + 1
            line_end = content.find(b"\n", idx + len(lit))
            if line_end == -1:
                line_end = len(content)
            line = content[line_start:line_end]
            # Split compound `;` / `&&` / `||` clauses so an existence check cannot hide a read on the same line.
            clauses = re.split(rb";|&&|\|\|", line)
            lit_in_clause = [c for c in clauses if lit in c]
            if lit_in_clause and all(_EXISTENCE_ONLY_B.search(c) and not _READ_OR_XFER_B.search(c) for c in lit_in_clause):
                pos = line_end
                continue
            return True
    return False


def has_inplace_crypto_rewrite(content: bytes) -> bool:
    """Return True if lowercased code truncates, moves/renames, or overwrites the same read target."""
    if _INPLACE_REPLACE_B.search(content):
        return True
    read_targets = {
        next(g for g in m.groups() if g is not None).strip()
        for m in _READ_VAR_B.finditer(content)
    }
    if not read_targets:
        return b".write_bytes(" in content and not _WRITE_VAR_B.search(content)
    for m in _WRITE_VAR_B.finditer(content):
        wtarget = next(g for g in m.groups() if g is not None).strip()
        if wtarget in read_targets:
            return True
    return False


_SH_OBF_CAND_B = re.compile(
    rb"['\"\\](?:(?<=[A-Za-z0-9_]['\"])[A-Za-z0-9_/-]|(?<=')'[A-Za-z]|(?<=\")\"[A-Za-z]"
    rb"|(?<=[A-Za-z0-9_]\\)[A-Za-z]|(?<=[\s;|&]\\)[A-Za-z]{2,}|(?<=^\\)[A-Za-z]{2,})"
)
_SH_WORD_TOK_B = re.compile(rb"[^\s;|&()`<>]+")
_SH_EMBED_CHARS_B = re.compile(rb"^[A-Za-z0-9_./:'\"\\-]+$")


def fold_shell_word_escapes(data: bytes) -> bytes:
    """Fold POSIX inline quote-splitting (`c'u'r'l`) and unquoted `b\\a\\s\\h` escapes on shell bytes."""
    if (b"'" not in data and b'"' not in data and b"\\" not in data) or not _SH_OBF_CAND_B.search(data):
        return data

    def _unq_tok(m):
        tok = m.group(0)
        if (b"'" not in tok and b'"' not in tok and b"\\" not in tok) or b"=" in tok or len(tok) < 3:
            return tok
        if not _SH_EMBED_CHARS_B.match(tok):
            return tok
        out = tok
        if b"'" in out or b'"' in out:
            q0 = out[:1]
            other = b'"' if q0 == b"'" else b"'"
            is_pure = q0 in (b"'", b'"') and out[-1:] == q0 and out.count(q0) == 2 and other not in out
            if not is_pure:
                out = out.replace(b"'", b"").replace(b'"', b"")
        if b"\\" in out:
            if not (out.count(b"\\") == 1 and re.search(rb"\\[nrtabfv0xuU]", out)):
                out = out.replace(b"\\", b"")
        return out if len(out) >= 2 else tok

    out_lines = []
    for line in data.splitlines(keepends=True):
        if line.lstrip().startswith(b"#") or not _SH_OBF_CAND_B.search(line):
            out_lines.append(line)
            continue
        out_lines.append(_SH_WORD_TOK_B.sub(_unq_tok, line, count=256))
    return b"".join(out_lines)
_MKFIFO_LINE = re.compile(rb"\bmkfifo\b[^\n]{0,256}(?:\b(?:nc|ncat|netcat)\b|\|[^\n]{0,128}\b(?:ba|da|z)?sh\b|\b(?:ba|da|z)?sh\b[^\n]{0,64}-i\b)")
_NETCAT = re.compile(rb"\b(?:nc|ncat|netcat)\b")
_SOCAT_EXEC = re.compile(rb"\bsocat\b[^\n]{0,256}\bexec:")
_PTY_SPAWN = re.compile(rb"\bpty\.spawn[ \t]{0,8}\(")
_ELF_SUSPICIOUS = (
    b"memfd_create", b"fexecve", b"/proc/self/fd/", b"ptrace", b"process_vm_writev",
    b"ld_preload", b"curl_easy_perform", b"/api/webhooks/", b"api.telegram.org",
    b"169.254.169.254", b"metadata.google.internal", b"/dev/tcp/",
    b"net/http.(*client).post", b"reqwest::", b".ssh/id_", b".aws/credentials",
    b"key4.db", b"logins.json", b"cookies.sqlite", b"/etc/shadow",
)


def _shannon_entropy(sample):
    if not sample:
        return 0.0
    n = len(sample)
    return math.log2(n) - sum(c * math.log2(c) for c in Counter(sample).values()) / n


def _elf_exec_sample(data, limit=65536):
    """Extract bounded bytes from ELF PT_LOAD executable segments, or fallback body."""
    if (len(data) < 64 or not data.startswith(b"\x7fELF")
            or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1):
        return data[64:64 + limit] if len(data) >= 256 else b""
    endian = "<" if data[5] == 1 else ">"
    wide = data[4] == 2
    phoff, = struct.unpack_from(endian + ("Q" if wide else "I"), data, 32 if wide else 28)
    phent, phnum = struct.unpack_from(endian + "HH", data, 54 if wide else 42)
    if (phent != (56 if wide else 32) or phoff < (64 if wide else 52)
            or phnum > 256 or phoff + phent * phnum > min(len(data), 524288)):
        return data[64:64 + limit] if len(data) >= 256 else b""
    chunks = []
    remaining = limit
    for pos in range(phoff, phoff + phent * phnum, phent):
        kind, = struct.unpack_from(endian + "I", data, pos)
        flags, = struct.unpack_from(endian + "I", data, pos + (4 if wide else 24))
        if kind == 1 and (flags & 1):  # PT_LOAD with PF_X
            seg_off, = struct.unpack_from(endian + ("Q" if wide else "I"), data, pos + (8 if wide else 4))
            filesz, = struct.unpack_from(endian + ("Q" if wide else "I"), data, pos + (32 if wide else 16))
            if seg_off < len(data) and filesz > 0:
                take = min(filesz, len(data) - seg_off, remaining)
                if take > 0:
                    chunks.append(data[seg_off:seg_off + take])
                    remaining -= take
                    if remaining <= 0:
                        break
    if chunks:
        return b"".join(chunks)
    return data[64:64 + limit] if len(data) >= 256 else b""


def elf_packed_or_high_entropy(data):
    """Detect UPX-packed or high-entropy (>7.2/8) ELF payloads with suspicious indicators."""
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return False
    has_upx = b"UPX!" in data or (b"UPX0" in data and b"UPX1" in data)
    high_entropy = False
    if not has_upx:
        sample = _elf_exec_sample(data)
        high_entropy = len(sample) >= 256 and _shannon_entropy(sample) > 7.2
    if not (has_upx or high_entropy):
        return False
    content = data.lower()
    suspicious = (
        wx_segment(data)
        or multiple_stores(content)
        or any(marker in content for marker in _ELF_SUSPICIOUS)
    )
    return suspicious


def imds_harvest(content):
    """Detect cloud instance metadata harvesting references in lowercased bytes."""
    return any(host in content for host in _IMDS_HOSTS) and any(k in content for k in _IMDS_KEYWORDS)


def reverse_shell(content):
    """Detect common reverse-shell and LOLBin interactive shell patterns in lowercased bytes."""
    if b"/dev/tcp/" in content:
        return True
    if b"mkfifo" in content and (_MKFIFO_LINE.search(content) or _NETCAT.search(content)):
        return True
    if b"pty.spawn" in content and _PTY_SPAWN.search(content):
        return True
    if b"socat" in content and b"exec:" in content and _SOCAT_EXEC.search(content):
        return True
    return False


def _has_elf_dynamic_table(prefix):
    """Return True if prefix is a well-formed dynamic ELF (executable or shared library)."""
    if (len(prefix) < 64 or not prefix.startswith(b"\x7fELF")
            or prefix[4] not in (1, 2) or prefix[5] not in (1, 2) or prefix[6] != 1):
        return False
    endian = "<" if prefix[5] == 1 else ">"
    wide = prefix[4] == 2
    e_type, = struct.unpack_from(endian + "H", prefix, 16)
    if e_type not in (2, 3):  # ET_EXEC or ET_DYN
        return False
    phoff, = struct.unpack_from(endian + ("Q" if wide else "I"), prefix, 32 if wide else 28)
    phent, phnum = struct.unpack_from(endian + "HH", prefix, 54 if wide else 42)
    if (phent != (56 if wide else 32) or phoff < (64 if wide else 52)
            or phnum > 256 or phoff + phent * phnum > min(len(prefix), 524288)):
        return False
    has_dynamic = False
    has_interp = False
    for pos in range(phoff, phoff + phent * phnum, phent):
        kind, = struct.unpack_from(endian + "I", prefix, pos)
        if kind == 2:  # PT_DYNAMIC
            has_dynamic = True
        elif kind == 3:  # PT_INTERP
            has_interp = True
    return has_dynamic and (has_interp or e_type == 3)


def binary(data):
    """String co-occurrence or ELF layout alone can be benign. Use multiple signals."""
    content = data.lower()
    wx = wx_segment(data)
    if b"memfd_create" in content and (b"fexecve" in content or b"execveat" in content or b"/proc/self/fd/" in content):
        # Standard dynamic system/runtime ELFs (python3, flatpak, libc, systemd,
        # glib, qemu, podman) legitimately reference memfd_create and /proc/self/fd/
        # or fexecve. Require corroboration on well-formed dynamic ELFs.
        corroborated = (
            not _has_elf_dynamic_table(data)
            or wx
            or multiple_stores(content)
            or imds_harvest(content)
            or any(m in content for m in (
                b"/dev/tcp/", b"/api/webhooks/", b"api.telegram.org",
                b"hooks.slack.com", b"/etc/shadow", b"upx!",
            ))
        )
        if corroborated:
            yield "Binary contains indicators of in-memory execution"
    if wx and (
        b"memfd_create" in content or b"/proc/self/fd/" in content
        or (b"mprotect" in content and b"dlopen" in content)
    ):
        yield WX_LOADER
    if elf_packed_or_high_entropy(data):
        yield PACKED_BINARY
    if imds_harvest(content):
        yield IMDS_HARVEST
    if multiple_stores(content) and any(x in content for x in (
        b"curl_easy_perform", b"multipart/form-data", b"net/http.(*client).post",
        b"post /", b"reqwest::", b"senddocument", b"/api/webhooks/",
    )):
        yield SECRET_STORES

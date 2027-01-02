# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v5 — Structured Explanations, Provenance, Sanitization & Rule Mapping.

Pure Layer-1 module (stdlib + `inspection` constants only; zero GTK, zero disk I/O,
zero subprocesses, zero reverse-imports into `hearthprobe` or `scanner`).

Provides:
  - `sanitize_display_text()`: idempotent anti-injection sanitizer stripping ANSI
    escape sequences, escaping Unicode BiDi/invisible controls, neutralizing C0/C1
    control characters and line breaks, and escaping Pango/HTML/XML angle brackets.
  - `SIGNAL_CATALOG`: domain-specific plain-English titles, threat families,
    blast-radius models, benign-context disambiguation, and actionable next steps
    for every HearthProbe Stage 0–4B signal.
  - `extract_provenance()`: parses Stage 0/1/3 view prefixes and polyglot/deobf
    codes into sanitized container/member/carrier/codec provenance chains.
  - `explain_coverage_limits()`: translates bounded parser/resource limits into
    clear coverage-gap explanations.
  - `explain_scan_result()`: builds the full structured `explanation` dictionary
    attached to `hearthprobe.scan_bytes()` results.
  - `map_review_reasons()`: maps fused HearthProbe signals to granular canonical
    `inspection.PROBE_*` review reasons (preventing opaque `probe.capability` collapse).
"""

from __future__ import annotations

import re
from typing import Any

import inspection

# ---------------------------------------------------------------------------
# Shared Constants & Ordering Scales
# ---------------------------------------------------------------------------
STAGE1_PRIMARY_CODES: frozenset[str] = frozenset({
    "obf.xor_single_byte_recovered",
    "obf.xor_multibyte_recovered",
    "obf.deep_nested_encoding",
    "obf.encoded_elf_payload",
})

CONFIDENCE_LABELS: dict[str, str] = {
    "T0": "Clean",
    "T1": "Low",
    "T2": "Moderate",
    "T3": "High",
    "T4": "Critical",
}

_REVERSIBILITY_RANK: dict[str, int] = {
    "none": 0,
    "reversible": 1,
    "partially_reversible": 2,
    "difficult_to_reverse": 3,
    "irreversible_without_backup": 4,
}

_PRIVILEGE_RANK: dict[str, int] = {
    "none": 0,
    "user_session": 1,
    "build_or_dev_environment": 2,
    "container_or_host": 3,
    "kernel_or_root": 4,
}

_PERSISTENCE_RANK: dict[str, int] = {
    "none": 0,
    "session_or_login": 1,
    "system_wide": 2,
    "kernel_resident": 3,
}

# ---------------------------------------------------------------------------
# Strict Anti-Injection Display Sanitizer
# ---------------------------------------------------------------------------
_HAS_ANSI_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
# Bounded O(n) ECMA-48 string sequences (OSC/DCS/SOS/PM/APC, 7-bit & 8-bit C1):
# terminated by BEL, 7-bit ST (ESC \), or 8-bit ST (0x9C).
_ANSI_STR_TERM_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]{0,4096}(?:\x07|\x1b\\|\x9c)"
)
# Unterminated ECMA-48 string sequences: strip printable ASCII command payload.
_ANSI_STR_UNTERM_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[\x20-\x7e]*"
)
# 7-bit CSI (ESC [) and 8-bit C1 CSI (0x9B)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ANSI_ESC2_RE = re.compile(r"\x1b[ -/]*[@-Z\\-_~]")
_BIDI_AND_INVIS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_AMP_UNESCAPED_RE = re.compile(r"&(?!(?:amp|lt|gt);)")
_LINEBREAK_RE = re.compile(r"[\r\n\t\u2028\u2029]+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_MULTI_SPACE_RE = re.compile(r" {2,}")

# Provenance parsing patterns (match both raw and sanitized detail prefixes)
_BRACKET_PREFIX_RE = re.compile(r"^\[([^\]]{1,512})\]\s*")
_STAGE1_LAYER_RE = re.compile(r"stage1_layer:([a-zA-Z0-9_.:+-]{1,64})")
_COMPRESSED_CODEC_RE = re.compile(
    r"\b((?:b64|base64|b85|a85|b32|hex)\+(?:zlib|gzip|bz2|xz|lzma))\b",
    re.IGNORECASE,
)
_KNOWN_DECODE_TOKENS: tuple[str, ...] = (
    "b64decode", "base64", "b85decode", "a85decode", "b32decode",
    "zlib", "gzip", "lzma", "bz2", "fromhex", "xor",
)
_CODEC_LAYER_NAMES: frozenset[str] = frozenset({
    "gzip", "gz", "bz2", "bzip2", "xz", "lzma", "zstd", "zst", "zlib", "deflate",
})
_CONTAINER_PREFIXES: tuple[str, ...] = ("zip:", "tar:", "ar:", "cpio:", "deb:", "whl:", "jar:")
_CARRIER_PREFIXES: tuple[str, ...] = ("png_", "jpeg_", "jpg_", "gif_", "pdf_")
_RECOVERED_TOKENS: frozenset[str] = frozenset({
    "stage3_recovered", "ebpf_strings", "rodata_xor", "pyc_consts",
    "jvm_consts", "lua_consts", "wasm_strings",
})


def sanitize_display_text(value: Any, *, max_len: int | None = None) -> str:
    """Sanitize untrusted text for safe display in logs, CLI, JSON, and GTK/Pango.

    Idempotent: strips ECMA-48 7-bit/8-bit ANSI escape sequences (CSI/OSC/DCS/APC/PM/SOS),
    escapes Unicode BiDi/invisible/Tag controls as `[U+XXXX]`, collapses line breaks into
    spaces, removes C0/C1 control bytes and lone UTF-16 surrogates (`U+D800–U+DFFF`), and
    escapes `&`, `<`, `>` as `&amp;`, `&lt;`, `&gt;` so attacker strings never forge terminal
    output, log lines, or Pango/XML/HTML markup.
    """
    if value is None:
        return ""
    text = str(value)
    if _HAS_ANSI_RE.search(text):
        text = _ANSI_STR_TERM_RE.sub("", text)
        text = _ANSI_CSI_RE.sub("", text)
        text = _ANSI_STR_UNTERM_RE.sub("", text)
        text = _ANSI_ESC2_RE.sub("", text)
        text = text.replace("\x1b", "")
    text = _BIDI_AND_INVIS_RE.sub(lambda m: f"[U+{ord(m.group(0)):04X}]", text)
    text = _LINEBREAK_RE.sub(" ", text)
    text = _CTRL_RE.sub("", text)
    if "&" in text:
        text = _AMP_UNESCAPED_RE.sub("&amp;", text)
    if "<" in text:
        text = text.replace("<", "&lt;")
    if ">" in text:
        text = text.replace(">", "&gt;")
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    if max_len is not None and max_len > 0 and len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        cut = text[: max_len - 3].rstrip()
        # Avoid slicing in the middle of an `&amp;`, `&lt;`, or `&gt;` entity
        amp = cut.rfind("&")
        if amp != -1 and amp >= len(cut) - 4:
            cut = cut[:amp].rstrip()
        return cut + "..."
    return text


# ---------------------------------------------------------------------------
# Signal Knowledge Archetypes & Comprehensive Signal Catalog
# ---------------------------------------------------------------------------
def _br(
    domains: tuple[str, ...],
    reversibility: str,
    privilege_scope: str,
    persistence_scope: str,
    *,
    data_exposure: bool = False,
    network_egress: bool = False,
) -> dict[str, Any]:
    return {
        "domains": domains,
        "reversibility": reversibility,
        "privilege_scope": privilege_scope,
        "persistence_scope": persistence_scope,
        "data_exposure": data_exposure,
        "network_egress": network_egress,
    }


_ARCHETYPES: dict[str, dict[str, Any]] = {
    "cred_exfil": {
        "family": "Credential theft",
        "mitre": "T1552+T1041",
        "blast_radius": _br(
            ("credentials", "network_egress", "user_accounts"),
            "difficult_to_reverse", "user_session", "none",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "Credential migration utilities, cloud CLI sync scripts, or authorized security "
            "audits can match this pattern if they read secret files and make outbound HTTP requests."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it unless you recognize its publisher and purpose.",
            "If the file may have executed, rotate exposed SSH keys, cloud credentials, and API tokens from a separate trusted device.",
            "Review recent account sign-in sessions and revoke unexpected sessions or keys.",
        ),
    },
    "dns_exfil": {
        "family": "Covert DNS exfiltration",
        "mitre": "T1048.003+T1552",
        "blast_radius": _br(
            ("credentials", "network_egress", "dns_channel"),
            "difficult_to_reverse", "user_session", "none",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "DNS diagnostic tools or authorized red-team simulations can encode values into "
            "DNS queries, though pairing that with local credential paths is rarely legitimate."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it immediately.",
            "Inspect local resolver or firewall DNS query logs for unusual encoded subdomain lookups.",
            "If the script ran, rotate local SSH, cloud, and application secrets from a separate trusted device.",
        ),
    },
    "ransomware": {
        "family": "Stealth ransomware",
        "mitre": "T1486",
        "blast_radius": _br(
            ("user_files", "data_availability", "filesystem"),
            "irreversible_without_backup", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Encrypted backup utilities, vault migration scripts, or batch file encryption tools "
            "can walk directories and rewrite files when explicitly run by the user."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it before running anything in this folder.",
            "Verify that offline or immutable backups of Documents and project files are intact.",
            "If unexpected file changes are already occurring, disconnect from the network and review Activity immediately.",
        ),
    },
    "reverse_shell": {
        "family": "Interactive reverse shell",
        "mitre": "T1059.004",
        "blast_radius": _br(
            ("remote_control", "code_execution", "network_egress"),
            "partially_reversible", "user_session", "none",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "Authorized penetration-testing scripts, CTF challenges, or remote rescue helpers "
            "sometimes contain reverse-shell snippets."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it unless you explicitly authored it for an authorized test.",
            "Check active outbound network connections and running shells if you suspect it was executed.",
            "Review startup entries and SSH authorized_keys for follow-on access.",
        ),
    },
    "staged_remote_exec": {
        "family": "Staged remote execution",
        "mitre": "T1059+T1105",
        "blast_radius": _br(
            ("code_execution", "network_egress"),
            "partially_reversible", "user_session", "none",
            data_exposure=False, network_egress=True,
        ),
        "benign_context": (
            "Software bootstrap installers (such as curl-to-sh install scripts) and developer "
            "setup snippets frequently download and run remote scripts."
        ),
        "next_steps": (
            "Do not run the script directly; inspect the remote URL and publisher in a plain text viewer.",
            "Prefer signed distribution packages or download the target script separately and inspect it before running.",
            "Quarantine the file if you did not expect a remote installer.",
        ),
    },
    "obfuscated_exec": {
        "family": "Multi-layer obfuscation",
        "mitre": "T1027+T1059",
        "blast_radius": _br(
            ("code_execution", "evasion"),
            "partially_reversible", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Self-extracting installers, bundled license checks, or code generators occasionally "
            "decode embedded blobs before executing them."
        ),
        "next_steps": (
            "Keep the file closed until you verify its publisher and understand why its payload is encoded.",
            "Inspect the decoded intent or compare the file against an upstream source repository.",
            "Quarantine the file if its source or obfuscation is unexpected.",
        ),
    },
    "fileless": {
        "family": "Fileless in-memory execution",
        "mitre": "T1620",
        "blast_radius": _br(
            ("code_execution", "memory_evasion"),
            "difficult_to_reverse", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "JIT runtimes, sandboxing frameworks, and specialized container loaders occasionally "
            "use memfd_create or direct syscalls for legitimate memory-backed execution."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it unless it belongs to a known runtime or container tool you installed.",
            "Check running processes for anonymous memory-backed executables (memfd:) if the file may have run.",
            "Verify the file digest against the upstream publisher before trusting it.",
        ),
    },
    "rootkit": {
        "family": "Userland rootkit",
        "mitre": "T1014+T1574.006",
        "blast_radius": _br(
            ("process_hiding", "library_interception", "host_integrity"),
            "difficult_to_reverse", "kernel_or_root", "system_wide",
            data_exposure=True, network_egress=False,
        ),
        "benign_context": (
            "Performance profilers, memory allocators, compatibility shims, and debugging "
            "wrappers sometimes intercept library symbols using LD_PRELOAD and dlsym(RTLD_NEXT)."
        ),
        "next_steps": (
            "Keep the file closed and quarantine it unless you explicitly built or installed a known profiler or shim.",
            "Check /etc/ld.so.preload and shell startup profiles for unexpected LD_PRELOAD or LD_AUDIT entries.",
            "If unexpected library hooking is active on the host, run an offline scan from trusted recovery media.",
        ),
    },
    "persistence": {
        "family": "Linux persistence",
        "mitre": "T1543",
        "blast_radius": _br(
            ("persistence", "startup_configuration", "host_integrity"),
            "partially_reversible", "user_session", "session_or_login",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "System administration scripts, package post-install hooks, and desktop app installers "
            "legitimately register systemd units, udev rules, autostart launchers, or git hooks."
        ),
        "next_steps": (
            "Inspect the target startup, generator, udev, SSH, or hook path before running this file.",
            "Verify whether you recently installed software that legitimately requires automatic launch.",
            "Remove any unauthorized startup or hook files and quarantine this file if unexpected.",
        ),
    },
    "supply_chain": {
        "family": "Supply-chain hook",
        "mitre": "T1195.002",
        "blast_radius": _br(
            ("build_pipeline", "code_execution", "developer_environment"),
            "partially_reversible", "build_or_dev_environment", "none",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "Build scripts (Makefile, setup.py, package.json, build.rs) sometimes fetch toolchains "
            "or run setup commands during compilation, though piping remote content to a shell is high risk."
        ),
        "next_steps": (
            "Do not build, install, or open this repository in an auto-build tool until you inspect its build recipe.",
            "Verify the repository URL, commit history, and package maintainer against the official upstream project.",
            "Run untrusted builds only inside a disposable, network-isolated container or sandbox.",
        ),
    },
    "agent_hijack": {
        "family": "AI agent hijacking",
        "mitre": "T1059+T1195",
        "blast_radius": _br(
            ("ai_agent", "code_execution", "developer_environment"),
            "partially_reversible", "build_or_dev_environment", "none",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "Security documentation or prompt-injection test fixtures can contain hidden comments "
            "or example shell commands inside Markdown or agent configuration files."
        ),
        "next_steps": (
            "Open the file only in a plain text viewer and inspect hidden comments, Unicode overrides, and tool directives.",
            "Do not let an AI coding assistant or IDE agent ingest this directory until suspicious instructions are removed.",
            "Verify the repository source and quarantine the file if it came from an untrusted third party.",
        ),
    },
    "ebpf_implant": {
        "family": "eBPF kernel implant",
        "mitre": "T1014",
        "blast_radius": _br(
            ("kernel_integrity", "process_hiding", "syscall_tampering"),
            "difficult_to_reverse", "kernel_or_root", "kernel_resident",
            data_exposure=True, network_egress=True,
        ),
        "benign_context": (
            "Kernel observability agents, tracing suites, and Linux security tools compile eBPF "
            "objects, though combining kprobes with write/override helpers requires strict verification."
        ),
        "next_steps": (
            "Keep the file closed and do not load it into the kernel unless verified from a signed distribution package.",
            "Ask an administrator to audit currently loaded kernel programs with bpftool if compromise is suspected.",
            "If an unauthorized kernel implant may have loaded, disconnect from the network and run an offline scan.",
        ),
    },
    "binary_implant": {
        "family": "Binary or bytecode implant",
        "mitre": "T1027.002",
        "blast_radius": _br(
            ("code_execution", "host_integrity"),
            "difficult_to_reverse", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Statically linked binaries, UPX-compressed utilities, custom language runtimes, or "
            "compiled game/security tools can exhibit packing, unusual segments, or raw syscalls."
        ),
        "next_steps": (
            "Keep the binary closed and compare its SHA-256 digest against the official publisher release.",
            "Check whether the binary comes from a trusted signed distribution package or known build.",
            "Quarantine the file if its origin or packing is unexpected.",
        ),
    },
    "polyglot": {
        "family": "Polyglot or disguised container",
        "mitre": "T1027.009",
        "blast_radius": _br(
            ("file_masquerading", "embedded_payload"),
            "reversible", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Self-extracting installers (AppImage, makeself), firmware bundles, or deliberately "
            "crafted CTF/research test files can combine two file formats in one file."
        ),
        "next_steps": (
            "Keep the file closed; do not open or extract it as an ordinary image or document.",
            "Confirm with the sender whether an embedded executable or archive was expected.",
            "Quarantine the file if you expected an ordinary document, picture, or plain archive.",
        ),
    },
    "archive_traversal": {
        "family": "Archive path traversal",
        "mitre": "T1036",
        "blast_radius": _br(
            ("filesystem", "extraction_boundary", "persistence"),
            "partially_reversible", "user_session", "session_or_login",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Some legacy or misconfigured backup archives contain relative parent-directory paths, "
            "though safe archives should never target paths outside the extraction folder."
        ),
        "next_steps": (
            "Do not extract this archive; path traversal entries can overwrite startup or config files.",
            "Inspect the archive member listing without extracting, or quarantine the archive.",
            "Request a clean archive rebuilt without parent-directory (`..`) or absolute paths.",
        ),
    },
    "archive_creds": {
        "family": "Credential store archive",
        "mitre": "T1560+T1552",
        "blast_radius": _br(
            ("credentials", "archive_collection"),
            "reversible", "user_session", "none",
            data_exposure=True, network_egress=False,
        ),
        "benign_context": (
            "Personal workstation migrations and home-directory backups often bundle SSH, GPG, "
            "browser, or cloud configuration directories together."
        ),
        "next_steps": (
            "Confirm whether you intentionally created or received this credential backup.",
            "If unexpected, quarantine the archive and verify no unauthorized script collected your credentials.",
            "Store legitimate credential backups encrypted and remove unneeded copies from Downloads or /tmp.",
        ),
    },
    "statistical_unknown": {
        "family": "Statistical anomaly",
        "mitre": "T1027+T1059",
        "blast_radius": _br(
            ("code_execution", "evasion"),
            "partially_reversible", "user_session", "none",
            data_exposure=False, network_egress=False,
        ),
        "benign_context": (
            "Heavily minified scripts, generated lookup tables, or custom data-decoder scripts "
            "can show high entropy paired with dynamic evaluation constructs."
        ),
        "next_steps": (
            "Keep the file closed until you verify its origin and inspect why it uses high-entropy dynamic decoding.",
            "Compare the file against a readable upstream source repository if one exists.",
            "Quarantine the file if it arrived unexpectedly or lacks a verifiable publisher.",
        ),
    },
}


def _entry(
    archetype: str,
    title: str,
    summary_phrase: str,
    *,
    mitre: str | None = None,
    family: str | None = None,
) -> dict[str, Any]:
    base = _ARCHETYPES[archetype]
    return {
        "title": title,
        "family": family or base["family"],
        "mitre": mitre or base["mitre"],
        "summary_phrase": summary_phrase,
        "blast_radius": base["blast_radius"],
        "benign_context": base["benign_context"],
        "next_steps": base["next_steps"],
    }


SIGNAL_CATALOG: dict[str, dict[str, Any]] = {
    # Stage 0 — Polyglots, masquerading, carving & archive safety
    "polyglot.ext_magic_masquerade": _entry(
        "polyglot", "File format masquerade",
        "file header does not match its document or image extension", mitre="T1036.007",
    ),
    "polyglot.png_trailing_elf": _entry(
        "polyglot", "PNG image with trailing ELF executable",
        "PNG image carries an appended Linux ELF binary past its IEND trailer",
    ),
    "polyglot.png_trailing_zip": _entry(
        "polyglot", "PNG image with trailing ZIP archive",
        "PNG image carries an appended ZIP archive past its IEND trailer",
    ),
    "polyglot.png_trailing_archive": _entry(
        "polyglot", "PNG image with trailing archive",
        "PNG image carries an appended archive stream past its IEND trailer",
    ),
    "polyglot.png_trailing_overlay": _entry(
        "polyglot", "PNG image with trailing payload overlay",
        "PNG image carries unexpected trailing data past its IEND trailer",
    ),
    "polyglot.jpeg_trailing_elf": _entry(
        "polyglot", "JPEG image with trailing ELF executable",
        "JPEG image carries an appended Linux ELF binary past its EOI marker",
    ),
    "polyglot.jpeg_trailing_zip": _entry(
        "polyglot", "JPEG image with trailing ZIP archive",
        "JPEG image carries an appended ZIP archive past its EOI marker",
    ),
    "polyglot.jpeg_trailing_archive": _entry(
        "polyglot", "JPEG image with trailing archive",
        "JPEG image carries an appended archive past its EOI marker",
    ),
    "polyglot.pdf_appended_zip": _entry(
        "polyglot", "PDF document with appended ZIP archive",
        "PDF document carries an appended ZIP archive after %%EOF",
    ),
    "polyglot.pdf_embedded_elf": _entry(
        "polyglot", "PDF document with embedded ELF binary",
        "PDF document embeds a Linux ELF executable payload",
    ),
    "polyglot.shell_wrapped_elf": _entry(
        "polyglot", "Shell-wrapped ELF executable",
        "shell script wraps an embedded ELF binary payload",
    ),
    "polyglot.elf_embedded_archive_or_script": _entry(
        "polyglot", "ELF binary with embedded archive or script",
        "ELF executable carries an embedded archive or script payload",
    ),
    "polyglot.gif_embedded_script": _entry(
        "polyglot", "GIF image with embedded script",
        "GIF image embeds active script code inside image metadata or comments",
    ),
    "polyglot.zip_eocd_comment_elf": _entry(
        "polyglot", "ZIP comment hiding ELF binary",
        "ZIP archive hides an ELF executable inside its EOCD comment",
    ),
    "polyglot.embedded_elf": _entry(
        "polyglot", "Embedded ELF executable",
        "non-executable carrier embeds a Linux ELF binary",
    ),
    "polyglot.prefixed_zip": _entry(
        "polyglot", "Prefixed ZIP polyglot",
        "ZIP archive is prefixed with another file header or script preamble",
    ),
    "carve.embedded_elf": _entry(
        "polyglot", "Carved embedded ELF binary",
        "embedded ELF binary was carved from a non-zero file offset",
    ),
    "carve.embedded_wasm": _entry(
        "polyglot", "Carved embedded WebAssembly module",
        "embedded WebAssembly module was carved from an inner file offset",
    ),
    "carve.embedded_jvm_class": _entry(
        "polyglot", "Carved embedded Java bytecode class",
        "embedded JVM class bytecode was carved from an inner file offset",
    ),
    "carve.embedded_luac": _entry(
        "polyglot", "Carved embedded Lua bytecode",
        "embedded Lua bytecode was carved from an inner file offset",
    ),
    "archive.path_traversal": _entry(
        "archive_traversal", "Archive path traversal",
        "archive contains member paths attempting to write outside the extraction directory",
    ),
    "archive.private_stores_v2": _entry(
        "archive_creds", "Archive of private credential stores",
        "archive member names match multiple private credential or account stores",
    ),
    # Stage 1 — Deobfuscation & cryptanalysis
    "obf.xor_single_byte_recovered": _entry(
        "obfuscated_exec", "Single-byte XOR encoded payload",
        "single-byte XOR cryptanalysis recovered hidden executable content", mitre="T1027",
    ),
    "obf.xor_multibyte_recovered": _entry(
        "obfuscated_exec", "Multi-byte XOR encoded payload",
        "multi-byte XOR cryptanalysis recovered hidden executable content", mitre="T1027",
    ),
    "obf.deep_nested_encoding": _entry(
        "obfuscated_exec", "Deeply nested multi-layer encoding",
        "multiple stacked encoding or compression layers hid the inner payload", mitre="T1027",
    ),
    "obf.encoded_elf_payload": _entry(
        "obfuscated_exec", "Encoded ELF binary payload",
        "encoded text decoded directly into a Linux ELF executable", mitre="T1027",
    ),
    "obf.compressed_encoded_payload": _entry(
        "obfuscated_exec", "Compressed encoded payload",
        "decoded and decompressed hidden payload layer recovered from script text", mitre="T1027",
    ),
    "obf.exotic_codec_b32": _entry(
        "obfuscated_exec", "Base32-encoded payload",
        "Base32 encoding hid inner script or payload content", mitre="T1132.001",
    ),
    "obf.exotic_codec_b85": _entry(
        "obfuscated_exec", "Base85-encoded payload",
        "Base85 encoding hid inner script or payload content", mitre="T1132.001",
    ),
    "obf.exotic_codec_a85": _entry(
        "obfuscated_exec", "Ascii85-encoded payload",
        "Ascii85 encoding hid inner script or payload content", mitre="T1132.001",
    ),
    "obf.exotic_codec_a85_adobe": _entry(
        "obfuscated_exec", "Adobe Ascii85-encoded payload",
        "Adobe Ascii85 encoding hid inner script or payload content", mitre="T1132.001",
    ),
    "obf.zero_width_chars": _entry(
        "obfuscated_exec", "Hidden zero-width Unicode characters",
        "invisible zero-width or formatting characters obscure script tokens", mitre="T1027.010",
    ),
    "obf.escaped_payload": _entry(
        "obfuscated_exec", "Escape-sequence obfuscated payload",
        "hex, octal, or Unicode escapes hide command tokens", mitre="T1027.010",
    ),
    "obf.shell_var_concat": _entry(
        "obfuscated_exec", "Shell variable concatenation obfuscation",
        "split shell variable concatenation reconstructs hidden commands", mitre="T1027.010",
    ),
    "obf.shell_printf_v": _entry(
        "obfuscated_exec", "Shell printf-v dynamic reconstruction",
        "shell printf -v constructs hidden command text dynamically", mitre="T1027.010",
    ),
    "obf.reversed_string": _entry(
        "obfuscated_exec", "Reversed command string",
        "reversed text conceals high-risk command or payload content", mitre="T1027.010",
    ),
    "obf.caesar_or_rot13": _entry(
        "obfuscated_exec", "ROT13 or Caesar-shifted payload",
        "character rotation cipher conceals command content", mitre="T1027.010",
    ),
    "obf.utf16_encoded_command": _entry(
        "obfuscated_exec", "UTF-16 encoded command",
        "UTF-16 encoded command blob conceals script execution", mitre="T1027.010",
    ),
    # Stage 2 — Abstract Capability Graph (ACG)
    "ACG_COVERT_DNS_EXFIL": _entry(
        "dns_exfil", "Covert DNS credential exfiltration",
        "reads local secrets or credentials and encodes them into outbound DNS lookups",
    ),
    "ACG_CRED_EXFIL": _entry(
        "cred_exfil", "Credential theft & outbound transfer",
        "reads private credential stores or cloud metadata and sends data over the network",
    ),
    "ACG_CRED_REMOTE_EXEC": _entry(
        "cred_exfil", "Credential access with remote execution",
        "combines private credential access with remote payload retrieval and execution",
        mitre="T1552+T1059",
    ),
    "ACG_STAGED_REMOTE_EXEC": _entry(
        "staged_remote_exec", "Staged download-and-execute",
        "downloads remote content and passes it directly into a shell or dynamic evaluator",
    ),
    "ACG_OBFUSCATED_EXEC": _entry(
        "obfuscated_exec", "Decode-and-execute payload",
        "combines payload decoding or decompression with dynamic code execution",
    ),
    "ACG_STEALTH_RANSOMWARE": _entry(
        "ransomware", "Stealth ransomware / bulk file encryption",
        "recursively traverses user directories, encrypts or XOR-transforms files, and deletes or rewrites originals",
    ),
    "ACG_NETWORK_SHELL": _entry(
        "reverse_shell", "Interactive reverse shell",
        "opens an interactive remote command shell over a network socket or pipe",
    ),
    "ACG_FILELESS_MEMFD_EXEC": _entry(
        "fileless", "Fileless in-memory execution",
        "creates an anonymous memory file (memfd) and executes code directly from /proc/self/fd",
    ),
    "ACG_CTYPES_DIRECT_SYSCALL": _entry(
        "fileless", "Direct syscall in-memory loader",
        "invokes raw Linux syscalls via ctypes/FFI to execute payloads without normal disk binaries",
        mitre="T1106+T1620",
    ),
    "ACG_LD_PRELOAD_ROOTKIT": _entry(
        "rootkit", "LD_PRELOAD userland rootkit hook",
        "intercepts libc directory or process APIs via dlsym(RTLD_NEXT) to conceal activity",
    ),
    "ACG_PERSIST_SYSTEMD_GEN": _entry(
        "persistence", "Systemd generator persistence",
        "installs a systemd generator script to achieve automatic execution on boot or login",
        mitre="T1543.002",
    ),
    "ACG_PERSIST_UDEV_RULE": _entry(
        "persistence", "Udev rule persistence",
        "writes a udev RUN+= rule that executes commands when hardware events fire",
        mitre="T1546",
    ),
    "ACG_PERSIST_SSH_PROXYCOMMAND": _entry(
        "persistence", "SSH ProxyCommand persistence",
        "modifies SSH configuration with a ProxyCommand hook that runs commands on SSH use",
        mitre="T1546",
    ),
    "ACG_PERSIST_LOADER_HIJACK": _entry(
        "persistence", "Dynamic linker / PAM persistence",
        "configures LD_PRELOAD, LD_AUDIT, ld.so.preload, or PAM hooks for persistent code loading",
        mitre="T1574.006",
    ),
    "ACG_PERSIST_ENV_DROPIN": _entry(
        "persistence", "Environment drop-in persistence",
        "installs environment.d or shell environment hooks to inject code into future sessions",
        mitre="T1546.004",
    ),
    "ACG_PERSIST_TRANSIENT_LOTL": _entry(
        "persistence", "Transient systemd / D-Bus execution persistence",
        "uses systemd-run, D-Bus, or at/batch to detach persistent background commands",
        mitre="T1543.002",
    ),
    "ACG_PERSIST_DESKTOP_AUTOSTART": _entry(
        "persistence", "Desktop autostart launcher persistence",
        "installs or modifies a .desktop autostart launcher invoking suspicious commands",
        mitre="T1547.013",
    ),
    "ACG_PERSIST_SCHEDULED_LINK": _entry(
        "persistence", "Scheduled task or cron persistence",
        "installs a cron job, systemd timer, or scheduled trigger for recurring execution",
        mitre="T1053.003",
    ),
    "ACG_PERSIST_GIT_HOOK": _entry(
        "persistence", "Git hook persistence",
        "writes an executable Git hook that runs automatically on repository operations",
        mitre="T1546",
    ),
    "ACG_PERSIST_CLASSIC": _entry(
        "persistence", "Startup or login persistence",
        "modifies startup scripts, shell rc files, or service definitions to persist across logins",
        mitre="T1546.004",
    ),
    "ACG_AI_AGENT_HIJACK": _entry(
        "agent_hijack", "AI agent prompt/command hijacking",
        "embeds hidden instructions or command smuggling inside an AI assistant configuration or document",
    ),
    "ACG_SUPPLY_CHAIN_HOOK": _entry(
        "supply_chain", "Build or package supply-chain hook",
        "build recipe, package manifest, or container config executes suspicious commands during setup",
    ),
    # Stage 3 — Binary, eBPF & bytecode analysis
    "ebpf.offensive_implant": _entry(
        "ebpf_implant", "eBPF kernel implant",
        "eBPF object combines kernel hooks with tampering or process-hiding helpers",
    ),
    "elf.raw_syscall_fileless": _entry(
        "fileless", "Raw-syscall fileless ELF loader",
        "ELF machine code invokes inline memfd_create/execveat syscalls without imported symbols",
        mitre="T1620", family="Binary or bytecode implant",
    ),
    "elf.raw_syscall_fileless_net": _entry(
        "fileless", "Raw-syscall fileless network ELF loader",
        "Stripped static ELF combines inline memfd_create, socket, and connect syscalls without symbols",
        mitre="T1620", family="Binary or bytecode implant",
    ),
    "elf.raw_syscall_net_shell": _entry(
        "reverse_shell", "Raw-syscall network shell ELF",
        "ELF machine code performs inline socket/connect/dup2/execve syscalls without libc imports",
        mitre="T1106+T1059.004", family="Binary or bytecode implant",
    ),
    "elf.raw_syscall_injection": _entry(
        "binary_implant", "Raw-syscall process injection ELF",
        "ELF machine code performs inline ptrace or process memory write syscalls", mitre="T1055",
    ),
    "elf.raw_syscall_container_escape": _entry(
        "binary_implant", "Raw-syscall container escape ELF",
        "ELF machine code invokes namespace or mount escape syscalls directly", mitre="T1611",
    ),
    "elf.raw_syscall_kernel_implant": _entry(
        "ebpf_implant", "Raw-syscall kernel module/BPF ELF",
        "ELF machine code invokes raw kernel module or bpf loading syscalls directly", mitre="T1014",
    ),
    "elf.raw_syscall_evasion_primitives": _entry(
        "binary_implant", "Raw-syscall evasion ELF",
        "ELF machine code invokes anti-debug or direct syscall evasion primitives", mitre="T1106",
    ),
    "elf.ia32_compat_syscall_in_x64": _entry(
        "binary_implant", "Mixed 32-bit/64-bit syscall ELF",
        "x86-64 ELF executes legacy int 0x80 compatibility syscalls often used to bypass filters",
        mitre="T1106",
    ),
    "elf.in_memory_exec_loader": _entry(
        "fileless", "In-memory ELF execution loader",
        "starved or non-standard ELF references memfd_create and fexecve/execveat execution APIs",
        mitre="T1620", family="Binary or bytecode implant",
    ),
    "elf.rwx_segment_wx_violation": _entry(
        "binary_implant", "Writable-and-executable ELF segment",
        "ELF binary defines a simultaneous writable and executable (W^X) load segment",
    ),
    "elf.exec_stack_rwx": _entry(
        "binary_implant", "Executable-stack ELF binary",
        "ELF requests an executable stack segment (PT_GNU_STACK RWE)",
    ),
    "elf.rwx_packed_morphology": _entry(
        "binary_implant", "Packed RWX ELF morphology",
        "ELF combines high-entropy sections with writable-executable memory and sparse imports",
    ),
    "elf.entropy_diluted_packed": _entry(
        "binary_implant", "Entropy-diluted packed ELF",
        "ELF hides high-entropy packed payloads behind low-entropy padding blocks",
    ),
    "elf.upx_packed": _entry(
        "binary_implant", "UPX-packed binary with suspicious indicators",
        "UPX-packed ELF carries suspicious runtime or network indicators",
    ),
    "elf.wiped_packer_morphology": _entry(
        "binary_implant", "Tampered/wiped packer ELF",
        "ELF exhibits wiped packer signatures or stripped headers typical of evasive packers",
    ),
    "elf.rc4_sbox_starved_unknown": _entry(
        "binary_implant", "Embedded stream-cipher loader ELF",
        "starved ELF contains inline RC4/cipher initialization morphology",
    ),
    "elf.high_entropy_overlay": _entry(
        "binary_implant", "ELF with high-entropy trailing overlay",
        "ELF binary appends an unauthenticated high-entropy overlay past its declared sections",
    ),
    "elf.dt_audit_hook": _entry(
        "rootkit", "ELF DT_AUDIT/DT_DEPAUDIT linker hook",
        "ELF declares dynamic linker audit hooks that execute custom shared objects at load time",
        mitre="T1574.006",
    ),
    "elf.anomalous_init_array": _entry(
        "binary_implant", "Anomalous ELF .init_array constructor",
        "ELF constructor table points to unusual or out-of-section initialization code",
    ),
    "elf.anomalous_fini_array": _entry(
        "binary_implant", "Anomalous ELF .fini_array destructor",
        "ELF destructor table points to unusual teardown code",
    ),
    "elf.anomalous_pt_interp": _entry(
        "binary_implant", "Non-standard ELF interpreter path",
        "ELF PT_INTERP specifies an unusual dynamic loader path outside standard system locations",
    ),
    "elf.suspicious_rpath": _entry(
        "persistence", "Suspicious ELF RPATH/RUNPATH",
        "ELF embeds a temporary, relative, or hidden library search path enabling DLL/SO hijacking",
        mitre="T1574.006",
    ),
    "elf.hidden_section_encoded_payload": _entry(
        "binary_implant", "Encoded payload in custom ELF section",
        "custom ELF section stores encoded or hidden secondary payloads",
    ),
    "elf.xor_rodata_iocs": _entry(
        "binary_implant", "XOR-obfuscated ELF .rodata indicators",
        "XOR recovery on ELF .rodata uncovered hidden high-risk strings",
    ),
    "elf.masqueraded_document_ext": _entry(
        "polyglot", "ELF masquerading as document",
        "ELF binary uses a document or media filename extension", mitre="T1036.007",
    ),
    "elf.go_implant_capabilities": _entry(
        "binary_implant", "Suspicious Go binary capabilities",
        "Go ELF binary combines high-risk credential, execution, or persistence indicators",
    ),
    "elf.rust_implant_capabilities": _entry(
        "binary_implant", "Suspicious Rust binary capabilities",
        "Rust ELF binary combines high-risk credential, execution, or persistence indicators",
    ),
    "elf.nim_zig_implant_capabilities": _entry(
        "binary_implant", "Suspicious Nim/Zig binary capabilities",
        "Nim or Zig ELF binary combines high-risk execution or loader indicators",
    ),
    "elf.nodejs_sea_pkg_implant": _entry(
        "binary_implant", "Suspicious Node.js bundled executable",
        "Node.js single-executable/pkg bundle carries high-risk script capabilities",
    ),
    "wasm.suspicious_host_implant": _entry(
        "binary_implant", "Suspicious WebAssembly module",
        "WebAssembly module imports or executes suspicious host system capabilities",
    ),
    "pyc.cred_egress_bytecode": _entry(
        "cred_exfil", "Python bytecode credential exfiltration",
        "compiled Python .pyc bytecode references credential stores and network egress",
        family="Binary or bytecode implant",
    ),
    "pyc.suspicious_exec_bytecode": _entry(
        "binary_implant", "Suspicious Python .pyc bytecode",
        "compiled Python bytecode combines decoding with dynamic code execution",
    ),
    "jvm.runtime_exec_implant": _entry(
        "binary_implant", "Suspicious Java bytecode class",
        "Java .class bytecode combines process execution with network or decoding primitives",
    ),
    "lua_bc.exec_cred_implant": _entry(
        "binary_implant", "Suspicious Lua bytecode",
        "compiled Lua bytecode combines execution and credential or network indicators",
    ),
    # Stage 4B — Statistical Unknown Threats
    "stat.unknown_obfuscated_loader": _entry(
        "statistical_unknown", "Statistical obfuscated loader",
        "statistical entropy and AST/token analysis indicates a zero-IOC obfuscated script loader",
        mitre="T1027+T1059",
    ),
    "stat.unknown_custom_cipher_rewrite": _entry(
        "ransomware", "Statistical custom-cipher file rewriter",
        "statistical analysis indicates a custom cipher loop combined with bulk file traversal and rewriting",
        mitre="T1486",
    ),
}


def lookup_signal_info(code: str, stage: str = "") -> dict[str, Any]:
    """Return catalog metadata for any HearthProbe signal code, with safe prefix fallback."""
    if code in SIGNAL_CATALOG:
        return SIGNAL_CATALOG[code]
    if code.startswith("ACG_PERSIST_"):
        return _entry("persistence", "Linux persistence mechanism", "installs or modifies a persistence mechanism")
    if code.startswith("ebpf."):
        return _entry("ebpf_implant", "eBPF kernel implant", "contains high-risk eBPF kernel hooks or helpers")
    if code.startswith(("polyglot.", "carve.")):
        return _entry("polyglot", "Polyglot or embedded payload", "contains an unusual embedded or masqueraded format")
    if code.startswith("archive."):
        return _entry("polyglot", "Suspicious archive structure", "contains suspicious archive metadata or members")
    if code.startswith("obf.") or stage == "stage1":
        return _entry("obfuscated_exec", "Obfuscated payload layer", "contains obfuscated or encoded content")
    if code.startswith("stat.") or stage == "stage4b":
        return _entry("statistical_unknown", "Statistical anomaly", "matches a high-risk statistical obfuscation pattern")
    if stage == "stage3" or code.startswith(("elf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.")):
        return _entry("binary_implant", "Suspicious binary or bytecode", "contains unusual binary or bytecode indicators")
    return _entry(
        "obfuscated_exec",
        "High-risk static capability pattern",
        "combines high-risk static capabilities requiring review",
        mitre="T1059",
        family="Suspicious capability",
    )


# ---------------------------------------------------------------------------
# Provenance Chain Extraction
# ---------------------------------------------------------------------------
def _append_unique(items: list[str], seen: set[str], value: str) -> None:
    clean = sanitize_display_text(value, max_len=200)
    if clean and clean not in seen:
        seen.add(clean)
        items.append(clean)


def _parse_bracket_tag(raw_tag: str, out: list[str], seen: set[str]) -> None:
    tag = sanitize_display_text(raw_tag, max_len=512)
    if not tag:
        return
    parts = [p.strip() for p in tag.split("!") if p.strip()]
    if not parts:
        return
    # Multi-segment `[outer.zip!zip:inner.sh]` -> skip outer filename segment (index 0)
    # and emit structured container/codec/member layers for segments 1..N.
    segments = parts[1:] if len(parts) > 1 else parts
    for seg in segments:
        low = seg.lower()
        if low in _CODEC_LAYER_NAMES:
            _append_unique(out, seen, f"codec:{low}")
        elif low.startswith(_CONTAINER_PREFIXES):
            container, member = seg.split(":", 1)
            _append_unique(out, seen, f"container:{container.lower()}")
            if member.strip():
                _append_unique(out, seen, f"member:{member.strip()}")
        elif low.startswith(_CARRIER_PREFIXES):
            _append_unique(out, seen, f"carrier:{seg}")
        elif "-&gt;" in seg or "->" in seg:
            clean_chain = seg.replace("-&gt;", "+").replace("->", "+")
            _append_unique(out, seen, f"decode:{clean_chain}")
        elif low in _RECOVERED_TOKENS or low.startswith(("stage3_", "section:", "elf_")):
            _append_unique(out, seen, f"recovered:{seg}")
        elif ":" in seg:
            kind, val = seg.split(":", 1)
            _append_unique(out, seen, f"layer:{kind.lower()}:{val.strip()}")
        else:
            _append_unique(out, seen, f"layer:{seg}")


def _extract_signal_provenance(sig: dict[str, Any]) -> list[str]:
    """Extract sanitized provenance steps from a single HearthProbe signal."""
    out: list[str] = []
    seen: set[str] = set()
    code = str(sig.get("code") or "")
    detail = str(sig.get("detail") or "")

    # 1. Leading bracketed Stage 0 / Stage 1 / Stage 3 view prefixes
    rest = detail
    for _ in range(3):
        m = _BRACKET_PREFIX_RE.match(rest)
        if not m:
            break
        _parse_bracket_tag(m.group(1), out, seen)
        rest = rest[m.end() :]

    # 2. Stage 0 polyglot, carved, or archive codes
    if code.startswith("polyglot."):
        _append_unique(out, seen, f"carrier:{code.split('.', 1)[1]}")
    elif code.startswith("carve."):
        _append_unique(out, seen, f"carved:{code.split('.', 1)[1]}")
    elif code.startswith("archive."):
        _append_unique(out, seen, f"container:{code.split('.', 1)[1]}")

    # 3. Stage 1 / Stage 2 deobfuscation & decoding layers
    for m_layer in _STAGE1_LAYER_RE.finditer(detail):
        _append_unique(out, seen, f"decode:{m_layer.group(1)}")
    if code.startswith("obf."):
        m_comp = _COMPRESSED_CODEC_RE.search(detail)
        if m_comp:
            _append_unique(out, seen, f"decode:{m_comp.group(1).lower()}")
        else:
            _append_unique(out, seen, f"decode:{code.split('.', 1)[1]}")
    elif code == "ACG_OBFUSCATED_EXEC":
        low_detail = detail.lower()
        matched_codecs = [tok for tok in _KNOWN_DECODE_TOKENS if tok in low_detail]
        if matched_codecs:
            _append_unique(out, seen, "decode:" + "+".join(matched_codecs[:4]))

    # 4. Stage 3 binary recovery provenance
    if code == "elf.hidden_section_encoded_payload":
        _append_unique(out, seen, "recovered:elf_hidden_section")
    elif code == "elf.xor_rodata_iocs":
        _append_unique(out, seen, "recovered:elf_xor_rodata")
    elif code == "elf.high_entropy_overlay":
        _append_unique(out, seen, "carrier:elf_overlay")
    elif code == "elf.masqueraded_document_ext":
        _append_unique(out, seen, "carrier:masqueraded_document_ext")

    return out


def extract_provenance(signals: list[dict[str, Any]]) -> list[str]:
    """Return a deduplicated, sanitized provenance chain across all fired signals."""
    chain: list[str] = []
    seen: set[str] = set()
    for sig in signals or ():
        if not isinstance(sig, dict):
            continue
        for step in _extract_signal_provenance(sig):
            if step not in seen:
                seen.add(step)
                chain.append(step)
    return chain


# ---------------------------------------------------------------------------
# Coverage-Limit Explanations
# ---------------------------------------------------------------------------
def explain_coverage_limits(limits: list[str] | tuple[str, ...]) -> list[str]:
    """Map HearthProbe limit tags to plain-English coverage-gap explanations."""
    notes: list[str] = []
    seen: set[str] = set()
    for raw in limits or ():
        lim = str(raw or "")
        low = lim.lower()
        if "encrypted" in low:
            msg = "Archive contains encrypted/password-protected entries whose contents could not be inspected."
        elif "ratio_exceeded" in low:
            msg = "Archive decompression ratio exceeded safe limits (possible compression bomb)."
        elif any(k in low for k in ("max_depth", "max_members", "entries_capped", "max_extracted", "max_stage", "max_reentry", "recovered_views_capped")):
            msg = "Archive or nested payload reached HearthProbe's safe nesting depth or member inspection budget."
        elif any(k in low for k in ("unsupported_method", "unsupported_codec", "decoder_unavailable")):
            msg = "Archive uses an unsupported compression method or codec and could not be fully unpacked."
        elif any(k in low for k in ("member_size_capped", "read_capped", "recovered_bytes_capped", "sampled", "stage1:truncated")):
            msg = "File or embedded member exceeded HearthProbe's in-memory inspection budget and was only partially inspected."
        elif any(k in low for k in ("truncated", "bad_header", "bad_magic", "bad_size", "checksum", "malformed", "mismatch", "invalid_", "oob", "directory_incomplete", "end_unverified", "decode_error", "decode_failed", "additional_stream", "trailing_data")):
            msg = "Archive, stream, or container header is truncated, malformed, or corrupted and could not be fully inspected."
        elif "path_traversal_rejected" in low:
            msg = "Archive contained unsafe path-traversal entries that were blocked during inspection."
        elif low == "file:unstable":
            msg = "File changed on disk while being read; rescan the file once writes complete."
        elif low == "file:not_regular":
            msg = "Target is not a regular file and could not be scanned directly."
        elif low.startswith(("file:read_error", "file:short_read")):
            msg = "File could not be fully read due to an I/O error; rescan required."
        else:
            msg = f"Static inspection reached a bounded coverage limit ({sanitize_display_text(lim, max_len=64)})."
        if msg not in seen:
            seen.add(msg)
            notes.append(msg)
    return notes


# ---------------------------------------------------------------------------
# Structured Explanation Builder
# ---------------------------------------------------------------------------
def _split_mitre_ids(raw: str) -> list[str]:
    ids: list[str] = []
    for part in str(raw or "").split("+"):
        tok = sanitize_display_text(part, max_len=32).upper()
        if tok and tok.startswith("T"):
            ids.append(tok)
    return ids


def _aggregate_blast_radius(infos: list[dict[str, Any]]) -> dict[str, Any]:
    if not infos:
        return {
            "affected_domains": [],
            "reversibility": "none",
            "privilege_scope": "none",
            "persistence_scope": "none",
            "data_exposure": False,
            "network_egress": False,
        }
    domains: set[str] = set()
    rev = "none"
    priv = "none"
    pers = "none"
    data_exp = False
    net_egress = False
    for info in infos:
        br = info["blast_radius"]
        domains.update(br["domains"])
        if _REVERSIBILITY_RANK.get(br["reversibility"], 0) > _REVERSIBILITY_RANK.get(rev, 0):
            rev = br["reversibility"]
        if _PRIVILEGE_RANK.get(br["privilege_scope"], 0) > _PRIVILEGE_RANK.get(priv, 0):
            priv = br["privilege_scope"]
        if _PERSISTENCE_RANK.get(br["persistence_scope"], 0) > _PERSISTENCE_RANK.get(pers, 0):
            pers = br["persistence_scope"]
        data_exp = data_exp or bool(br["data_exposure"])
        net_egress = net_egress or bool(br["network_egress"])
    return {
        "affected_domains": sorted(domains),
        "reversibility": rev,
        "privilege_scope": priv,
        "persistence_scope": pers,
        "data_exposure": data_exp,
        "network_egress": net_egress,
    }


def _format_provenance_phrase(provenance: list[str]) -> str:
    if not provenance:
        return ""
    readable: list[str] = []
    for step in provenance[:4]:
        if step.startswith("container:"):
            readable.append(f"{step.split(':', 1)[1]} archive")
        elif step.startswith("member:"):
            readable.append(f"member {step.split(':', 1)[1]}")
        elif step.startswith("codec:"):
            readable.append(f"{step.split(':', 1)[1]} stream")
        elif step.startswith("carrier:"):
            readable.append(step.split(":", 1)[1].replace("_", " "))
        elif step.startswith("decode:"):
            readable.append(f"decoded layer {step.split(':', 1)[1]}")
        elif step.startswith("recovered:"):
            readable.append(f"recovered {step.split(':', 1)[1].replace('_', ' ')}")
        else:
            readable.append(step)
    return " via " + " \u2192 ".join(readable)


def explain_scan_result(result: dict[str, Any]) -> dict[str, Any]:
    """Build a structured, sanitized, plain-English explanation for a HearthProbe result."""
    detected = bool(result.get("detected", False))
    raw_tier = str(result.get("tier") or ("T1" if detected else "T0")).upper()
    tier = raw_tier if raw_tier in CONFIDENCE_LABELS else ("T1" if detected else "T0")
    confidence = CONFIDENCE_LABELS[tier]
    signals = [s for s in (result.get("signals") or ()) if isinstance(s, dict)]
    limits = list(result.get("limits") or ())
    coverage_context = explain_coverage_limits(limits)
    provenance = extract_provenance(signals)

    if not detected:
        if coverage_context:
            summary = (
                "No threats were detected in the inspected portion of this file, "
                "but static coverage was incomplete due to format or resource limits."
            )
            next_steps = [
                "Verify the file's source before opening or extracting it.",
                coverage_context[0],
                "If this is a trusted encrypted or nested archive, extract it safely in an isolated folder and scan the contents.",
            ]
        else:
            summary = "No static threat indicators were detected in this file."
            next_steps = ["No action needed based on static inspection."]
        return {
            "summary": summary,
            "tier": tier,
            "confidence": confidence,
            "threat_families": [],
            "provenance": provenance,
            "blast_radius": _aggregate_blast_radius([]),
            "mitre_techniques": [],
            "benign_context": (
                "Clean static result; ordinary files without high-risk capabilities return T0."
                if not coverage_context
                else "Coverage limits can happen on legitimate encrypted, large, or deeply nested archives."
            ),
            "next_steps": next_steps,
            "coverage_context": coverage_context,
            "findings_breakdown": [],
        }

    # Detected file — sort by severity descending while preserving deterministic tie-breaking
    ordered = sorted(
        signals,
        key=lambda s: (-float(s.get("severity", 0.0)), str(s.get("stage", "")), str(s.get("code", ""))),
    )

    infos: list[dict[str, Any]] = []
    threat_families: list[str] = []
    seen_families: set[str] = set()
    mitre_set: set[str] = set()
    breakdown: list[dict[str, Any]] = []

    for sig in ordered[:24]:
        code = sanitize_display_text(sig.get("code", ""), max_len=96)
        stage = sanitize_display_text(sig.get("stage", ""), max_len=24)
        info = lookup_signal_info(code, stage)
        infos.append(info)
        fam = info["family"]
        if fam not in seen_families:
            seen_families.add(fam)
            threat_families.append(fam)
        sig_mitre = _split_mitre_ids(str(sig.get("mitre") or "")) or _split_mitre_ids(info["mitre"])
        mitre_set.update(sig_mitre)
        sig_prov = _extract_signal_provenance(sig)
        breakdown.append({
            "code": code,
            "title": info["title"],
            "stage": stage,
            "mitre": ", ".join(sig_mitre),
            "summary": info["summary_phrase"],
            "provenance": sig_prov,
        })

    if infos:
        top = infos[0]
        prov_suffix = _format_provenance_phrase(provenance)
        extra_titles = [inf["title"] for inf in infos[1:] if inf["title"] != top["title"]]
        extra_clause = f" Also flagged: {extra_titles[0]}." if extra_titles else ""
        label_prefix = f"{confidence} finding" if tier == "T4" else f"{confidence}-confidence finding"
        summary = (
            f"{label_prefix} ({tier}): {top['title']} — "
            f"{top['summary_phrase']}{prov_suffix}.{extra_clause}"
        )
        benign_context = top["benign_context"]
        next_steps = list(top["next_steps"])
        if coverage_context:
            next_steps.append(
                "Note: inspection coverage was incomplete; verify the source and rescan any extracted contents."
            )
    else:
        summary = (
            f"{confidence}-confidence finding ({tier}): elevated static risk indicators detected; "
            "verify the file's publisher and expected purpose before running it."
        )
        benign_context = (
            "Unusual installers, developer scripts, or custom binaries can trigger general static risk thresholds."
        )
        next_steps = [
            "Keep the file closed until you verify its publisher and expected purpose.",
            "Compare the file against a trusted upstream copy or quarantine it if unexpected.",
        ]
        mitre_set.add("T1059")

    return {
        "summary": sanitize_display_text(summary, max_len=480),
        "tier": tier,
        "confidence": confidence,
        "threat_families": threat_families,
        "provenance": provenance,
        "blast_radius": _aggregate_blast_radius(infos),
        "mitre_techniques": sorted(mitre_set),
        "benign_context": benign_context,
        "next_steps": next_steps,
        "coverage_context": coverage_context,
        "findings_breakdown": breakdown,
    }


# ---------------------------------------------------------------------------
# Granular Canonical Review-Reason Mapping
# ---------------------------------------------------------------------------
_EXACT_REASON_MAP: dict[str, str] = {
    "ACG_COVERT_DNS_EXFIL": inspection.PROBE_DNS_EXFIL,
    "ACG_CRED_EXFIL": inspection.PROBE_CRED_EXFIL,
    "ACG_CRED_REMOTE_EXEC": inspection.PROBE_CRED_EXFIL,
    "ACG_STEALTH_RANSOMWARE": inspection.PROBE_RANSOMWARE,
    "stat.unknown_custom_cipher_rewrite": inspection.PROBE_RANSOMWARE,
    "ACG_NETWORK_SHELL": inspection.PROBE_REVERSE_SHELL,
    "ACG_FILELESS_MEMFD_EXEC": inspection.PROBE_FILELESS,
    "ACG_CTYPES_DIRECT_SYSCALL": inspection.PROBE_FILELESS,
    "ACG_LD_PRELOAD_ROOTKIT": inspection.PROBE_ROOTKIT,
    "ACG_SUPPLY_CHAIN_HOOK": inspection.PROBE_SUPPLY_CHAIN,
    "ACG_AI_AGENT_HIJACK": inspection.PROBE_AGENT_HIJACK,
    "ACG_OBFUSCATED_EXEC": inspection.PROBE_DECODE_EXEC,
    "ACG_STAGED_REMOTE_EXEC": inspection.PROBE_FETCH_EXEC,
    "archive.path_traversal": inspection.PROBE_ARCHIVE_TRAVERSAL,
    "archive.private_stores_v2": inspection.ARCHIVE_NAMES,
}


def map_review_reasons(result: dict[str, Any]) -> list[str]:
    """Map a fused HearthProbe result to granular canonical `inspection.SIGNALS` reasons."""
    if not result.get("detected"):
        return []

    reasons: list[str] = []
    for sig in result.get("signals", ()):
        if not isinstance(sig, dict):
            continue
        code = str(sig.get("code") or "")
        stage = str(sig.get("stage") or "")

        reason = _EXACT_REASON_MAP.get(code)
        if reason is None:
            if code.startswith("ACG_PERSIST_"):
                reason = inspection.PROBE_PERSISTENCE
            elif code.startswith("ebpf."):
                reason = inspection.PROBE_EBPF_IMPLANT
            elif code.startswith(("polyglot.", "carve.", "archive.")) or stage == "stage0":
                reason = inspection.PROBE_POLYGLOT
            elif code.startswith("stat.") or stage == "stage4b":
                reason = inspection.PROBE_UNKNOWN
            elif stage == "stage3" or code.startswith(("elf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.")):
                reason = inspection.PROBE_BINARY
            elif stage == "stage1" or code.startswith("obf."):
                if code not in STAGE1_PRIMARY_CODES:
                    continue  # A corroborating syntax hint is not a separate warning.
                reason = inspection.PROBE_OBFUSCATION
            else:
                reason = inspection.PROBE_CAPABILITY

        if reason not in reasons:
            reasons.append(reason)

    if not reasons:
        reasons.append(inspection.PROBE_CAPABILITY)
    return reasons


__all__ = [
    "CONFIDENCE_LABELS",
    "SIGNAL_CATALOG",
    "STAGE1_PRIMARY_CODES",
    "explain_coverage_limits",
    "explain_scan_result",
    "extract_provenance",
    "lookup_signal_info",
    "map_review_reasons",
    "sanitize_display_text",
]

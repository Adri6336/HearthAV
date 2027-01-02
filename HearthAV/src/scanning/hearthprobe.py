#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v4 — Unified Multi-Stage Static Threat Detection Engine.

Orchestrates:
  - Stage 0 (`stage0_containers.py`): Multi-offset magic carving, triple polyglot
    detection (ELF+ZIP/script, GIF89a, PNG, JPEG, PDF), and anti-DoS bounded
    in-memory container unpacking (ZIP/ZIP64, TAR, GZIP, BZ2, XZ, AR/.deb, CPIO).
  - Stage 1 (`stage1_deobfuscate.py`): Gapless anchor windowing, O(n) normalization
    & constant folding, recursive multi-codec unwrapping, and XOR cryptanalysis.
  - Stage 2 (`stage2_acg.py`): Language-agnostic Abstract Capability Graph (ACG),
    exotic language/LOTL support (Scheme, m4, systemd-run/D-Bus, .desktop, GJS),
    general documentation prose FP disambiguation & compositional taint algebra.
  - Stage 3 (`stage3_binary.py`): Deep zero-symbol ELF/eBPF/bytecode analysis,
    inter-procedural syscall trampoline & .rodata table slicing, 4 KiB entropy
    dilution resistance, RC4 S-box/starved morphology, PyInstaller MEI, Nim/Zig,
    Node.js SEA/pkg, and anomalous dynamic hooks (DT_AUDIT/.fini_array/execstack).
  - Stage 4B (`stage4_unknown_ml.py`): Calibrated statistical unknown-threat
    obfuscation scorer for zero-IOC scripts.
  - Stage 4 (this module): Calibrated multi-stage evidence fusion, deduplication,
    MITRE ATT&CK attribution, and T0..T4 confidence tiering.

Pure Python 3.10+ stdlib only. Zero code execution, zero disk writes.
"""

from __future__ import annotations

import hashlib
import os
import struct
import time
from pathlib import Path
from typing import Any, Callable

from hearthprobe_containers import has_archive_header, inspect_containers_and_carve
from hearthprobe_deobfuscate import deobfuscate_views
from hearthprobe_acg import analyze_script_acg
from hearthprobe_cross_file import analyze_archive_cross_file, audit_python_pth_hook
from hearthprobe_container_common import audit_keras_zip, audit_onnx_bytes
from hearthprobe_binary import analyze_binary_and_bytecode
from hearthprobe_ml import score_unknown_script_obfuscation
from hearthprobe_explain import (
    STAGE1_PRIMARY_CODES as _STAGE1_PRIMARY_CODES,
    explain_scan_result,
    map_review_reasons as _map_review_reasons,
    sanitize_display_text,
)

# ---------------------------------------------------------------------------
# Hard Engine Resource Budgets (Per File Scan)
# ---------------------------------------------------------------------------
MAX_READ_BYTES = 32 * 1024 * 1024          # 32 MiB safe read cap
MAX_EXTRACTED_VIEWS_ANALYZED = 512         # Max Stage 0 extracted views analyzed
MAX_STAGE1_BUDGET_BYTES = 2 * 1024 * 1024  # 2 MiB total Stage 1 budget across extracted views
MAX_STAGE3_VIEWS = 16                      # Max binary/bytecode views passed to Stage 3
MAX_RECOVERED_VIEWS_PER_BIN = 8            # Max Stage 3 recovered views fed to Stage 1+2
MAX_RECOVERED_VIEW_BYTES = 256 * 1024      # 256 KiB per Stage 3 recovered view

# ---------------------------------------------------------------------------
# MITRE ATT&CK Attribution Map (for Stage 0 & Stage 1 codes; Stage 2/3 include MITRE)
# ---------------------------------------------------------------------------
_MITRE_MAP: dict[str, str] = {
    # Stage 0: Containers, polyglots & carving
    "polyglot.ext_magic_masquerade": "T1036.007",
    "polyglot.png_trailing_elf": "T1027.009",
    "polyglot.png_trailing_zip": "T1027.009",
    "polyglot.png_trailing_overlay": "T1027.009",
    "polyglot.jpeg_trailing_elf": "T1027.009",
    "polyglot.jpeg_trailing_zip": "T1027.009",
    "polyglot.pdf_appended_zip": "T1027.009",
    "polyglot.pdf_embedded_elf": "T1027.009",
    "polyglot.shell_wrapped_elf": "T1027.009",
    "polyglot.elf_embedded_archive_or_script": "T1027.009",
    "polyglot.gif_embedded_script": "T1027.009",
    "polyglot.zip_eocd_comment_elf": "T1027.009",
    "polyglot.embedded_elf": "T1027.009",
    "polyglot.prefixed_zip": "T1027.009",
    "stat.unknown_obfuscated_loader": "T1027+T1059",
    "stat.unknown_custom_cipher_rewrite": "T1486",
    "archive.path_traversal": "T1036",
    "archive.private_stores_v2": "T1560+T1552",
    "carve.embedded_elf": "T1027.009",
    "carve.embedded_wasm": "T1027.009",
    "carve.embedded_jvm_class": "T1027.009",
    "carve.embedded_luac": "T1027.009",
    # Stage 1: Deobfuscation & cryptanalysis
    "obf.zero_width_chars": "T1027.010",
    "obf.escaped_payload": "T1027.010",
    "obf.shell_var_concat": "T1027.010",
    "obf.reversed_string": "T1027.010",
    "obf.utf16_encoded_command": "T1027.010",
    "obf.compressed_encoded_payload": "T1027",
    "obf.encoded_elf_payload": "T1027",
    "obf.exotic_codec_b32": "T1132.001",
    "obf.exotic_codec_b85": "T1132.001",
    "obf.exotic_codec_a85": "T1132.001",
    "obf.exotic_codec_a85_adobe": "T1132.001",
    "obf.xor_single_byte_recovered": "T1027",
    "obf.xor_multibyte_recovered": "T1027",
    "obf.deep_nested_encoding": "T1027",
}

def _map_mitre(code: str, existing: str = "") -> str:
    if existing:
        return existing
    if code in _MITRE_MAP:
        return _MITRE_MAP[code]
    if code.startswith(("polyglot.", "carve.")):
        return "T1027.009"
    if code.startswith("archive."):
        return "T1560"
    if code.startswith("obf."):
        return "T1027"
    return ""


# ---------------------------------------------------------------------------
# Safe File I/O & Format Classification
# ---------------------------------------------------------------------------
def _safe_read_file(path: Path) -> tuple[bytes, int, list[str], str | None]:
    """Use the same pinned-file and stability checks as the desktop scanner."""
    from scan_files import identity_error, regular, stamp

    limits: list[str] = []
    try:
        with regular(path) as fd:
            st = os.fstat(fd)
            remaining = min(st.st_size, MAX_READ_BYTES)
            if st.st_size > remaining:
                limits.append(f"file:read_capped:{MAX_READ_BYTES}")
            chunks: list[bytes] = []
            while remaining:
                chunk = os.read(fd, min(remaining, 1024 * 1024))
                if not chunk:
                    limits.append("file:short_read")
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if identity_error(path, fd, stamp(st)):
                limits.append("file:unstable")
            return b"".join(chunks), st.st_size, limits, None
    except ValueError:
        return b"", 0, ["file:not_regular"], None
    except OSError as exc:
        return b"", 0, [f"file:read_error:{exc.errno}"], str(exc)


def _is_binary_or_bytecode(path: Path, data: bytes) -> bool:
    """Fast O(1) magic check for formats handled by Stage 3 (ELF, WASM, PYC, JVM, Lua)."""
    n = len(data)
    if n < 4:
        return False
    if data[:4] == b"\x7fELF":
        return True
    if n >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00":
        return True
    if n >= 10 and data[:4] == b"\xca\xfe\xba\xbe":
        major = struct.unpack_from(">H", data, 6)[0]
        if 45 <= major <= 85:
            return True
    if data[:4] == b"\x1bLua" or data[:3] == b"\x1bLJ":
        return True
    if n >= 16 and data[2:4] == b"\r\n":
        magic_num = struct.unpack_from("<H", data, 0)[0]
        if 3000 <= magic_num <= 3800 or path.suffix.lower() == ".pyc":
            return True
    return False


_STREAM_TRANSPORT_TAGS = frozenset({"gzip", "gz", "bz2", "bzip2", "xz", "lzma", "zstd", "zst"})
_STREAM_COMP_EXTS = (".gz", ".bz2", ".xz", ".lzma", ".zst", ".zstd")


def _virtual_path_from_view(vname: str, fallback: Path) -> Path:
    """Derive inner virtual filename/path from a Stage 0 view tag for language/manifest hints."""
    if not vname:
        return fallback
    parts = vname.split("!")
    tail = parts[-1]
    if tail.lower() in _STREAM_TRANSPORT_TAGS and len(parts) >= 2:
        # e.g. "bash.1.gz!gzip" -> recover inner "bash.1"
        base = parts[-2]
        if ":" in base:
            base = base.split(":", 1)[1]
        if "@" in base:
            base = base.split("@", 1)[0]
        base_low = base.lower()
        for ext in _STREAM_COMP_EXTS:
            if base_low.endswith(ext) and len(base) > len(ext):
                base = base[: -len(ext)]
                break
        base = base.strip("/")
        return Path(base) if base else fallback
    if ":" in tail:
        tail = tail.split(":", 1)[1]
    if "@" in tail:
        tail = tail.split("@", 1)[0]
    tail = tail.strip("/")
    return Path(tail) if tail else fallback


# ---------------------------------------------------------------------------
# Stage 4: Calibrated Evidence Fusion
# ---------------------------------------------------------------------------
def _fuse_evidence(
    raw_signals: list[dict[str, Any]],
    limits: list[str],
) -> tuple[str, str, float, list[dict[str, Any]], bool]:
    """Deduplicate signals by code, compute calibrated [0.0..10.0] score, tier, and verdict."""
    # Deduplicate by signal code, keeping highest severity (and richest detail on ties)
    dedup: dict[str, dict[str, Any]] = {}
    for sig in raw_signals:
        code = sig["code"]
        prev = dedup.get(code)
        if prev is None or sig["severity"] > prev["severity"]:
            dedup[code] = sig

    all_sigs = list(dedup.values())

    primary: list[dict[str, Any]] = []
    modifiers: list[dict[str, Any]] = []
    for sig in all_sigs:
        if sig["stage"] == "stage1" and sig["code"] not in _STAGE1_PRIMARY_CODES:
            modifiers.append(sig)
        else:
            primary.append(sig)

    if primary:
        base = max(s["severity"] for s in primary)
        extra_primary = min(1.5, 0.5 * (len(primary) - 1))
        stages_hit = {s["stage"] for s in primary}
        cross_stage_bonus = min(0.8, 0.4 * (len(stages_hit) - 1))
        modifier_bonus = min(0.9, 0.3 * len(modifiers))
        score = min(10.0, round(base + extra_primary + cross_stage_bonus + modifier_bonus, 3))
        ordered = sorted(all_sigs, key=lambda s: (-s["severity"], s["stage"], s["code"]))
        emitted_signals = [
            {
                **sig,
                "detail": sanitize_display_text(sig.get("detail", ""), max_len=512),
            }
            for sig in ordered
        ]
    else:
        # Uncorroborated Stage 1 syntactic modifiers remain strictly below threshold (< 1.0)
        # so benign system scripts/stdlib/completions maintain 0.00% FPR.
        score = min(0.75, round(0.25 * len(modifiers), 3)) if modifiers else 0.0
        emitted_signals = []

    if score >= 8.5:
        verdict, tier, detected = "malicious", "T4", True
    elif score >= 6.5:
        verdict, tier, detected = "malicious", "T3", True
    elif score >= 3.5:
        verdict, tier, detected = "review", "T2", True
    elif score >= 1.0:
        verdict, tier, detected = "review", "T1", True
    else:
        detected = False
        tier = "T0"
        verdict = "limit" if limits else "clean"

    return verdict, tier, score, emitted_signals, detected


# ---------------------------------------------------------------------------
# Unified Pipeline Helpers
# ---------------------------------------------------------------------------
_ARCHIVE_MEMBER_FAST_SKIP_ANCHORS: tuple[bytes, ...] = (
    b"http://", b"https://", b"import ", b"import(", b"import{", b"__import__",
    b"eval", b"exec", b"curl", b"wget", b"base64", b"b64", b"b85",
    b"fromhex", b"memfd", b"ptrace", b"systemd", b"ld_", b"gconv", b".ssh", b".aws",
    b".kube", b".gnupg", b"shadow", b"passwd", b"cron", b"autostart", b"proxycommand",
    b"child_process", b"socket", b"subprocess", b"powershell", b"invoke-", b"pwsh",
    b"rot13", b"atob", b"fromchar", b"decompress", b"gzinflate", b"urllib", b"requests",
    b"ctypes", b"net::", b"lwp::", b"uri.open", b"system(", b"popen", b"passthru",
    b"require", b"open(", b"unlink", b"encrypt", b"fernet", b"aes", b"ignore previous",
    b"<script", b"onload=", b"onerror=", b"onclick=", b"onmouseover=",
    b"<foreignobject", b"<?xml-stylesheet", b"data:text/html",
    b"javascript:", b"<!--", b"#!/", b"^", b"|",
    b"`", b"$(", b"%pipe%", b"\\x", b"\\u", b"0x",
)
_ARCHIVE_MEMBER_ALWAYS_SCAN_EXTS = frozenset({
    ".sh", ".bash", ".dash", ".zsh", ".py", ".pyw", ".pl", ".pm", ".rb", ".php",
    ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".vbs", ".lua", ".tcl",
    ".pth", ".service", ".timer", ".desktop", ".hook", ".rules", ".conf", ".preload",
})
_ARCHIVE_PURE_BINARY_ASSET_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mo",
})
_BENIGN_XML_NS_PREFIXES: tuple[bytes, ...] = (
    b"http://www.w3.org/",
    b"https://www.w3.org/",
    b"http://www.mozilla.org/",
    b"http://purl.org/",
    b"http://ns.adobe.com/",
    b"http://www.inkscape.org/",
    b"http://sodipodi.sourceforge.net/",
)


import re as _re

_ARCHIVE_LONG_BLOB_RE = _re.compile(rb"[A-Za-z0-9+/=_-]{40,}")
_ARCHIVE_SKIP_S4B_EXTS = frozenset({".ftl", ".properties", ".css", ".svg", ".dtd", ".po"})


def _has_real_long_encoded_blob(buf: bytes) -> bool:
    """True when a 40+ char token run has encoding mix (not a lowercase hyphenated identifier like Fluent keys)."""
    for m in _ARCHIVE_LONG_BLOB_RE.finditer(buf):
        tok = m.group(0)
        if any(48 <= b <= 57 or 65 <= b <= 90 or b in (43, 47, 61) for b in tok):
            return True
    return False


_ZW_OR_BIDI_UTF8_BYTES: tuple[bytes, ...] = (
    b"\xe2\x80\x8b", b"\xe2\x80\x8c", b"\xe2\x80\x8d", b"\xef\xbb\xbf", b"\xc2\xad",
    b"\xe2\x80\xaa", b"\xe2\x80\xab", b"\xe2\x80\xac", b"\xe2\x80\xad", b"\xe2\x80\xae",
    b"\xe2\x81\xa0", b"\xe2\x81\xa6", b"\xe2\x81\xa7", b"\xe2\x81\xa8", b"\xe2\x81\xa9",
    b"\xef\xb8\x80", b"\xef\xb8\x81", b"\xef\xb8\x82", b"\xef\xb8\x83",
    b"\xef\xb8\x84", b"\xef\xb8\x85", b"\xef\xb8\x86", b"\xef\xb8\x87",
    b"\xef\xb8\x88", b"\xef\xb8\x89", b"\xef\xb8\x8a", b"\xef\xb8\x8b",
    b"\xef\xb8\x8c", b"\xef\xb8\x8d", b"\xef\xb8\x8e", b"\xef\xb8\x8f",
    b"\xf3\xa0\x80", b"\xf3\xa0\x81",
)
_ARCHIVE_LOW_RISK_ASSET_EXTS = frozenset({
    ".ftl", ".dtd", ".properties", ".svg", ".css", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mo", ".po", ".json", ".xml", ".rdf",
})


def _archive_member_has_no_anchors(vpath: Path, vbytes: bytes) -> bool:
    """Fast O(n) pre-screen for extracted archive text members with zero threat anchors."""
    ext = vpath.suffix.lower()
    if ext in _ARCHIVE_MEMBER_ALWAYS_SCAN_EXTS:
        return False
    # Pure binary media/font/locale members already passed Stage 0 polyglot/carve inspection;
    # require matching binary magic AND reject any embedded script/shebang markers before skipping.
    _BIN_ASSET_MAGICS = (
        b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"RIFF",
        b"\x00\x00\x01\x00", b"\x00\x00\x02\x00", b"wOFF", b"wOF2",
        b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf",
        b"\xde\x12\x04\x95", b"\x95\x04\x12\xde",
    )
    if ext in _ARCHIVE_PURE_BINARY_ASSET_EXTS and len(vbytes) <= 262144 and vbytes.startswith(_BIN_ASSET_MAGICS):
        low_b = vbytes.lower()
        if not any(m in low_b for m in (
            b"#!/", b"<script", b"<?php", b"curl ", b"wget ", b"eval(", b"eval ",
            b"exec(", b"exec ", b"python", b"base64", b"onload=", b"javascript:",
        )):
            return True
    max_len = 131072 if ext in _ARCHIVE_LOW_RISK_ASSET_EXTS else 8192
    if len(vbytes) > max_len:
        return False
    # Reject zero-width/BiDi smuggling bytes while allowing legitimate UTF-8 locale prose!
    if any(zw in vbytes for zw in _ZW_OR_BIDI_UTF8_BYTES):
        return False
    if not vbytes.isascii():
        try:
            vbytes.decode("utf-8")
        except UnicodeDecodeError:
            return False
    low = vbytes.lower()
    if ext in _ARCHIVE_LOW_RISK_ASSET_EXTS and (b"http://" in low or b"https://" in low):
        for ns in _BENIGN_XML_NS_PREFIXES:
            if ns in low:
                low = low.replace(ns, b"")
    if any(tok in low for tok in _ARCHIVE_MEMBER_FAST_SKIP_ANCHORS):
        return False
    if any(rev in low for rev in (b"lruc", b"tegw", b"hsab", b"lave", b"cexe", b"46esab")):
        return False
    return not _has_real_long_encoded_blob(vbytes)


def _run_text_pipeline(
    vpath: Path,
    data: bytes,
    raw_size: int,
    collector: list[dict[str, Any]],
    *,
    add_limit: Callable[[str], None] | None = None,
    reentry_queue: list[tuple[str, bytes]] | None = None,
    view_label: str = "",
    decoded_out: list[bytes] | None = None,
) -> None:
    """Run Stage 1 (Deobfuscation) -> Stage 2 (ACG) on a text/script/unknown buffer."""
    s1 = deobfuscate_views(vpath, data)
    prefix = f"[{view_label}] " if view_label else ""

    if add_limit is not None:
        for lim in s1.get("limits", []):
            add_limit(lim)

    if reentry_queue is not None:
        for rtag, rbytes in s1.get("reentry_views", []):
            if len(reentry_queue) >= 8:
                if add_limit is not None:
                    add_limit("engine:max_reentry_views")
                break
            label = f"{view_label}!{rtag}" if view_label else rtag
            reentry_queue.append((label, rbytes))

    for code, sev, detail in s1.get("obfuscation_signals", []):
        collector.append({
            "code": code,
            "severity": float(sev),
            "mitre": _map_mitre(code),
            "detail": f"{prefix}{detail}",
            "stage": "stage1",
        })

    s1_views = s1.get("views", [])
    if not s1_views and data:
        s1_views = [("raw", data)]

    if decoded_out is not None:
        for _stag, _sbytes in s1_views:
            _stag_low = str(_stag).lower()
            if (
                _sbytes
                and _stag_low not in ("raw", "text", "utf8", "head", "tail", "window", "sampled")
                and not _stag_low.startswith(("raw_", "window_", "slice_", "norm", "fold", "gapless_anchors"))
            ):
                decoded_out.append(bytes(_sbytes))

    s2 = analyze_script_acg(vpath, s1_views, raw_size)
    for code, sev, mitre, detail in s2.get("signals", []):
        collector.append({
            "code": code,
            "severity": float(sev),
            "mitre": _map_mitre(code, mitre),
            "detail": f"{prefix}{detail}",
            "stage": "stage2",
        })

    # Stage 4B: Calibrated Statistical Unknown-Threat Obfuscation Scorer (skip non-script l10n/CSS/SVG assets)
    if vpath.suffix.lower() not in _ARCHIVE_SKIP_S4B_EXTS:
        s4b = score_unknown_script_obfuscation(vpath, data)
        for code, sev, mitre, detail in s4b.get("signals", []):
            collector.append({
                "code": code,
                "severity": float(sev),
                "mitre": _map_mitre(code, mitre),
                "detail": f"{prefix}{detail}",
                "stage": "stage4b",
            })


def _run_binary_pipeline(
    vpath: Path,
    data: bytes,
    collector: list[dict[str, Any]],
    *,
    add_limit: Callable[[str], None],
    view_label: str = "",
) -> None:
    """Run Stage 3 (Binary/Bytecode) and feed any recovered_views into Stage 1 + Stage 2."""
    s3 = analyze_binary_and_bytecode(vpath, data)
    prefix = f"[{view_label}] " if view_label else ""

    for lim in s3.get("limits", []):
        add_limit(lim)

    for code, sev, mitre, detail in s3.get("signals", []):
        collector.append({
            "code": code,
            "severity": float(sev),
            "mitre": _map_mitre(code, mitre),
            "detail": f"{prefix}{detail}",
            "stage": "stage3",
        })

    recovered = s3.get("recovered_views", [])
    if not recovered:
        return

    # Feed recovered views (custom sections, decoded section payloads, bytecode constant pools,
    # XOR-recovered .rodata strings, Go/Rust indicators) into Stage 1 + Stage 2!
    combined_for_acg: list[tuple[str, bytes]] = []
    if len(recovered) > MAX_RECOVERED_VIEWS_PER_BIN:
        add_limit("engine:recovered_views_capped")
    for rtag, rbytes in recovered[:MAX_RECOVERED_VIEWS_PER_BIN]:
        if not rbytes:
            continue
        if len(rbytes) > MAX_RECOVERED_VIEW_BYTES:
            add_limit("engine:recovered_bytes_capped")
        clipped = rbytes[:MAX_RECOVERED_VIEW_BYTES]
        combined_for_acg.append((rtag, clipped))

        # Run Stage 1 on recovered views to unwrap nested encodings (e.g. B64 in custom ELF section)
        s1 = deobfuscate_views(vpath, clipped)
        for code, sev, detail in s1.get("obfuscation_signals", []):
            collector.append({
                "code": code,
                "severity": float(sev),
                "mitre": _map_mitre(code),
                "detail": f"{prefix}[{rtag}] {detail}",
                "stage": "stage1",
            })
        for s1_tag, s1_bytes in s1.get("views", []):
            if s1_tag != "raw" and s1_bytes:
                combined_for_acg.append((f"{rtag}:{s1_tag}", s1_bytes))

    if combined_for_acg:
        s2 = analyze_script_acg(vpath, combined_for_acg, len(data))
        for code, sev, mitre, detail in s2.get("signals", []):
            collector.append({
                "code": code,
                "severity": float(sev),
                "mitre": _map_mitre(code, mitre),
                "detail": f"{prefix}[stage3_recovered] {detail}",
                "stage": "stage2",
            })


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
def _handle_pytorch_member_findings(
    f: str, is_ml_container: bool, src_label: str, _push: Any, add_limit: Callable[[str], None] | None,
) -> None:
    if "pytorch.encrypted_member" in f or "pytorch.unreadable_member" in f:
        member_part = f.split(":", 1)[1].lower() if ":" in f else ""
        if is_ml_container or member_part.endswith((".pkl", ".pickle")) or member_part == "data.pkl":
            _push("ml.pickle.unreadable_member", 6.5, f"{src_label} contains encrypted or unreadable member.")
            if add_limit is not None:
                add_limit("ml.pickle.unreadable_member")
    elif "pytorch.pkl_bomb" in f or "pytorch.pkl_oversized" in f:
        _push("ml.pickle.oversized_or_bomb", 7.5, f"{src_label} contains oversized or high-ratio pickle member.")
        if add_limit is not None:
            add_limit("ml.pickle.oversized_or_bomb")
    elif "pytorch.trailing_eocd_overlay" in f and is_ml_container:
        _push("ml.pickle.trailing_overlay", 6.0, f"{src_label} has trailing overlay past ZIP EOCD.")
    elif "pytorch.member_count_limit" in f or "pytorch.multiple_pkl_members" in f:
        _push("ml.pickle.archive_anomaly", 5.5, f"{src_label} exceeds member limit or embeds multiple pickle streams.")


def _process_reentry_views(
    p: Path, reentry_queue: list[tuple[str, bytes]], collected_signals: list[dict[str, Any]],
    _add_limit: Callable[[str], None], stage3_runs: int, stage1_budget: int,
) -> tuple[int, int]:
    """Bounded 1-hop Stage 1 -> Stage 0/3 re-entry for decoded containers and binaries."""
    seen_reentry: set[bytes] = set()
    for rname, rbytes in reentry_queue[:8]:
        if not rbytes or len(rbytes) > 4 * 1024 * 1024:
            continue
        rhash = hashlib.sha256(rbytes).digest()
        if rhash in seen_reentry:
            continue
        seen_reentry.add(rhash)
        rpath = _virtual_path_from_view(rname, p)
        rs0 = inspect_containers_and_carve(rpath, rbytes)
        for lim in rs0.get("limits", []):
            _add_limit(lim)
        for code, sev, detail in rs0.get("signals", []):
            collected_signals.append({"code": code, "severity": float(sev), "mitre": _map_mitre(code), "detail": f"[{rname}] {detail}", "stage": "stage0"})
        stage3_runs, stage1_budget = _dispatch_reentry_item(rpath, rbytes, rname, collected_signals, _add_limit, stage3_runs, stage1_budget)
        for ev_name, ev_bytes in rs0.get("extracted_views", [])[:16]:
            if ev_bytes:
                ev_path = _virtual_path_from_view(ev_name, rpath)
                stage3_runs, stage1_budget = _dispatch_reentry_item(ev_path, ev_bytes, ev_name, collected_signals, _add_limit, stage3_runs, stage1_budget, allow_text=True)
    return stage3_runs, stage1_budget


def _dispatch_reentry_item(
    vpath: Path, vbytes: bytes, label: str, collected_signals: list[dict[str, Any]],
    _add_limit: Callable[[str], None], stage3_runs: int, stage1_budget: int, *, allow_text: bool = False,
) -> tuple[int, int]:
    _run_ml_artifact_checks(vpath, vbytes, collected_signals, add_limit=_add_limit, total_file_size=len(vbytes))
    if _is_binary_or_bytecode(vpath, vbytes):
        if stage3_runs >= MAX_STAGE3_VIEWS:
            _add_limit(f"engine:max_stage3_views:{MAX_STAGE3_VIEWS}")
            return stage3_runs, stage1_budget
        _run_binary_pipeline(vpath, vbytes, collected_signals, add_limit=_add_limit, view_label=label)
        return stage3_runs + 1, stage1_budget
    if allow_text and stage1_budget > 0:
        take = min(len(vbytes), stage1_budget)
        _run_text_pipeline(vpath, vbytes[:take], len(vbytes), collected_signals, add_limit=_add_limit, reentry_queue=None, view_label=label)
        return stage3_runs, stage1_budget - take
    return stage3_runs, stage1_budget


def _emit_pickle_signals(
    findings: list[str],
    collector: list[dict[str, Any]],
    add_limit: Callable[[str], None] | None,
    src_label: str,
    *,
    is_ml_container: bool = True,
) -> None:
    """Surface all high-risk pickle findings into live HearthProbe signals and limits."""
    seen: set[str] = set()

    def _push(code: str, sev: float, detail: str) -> None:
        if code not in seen:
            seen.add(code)
            collector.append({"code": code, "severity": sev, "mitre": "T1059", "detail": detail, "stage": "stage3"})

    for f in findings:
        if "ml.pickle.unsafe_callable_exec" in f:
            _push("ml.pickle.unsafe_callable_exec", 9.0, f"{src_label} invokes non-allowlisted Python callable(s).")
        if "pickle.persid" in f:
            _push("ml.pickle.persid_load", 7.5, f"{src_label} invokes persistent_load (PERSID/BINPERSID).")
        if "pickle.build_setstate_tamper" in f:
            _push("ml.pickle.build_setstate_tamper", 8.5, f"{src_label} combines BUILD with unsafe global or dunder hook.")
        if "pickle.sleepy_gadget:" in f or "pickle.sleepy_token:" in f:
            _push("ml.pickle.sleepy_attr_hook", 8.0, f"{src_label} contains Sleepy-Pickle attribute hook gadget.")
        if "pickle.ext_ref:" in f:
            _push("ml.pickle.extension_registry", 6.5, f"{src_label} uses EXT1/EXT2/EXT4 registry opcodes.")
        if "pickle.dangerous_global:" in f and "ml.pickle.unsafe_callable_exec" not in findings:
            _push("ml.pickle.global_import", 5.5, f"{src_label} imports non-allowlisted Python callable(s).")
        if "pickle.unknown_opcode" in f:
            _push("ml.pickle.unknown_opcode", 6.0, f"{src_label} contains unknown or unsupported opcode before STOP.")
        if "pickle.op_limit_exceeded" in f or "pickle.memo_limit_exceeded" in f or "pickle.stack_limit_exceeded" in f:
            _push("ml.pickle.truncated_stream", 6.5, f"{src_label} opcode walk hit safety limit before STOP.")
            if add_limit is not None:
                add_limit("ml.pickle.truncated_stream")
        _handle_pytorch_member_findings(f, is_ml_container, src_label, _push, add_limit)


def _run_novel_static_checks(
    path: Path, data: bytes, ext: str, is_zip: bool, ml_rules: Any, collector: list[dict[str, Any]],
    add_limit: Callable[[str], None] | None = None,
) -> None:
    pth_sig = audit_python_pth_hook(str(path), data)
    if pth_sig is not None:
        code, sev, mitre, detail = pth_sig
        collector.append({"code": code, "severity": sev, "mitre": mitre, "detail": detail, "stage": "stage2"})
    ml_gaps: list[str] = []
    if is_zip:
        for code, sev, mitre, detail in audit_keras_zip(data, ext=ext, gaps=ml_gaps):
            collector.append({"code": code, "severity": sev, "mitre": mitre, "detail": detail, "stage": "stage3"})
    for code, sev, mitre, detail in audit_onnx_bytes(data, ext=ext, gaps=ml_gaps):
        collector.append({"code": code, "severity": sev, "mitre": mitre, "detail": detail, "stage": "stage3"})
    if add_limit is not None:
        for gap in ml_gaps:
            add_limit(gap)
    if len(data) >= 4096 and ml_rules is not None and ml_rules.detect_entropy_camouflaged_loader(data):
        collector.append({
            "code": "obf.entropy_camouflaged_loader",
            "severity": 7.8,
            "mitre": "T1027",
            "detail": "Buffer combines entropy-camouflaged statistical distribution with dynamic loader/exec sink.",
            "stage": "stage4b",
        })


_SAFETENSORS_HEADER_BAD = (
    "invalid_json_header", "non_object_header", "bad_tensor_entry",
    "bad_dtype", "bad_shape", "bad_offsets",
)


def _scan_st_tail_chunk(
    path: Path, tail: bytes, collector: list[dict[str, Any]], add_limit: Callable[[str], None] | None,
) -> None:
    if len(tail) < 2:
        return
    tlabel = "st_tail"
    s0 = inspect_containers_and_carve(path, tail)
    if add_limit is not None:
        for lim in s0.get("limits", ()):
            add_limit(lim)
    for code, sev, detail in s0.get("signals", ()):
        collector.append({"code": code, "severity": float(sev), "mitre": _map_mitre(code), "detail": f"[{tlabel}] {detail}", "stage": "stage0"})
    if _is_binary_or_bytecode(path, tail):
        _run_binary_pipeline(path, tail, collector, add_limit=add_limit, view_label=tlabel)
    else:
        _run_text_pipeline(path, tail, len(tail), collector, add_limit=add_limit, reentry_queue=None, view_label=tlabel)
    for ivname, ivbytes in s0.get("extracted_views", ())[:16]:
        if len(ivbytes) < 2:
            continue
        ivpath = _virtual_path_from_view(ivname, path)
        lbl = f"{tlabel}!{ivname}"
        _run_ml_artifact_checks(ivpath, ivbytes, collector, add_limit=add_limit, total_file_size=len(ivbytes), scan_tail=False)
        if _is_binary_or_bytecode(ivpath, ivbytes):
            _run_binary_pipeline(ivpath, ivbytes, collector, add_limit=add_limit, view_label=lbl)
        else:
            _run_text_pipeline(ivpath, ivbytes, len(ivbytes), collector, add_limit=add_limit, reentry_queue=None, view_label=lbl)


def _scan_safetensors_tail(
    path: Path, data: bytes, tail_off: int,
    collector: list[dict[str, Any]], add_limit: Callable[[str], None] | None,
) -> None:
    """Scan non-zero unreferenced SafeTensors trailing bytes via Stages 0/1/2/3/ML (no recursion)."""
    raw_tail = data[tail_off:]
    rem = raw_tail.lstrip(b"\x00")
    if len(rem) < 2:
        return
    if len(rem) > 4 * 1024 * 1024:
        chunks = (rem[: 2 * 1024 * 1024], rem[-2 * 1024 * 1024 :])
    else:
        chunks = (rem,)
    for chunk in chunks:
        _scan_st_tail_chunk(path, chunk, collector, add_limit)


def _emit_gguf_and_safetensors(
    res_g: dict[str, Any] | None, res_s: dict[str, Any] | None,
    collector: list[dict[str, Any]], add_limit: Callable[[str], None] | None,
) -> int | None:
    if res_g is not None:
        if add_limit is not None:
            for lim in res_g.get("limits", ()):
                add_limit(lim)
        gg_findings = list(res_g.get("findings", ()))
        if any(f.startswith("gguf.unexpected_version:") for f in gg_findings):
            collector.append({"code": "ml.gguf.unexpected_version", "severity": 4.5, "mitre": "T1499", "detail": "GGUF header reports an unsupported format version.", "stage": "stage3"})
        if "gguf.header_count_anomaly" in gg_findings:
            collector.append({"code": "ml.gguf.header_count_anomaly", "severity": 6.5, "mitre": "T1499", "detail": "GGUF header declares an abnormally large tensor or metadata count.", "stage": "stage3"})
        if any(f.startswith("gguf.jinja2_ssti") for f in gg_findings):
            collector.append({"code": "ml.gguf.jinja_ssti", "severity": 8.5, "mitre": "T1059", "detail": "GGUF metadata/chat template contains Jinja2 SSTI markers.", "stage": "stage3"})
    tail_len: int | None = None
    if res_s is not None:
        if res_s.get("incomplete") and add_limit is not None:
            add_limit("ml.safetensors.truncated_header")
        for f in res_s.get("findings", ()):
            if "overlapping_spans" in f:
                collector.append({"code": "ml.safetensors.span_overlap", "severity": 7.0, "mitre": "T1203", "detail": "Safetensors header declares overlapping tensor byte ranges.", "stage": "stage3"})
            elif "offset_oob" in f or "header_oob" in f:
                collector.append({"code": "ml.safetensors.span_oob", "severity": 7.5, "mitre": "T1203", "detail": "Safetensors tensor span is inverted or extends beyond file bounds.", "stage": "stage3"})
            elif any(tok in f for tok in _SAFETENSORS_HEADER_BAD):
                collector.append({"code": "ml.safetensors.invalid_header", "severity": 6.5, "mitre": "T1203", "detail": f"Safetensors header validation failed ({f[:80]}).", "stage": "stage3"})
            elif "trailing_payload" in f:
                collector.append({"code": "ml.safetensors.trailing_payload", "severity": 8.0, "mitre": "T1027", "detail": "Safetensors file carries embedded pickle/archive/ELF payload past declared tensor data.", "stage": "stage3"})
                tail_len = int(f.rsplit(":", 1)[1]) if ":" in f and f.rsplit(":", 1)[1].isdigit() else tail_len
            elif "trailing_unreferenced_data" in f:
                collector.append({"code": "ml.safetensors.trailing_unreferenced_data", "severity": 4.5, "mitre": "T1027", "detail": "Safetensors file carries unreferenced non-zero trailing data past declared tensor ranges.", "stage": "stage3"})
                tail_len = int(f.rsplit(":", 1)[1]) if ":" in f and f.rsplit(":", 1)[1].isdigit() else tail_len
    return tail_len


def _run_ml_artifact_checks(
    path: Path,
    data: bytes,
    collector: list[dict[str, Any]],
    add_limit: Callable[[str], None] | None = None,
    total_file_size: int | None = None,
    *,
    scan_tail: bool = True,
) -> None:
    """Wire live zero-execution ML artifact auditors (Pickle/PyTorch/Safetensors/GGUF/Keras/ONNX/.pth)."""
    ext = path.suffix.lower()
    is_zip = data.startswith(b"PK\x03\x04")
    is_pickle_magic = len(data) >= 2 and data[0] == 0x80 and data[1] <= 5
    is_safetensors = ext == ".safetensors" or (
        len(data) >= 24
        and data[8:9] == b"{"
        and 16 <= int.from_bytes(data[:8], "little") <= 100 * 1024 * 1024
        and (b'"data_offsets"' in data[8 : min(len(data), 4096)] or b'"__metadata__"' in data[8 : min(len(data), 4096)])
    )
    try:
        import hearthprobe_deep_rules as _ml_rules  # type: ignore[import-not-found]
    except Exception:
        _run_novel_static_checks(path, data, ext, is_zip, None, collector, add_limit)
        return
    _run_novel_static_checks(path, data, ext, is_zip, _ml_rules, collector, add_limit)
    known_gguf = ext == ".gguf"
    is_gguf = known_gguf or _ml_rules._is_gguf_header(data, known_gguf=False)
    known_pickle = ext in (".pkl", ".pickle", ".ckp") or (ext in (".pt", ".ckpt") and is_pickle_magic)
    is_pickle = not is_zip and (known_pickle or _ml_rules._looks_like_pickle_stream(data[:256]))
    if is_pickle:
        res = _ml_rules.audit_pickle_bytes(data, known_pickle=known_pickle)
        _emit_pickle_signals(list(res.get("findings", ())), collector, add_limit, "Pickle stream")
    elif is_zip:
        is_ml = ext in (".pt", ".pth", ".ckpt", ".bin")
        res = _ml_rules.audit_pytorch_zip(data, is_ml_container=is_ml)
        _emit_pickle_signals(list(res.get("findings", ())), collector, add_limit, "PyTorch ZIP pickle member", is_ml_container=is_ml)
    res_g = _ml_rules.audit_gguf_bytes(data, known_gguf=known_gguf) if is_gguf else None
    res_s = _ml_rules.audit_safetensors_bytes(data, total_file_size=total_file_size) if is_safetensors else None
    tail_len = _emit_gguf_and_safetensors(res_g, res_s, collector, add_limit)
    if scan_tail and tail_len and 2 <= tail_len < len(data):
        _scan_safetensors_tail(path, data, len(data) - tail_len, collector, add_limit)


def _primary_archive_skip_flags(
    s0: dict[str, Any], data: bytes, limits: list[str]
) -> tuple[bool, bool]:
    """Return (pure_outer_archive, failed_comp_stream) for primary text-pipeline gating."""
    has_comp_magic = (
        data.startswith((b"PK\x03\x04", b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd"))
        or (len(data) >= 4 and data.startswith(b"BZh") and 49 <= data[3] <= 57)
    )
    has_views = bool(s0.get("extracted_views"))
    pure_outer = has_views and (
        has_comp_magic or data.startswith((b"!<arch>\n", b"070701", b"070702"))
    )
    failed_comp = (
        not has_views
        and has_comp_magic
        and any(lim.startswith("archive:") for lim in limits)
    )
    return pure_outer, failed_comp


def _maybe_add_archive_cred_signal(
    s0: dict[str, Any], collected_signals: list[dict[str, Any]]
) -> None:
    """Corroborate 2+ archive private credential families paired with an active T3+ member threat."""
    cred_fams = s0.get("cred_families") or ()
    high_risk = ("ssh_key", "aws_creds", "firefox_creds", "chromium_creds", "gnupg_priv", "kube_config")
    if (
        len(cred_fams) >= 2
        and any(f in cred_fams for f in high_risk)
        and not any(sig["code"] == "archive.private_stores_v2" for sig in collected_signals)
        and any(sig["stage"] in ("stage2", "stage3") and sig["severity"] >= 6.5 for sig in collected_signals)
    ):
        collected_signals.append({
            "code": "archive.private_stores_v2",
            "severity": 8.0,
            "mitre": _map_mitre("archive.private_stores_v2"),
            "detail": (
                f"Archive combines {len(cred_fams)} private credential families "
                f"({', '.join(cred_fams)}) alongside an active suspicious payload"
            ),
            "stage": "stage0",
        })


def scan_bytes(
    path: Path | str,
    data: bytes,
    raw_size: int | None = None,
    initial_limits: list[str] | None = None,
    *,
    total_file_size: int | None = None,
) -> dict[str, Any]:
    """Scan already-read bytes through HearthProbe v4 (Stages 0 -> 1 -> 2 -> 3 -> 4).

    Never opens the filesystem path, preserving pinned-fd TOCTOU guarantees.
    """
    t0 = time.perf_counter()
    p = path if isinstance(path, Path) else Path(path)
    limits: list[str] = list(initial_limits) if initial_limits else []
    total_size = len(data) if raw_size is None else int(raw_size)
    ml_total_size = total_size if total_file_size is None else max(int(total_file_size), len(data))
    if total_size != len(data):
        limits.append("file:size_mismatch")
    if len(data) > MAX_READ_BYTES:
        data = data[:MAX_READ_BYTES]
        limits.append(f"file:read_capped:{MAX_READ_BYTES}")

    if len(data) <= 1:
        verdict = "limit" if limits else "clean"
        res = {
            "verdict": verdict,
            "tier": "T0",
            "score": 0.0,
            "signals": [],
            "detected": False,
            "limits": limits,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 4),
        }
        res["explanation"] = explain_scan_result(res)
        return res

    collected_signals: list[dict[str, Any]] = []
    seen_limits: set[str] = set(limits)

    def _add_limit(lim: str) -> None:
        if lim not in seen_limits:
            seen_limits.add(lim)
            limits.append(lim)

    # Stage 0: Containers, Polyglots & Multi-Offset Magic Carving
    s0 = inspect_containers_and_carve(p, data)
    for lim in s0.get("limits", []):
        _add_limit(lim)
    for code, sev, detail in s0.get("signals", []):
        collected_signals.append({
            "code": code,
            "severity": float(sev),
            "mitre": _map_mitre(code),
            "detail": detail,
            "stage": "stage0",
        })

    # Primary File Dispatch (Stage 3 for binary/bytecode, Stage 1+2 for text/script/other)
    # Skip running the text pipeline over raw outer pure-container binary bytes when Stage 0
    # already unpacked the archive members into extracted_views.
    stage3_runs = 0
    reentry_queue: list[tuple[str, bytes]] = []
    _run_ml_artifact_checks(p, data, collected_signals, _add_limit, total_file_size=ml_total_size)
    _pure_outer_archive, _failed_comp_stream = _primary_archive_skip_flags(s0, data, limits)
    if _is_binary_or_bytecode(p, data):
        stage3_runs += 1
        _run_binary_pipeline(p, data, collected_signals, add_limit=_add_limit)
    elif not _pure_outer_archive and not _failed_comp_stream:
        _run_text_pipeline(
            p,
            data,
            total_size,
            collected_signals,
            add_limit=_add_limit,
            reentry_queue=reentry_queue,
        )

    # Extracted Views Dispatch (Bounded Total Work Budget)
    extracted_views = s0.get("extracted_views", [])
    cf_decoded_views: dict[str, list[bytes]] = {}
    stage1_budget = MAX_STAGE1_BUDGET_BYTES
    views_analyzed = 0

    for vname, vbytes in extracted_views:
        if not vbytes:
            continue
        if views_analyzed >= MAX_EXTRACTED_VIEWS_ANALYZED:
            _add_limit(f"engine:max_extracted_views:{MAX_EXTRACTED_VIEWS_ANALYZED}")
            break
        views_analyzed += 1

        vpath = _virtual_path_from_view(vname, p)
        _run_ml_artifact_checks(vpath, vbytes, collected_signals, _add_limit, total_file_size=len(vbytes))
        if _is_binary_or_bytecode(vpath, vbytes):
            if stage3_runs >= MAX_STAGE3_VIEWS:
                _add_limit(f"engine:max_stage3_views:{MAX_STAGE3_VIEWS}")
                continue
            stage3_runs += 1
            _run_binary_pipeline(vpath, vbytes, collected_signals, add_limit=_add_limit, view_label=vname)
        else:
            if stage1_budget <= 0:
                _add_limit(f"engine:max_stage1_budget:{MAX_STAGE1_BUDGET_BYTES}")
                continue
            take = min(len(vbytes), stage1_budget)
            if take < len(vbytes):
                _add_limit(f"engine:max_stage1_budget:{MAX_STAGE1_BUDGET_BYTES}")
            stage1_budget -= take
            sliced = vbytes[:take]
            if _pure_outer_archive and _archive_member_has_no_anchors(vpath, sliced):
                continue
            member_dec: list[bytes] = []
            _run_text_pipeline(
                vpath,
                sliced,
                len(vbytes),
                collected_signals,
                add_limit=_add_limit,
                reentry_queue=reentry_queue,
                view_label=vname,
                decoded_out=member_dec,
            )
            if member_dec:
                cf_decoded_views[vname] = member_dec

    if len(extracted_views) >= 2:
        cf_gaps: list[str] = []
        for code, sev, mitre, detail in analyze_archive_cross_file(
            extracted_views,
            decoded_views=cf_decoded_views if cf_decoded_views else None,
            gaps=cf_gaps,
        ):
            collected_signals.append({"code": code, "severity": float(sev), "mitre": _map_mitre(code, mitre), "detail": detail, "stage": "stage2"})
        for cf_gap in cf_gaps:
            _add_limit(cf_gap)

    stage3_runs, stage1_budget = _process_reentry_views(p, reentry_queue, collected_signals, _add_limit, stage3_runs, stage1_budget)

    # Corroborate 2+ archive private credential families when paired with an active T3+ member threat
    _maybe_add_archive_cred_signal(s0, collected_signals)

    # Stage 4: Calibrated Evidence Fusion
    verdict, tier, score, signals, detected = _fuse_evidence(collected_signals, limits)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    res = {
        "verdict": verdict,
        "tier": tier,
        "score": score,
        "signals": signals,
        "detected": detected,
        "limits": limits,
        "elapsed_ms": elapsed_ms,
    }
    res["explanation"] = explain_scan_result(res)
    return res


def scan_file(path: Path | str) -> dict[str, Any]:
    """Scan a single file end-to-end through HearthProbe v4 (Stages 0 -> 1 -> 2 -> 3 -> 4)."""
    p = path if isinstance(path, Path) else Path(path)
    data, raw_size, limits, _io_err = _safe_read_file(p)
    return scan_bytes(p, data, raw_size=raw_size, initial_limits=limits)


def inspect_bytes(path: Path | str, data: bytes, raw_size: int | None = None) -> list[str]:
    """Return canonical HearthAV review reasons for already-buffered bytes."""
    return _map_review_reasons(scan_bytes(path, data, raw_size=raw_size))


_SAMPLED_CARRIER_PREFIXES = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"%PDF-",
    b"\x7fELF",
    b"MZ",
    b"\x00asm\x01\x00\x00\x00",
    b"\xca\xfe\xba\xbe",
    b"\x1bLua",
    b"\x1bLJ",
)


def _is_sampled_carrier(head: bytes) -> bool:
    if head.startswith(_SAMPLED_CARRIER_PREFIXES):
        return True
    if len(head) >= 24 and head[:4] == b"GGUF" and head[5:8] == b"\x00\x00\x00" and head[4] in (1, 2, 3):
        return True
    if len(head) >= 3 and head[0] == 0x80 and head[1] <= 5:
        return True
    if (
        len(head) >= 24
        and head[8:9] == b"{"
        and 16 <= int.from_bytes(head[:8], "little") <= 100 * 1024 * 1024
        and (b'"data_offsets"' in head[:4096] or b'"__metadata__"' in head[:4096])
    ):
        return True
    if len(head) >= 4 and head[2:4] == b"\r\n":
        magic_num = int.from_bytes(head[:2], "little")
        if 3000 <= magic_num <= 3800:
            return True
    return False


def inspect_fd(
    path: Path | str,
    fd: int,
    st: Any,
    head: bytes,
    content: bytes,
    *,
    gap: str | None = None,
    limits: list[str] | None = None,
) -> list[str]:
    """Inspect already-sampled bytes from a pinned regular file descriptor via HearthProbe.

    Never issues extra filesystem opens or reads beyond scanner.py's bounded sample.
    """
    size = int(getattr(st, "st_size", len(content)))
    if size == len(content) <= 1:
        return []
    # This API receives a planned sample. The desktop caller records its
    # script/binary window gap separately and uses only a prefix for other
    # formats. Report an incomplete recognized archive, polyglot media/PDF
    # carrier, or bytecode object even when the sample looks well-formed.
    result = scan_bytes(path, content, total_file_size=size)
    if limits is not None:
        # `elf:malformed_header` is a structural parse warning on an already-buffered
        # file, not a scanner I/O or truncation gap; keep it in scan_bytes()["limits"]
        # without marking the scan incomplete (which would suppress confirmed ClamAV
        # response/quarantine on malformed malicious ELFs).
        limits.extend(item for item in result["limits"] if item != "elf:malformed_header")
        if gap is None and size != len(content):
            if not content or len(content) > size:
                limits.append("file:size_mismatch")
            elif has_archive_header(head):
                limits.append("archive:sampled")
            elif _is_sampled_carrier(head):
                limits.append("file:sampled")
    return _map_review_reasons(result)


__all__ = ["scan_file", "scan_bytes", "inspect_bytes", "inspect_fd", "explain_scan_result"]

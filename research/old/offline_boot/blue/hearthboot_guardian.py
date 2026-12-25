#!/usr/bin/env python3
"""
HearthBoot Offline Guardian Pipeline (`hearthboot_guardian.py`)
===============================================================

Unified end-to-end zero-mount, strictly read-only (`O_RDONLY`) offline forensic
guardian integrating all five verified HearthAV Research Branch 2 Blue-Team engines:

  - Stage 0 (`hearthboot_tpm_protocol`):
      Pre-OS TPM 2.0 measured boot, Secure Boot, PolicyAuthorize + PolicyNV
      anti-rollback, SRK-salted encrypted ProofSeed unseal, Epoch-HOTP authenticity
      proof, 3-tier watchdog, and IRREVERSIBLE Phase-0 PCR 11 hardware latch +
      ProofSeed zeroization executed STRICTLY BEFORE reading a single byte of the
      target disk image.
  - Stage 1 (`hearthboot_rawfs` + Raw-Carved Payload Escalation):
      Zero-mount raw MBR/GPT/gap, FAT32 ESP, PE32+ `.efi`, GRUB/systemd-boot, and
      raw ext4 superblock/inode/extent/dir-slack/orphan/xattr/tail-slack/JBD2/MACB/
      inode-outlier inspection.
      CRITICAL SEAM CLOSURE: Any non-zero hidden payload discovered in post-GPT/
      inter-partition gaps, detached/orphan allocated ext4 inodes, hidden `rec_len`
      dir-slack target inodes, or large/non-allowlisted xattrs & file tail slack is
      carved raw and streamed directly into HearthProbe (Tier 1-4) AND Pillar C
      (`EM_BPF`/LKM inspection).
  - Stage 2 (In-Memory Zero-Mount Raw Ext4 Extraction -> Tier 0 + Pillar C + HearthProbe):
      Pure-userspace `Ext4Volume` read-only traversal with inode deduplication
      (hardlinks scanned once), strict per-file (`<= 32 MiB`) and total extraction
      caps, isolated ephemeral metadata staging cleaned up deterministically in
      `finally` (zero host mounts, zero writes to target disk, zero leaked temp paths):
        * Tier 0 `dpkg` provenance (`RootfsProvenanceOracle` + raw dpkg maps)
        * Pillar C (`hearthboot_kernel_forensics`): `/boot/initrd*`/`initramfs*`
          (cross-verified against raw ext4 `/lib/modules/`), all `.ko*` modules,
          standalone & embedded `EM_BPF` skeletons across system/cache/opt/etc ELFs
        * HearthProbe (`hearthprobe` Tier 0-4): fast-path skipping verified-clean
          Tier 0 distro binaries while ALWAYS deep-scanning tampered packages,
          ghost system binaries, unpackaged executables/scripts/archives/polyglots,
          and persistence-linked files.
  - Stage 3 (`hearthboot_crossview`):
      3-Way Live-vs-Offline Cross-View Truth Triangulation (`V_off` built directly
      from raw ext4 inodes/paths/SHA-256/sizes/ctimes/xattrs vs signed `V_live`,
      `V_prev`, and `V_pkg`).
  - Stage 4 (`hearthboot_persistence` + Cross-Stage Kill-Chain Correlator):
      Unified persistence graph audit over raw-extracted `/etc/*`, systemd, PAM,
      NSS, sudoers, SSH, cron, APT, udev, Python sitecustomize/.pth, decoy `/boot`
      shadowing, and `hearth-recovery` policy, PLUS cross-subsystem Kill-Chain
      correlation (`KILLCHAIN_BOOT_TO_INITRAMFS`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`,
      `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN`,
      `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`).
  - Stage 5 (Non-Floodable Severity-Prioritized Reporting & Canonical RFC 8259 Output):
      Routes ALL findings and gaps across Stages 0-4 through ONE unified
      `PrioritizedFindingQueue`, applies strict RFC 8259 + C0/C1/ANSI/Bidi
      sanitization, propagates `INCOMPLETE_GAP` honestly (`incomplete: true`,
      exit code `2` if gaps & no compromise, `1` if compromise found while still
      reporting `incomplete: true` & `gaps`), and guarantees 100% byte-identical
      deterministic canonical JSON across repeated runs.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import math
import os
import posixpath
import re
import shutil
import stat
import struct
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

_BLUE_DIR = Path(__file__).resolve().parent
if str(_BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(_BLUE_DIR))

import hearthboot_tpm_protocol as tpm_mod
import hearthboot_rawfs as rawfs
import hearthboot_kernel_forensics as kf
import hearthprobe as hp
import hearthboot_crossview as cv
import hearthboot_persistence as pers

# =============================================================================
# Pipeline Constants & Strict Resource Bounds
# =============================================================================

SCHEMA_VERSION = "hearthboot-guardian-report-v1"
ENGINE_NAME = "hearthboot_guardian"

MAX_SINGLE_FILE_EXTRACT_BYTES = 32 * 1024 * 1024   # 32 MiB per file cap
MAX_TOTAL_EXTRACT_BYTES = 256 * 1024 * 1024        # 256 MiB total raw ext4 read budget
MAX_STAGED_FILE_BYTES = 16 * 1024 * 1024           # 16 MiB cap per staged metadata/module file
MAX_STAGED_TOTAL_BYTES = 128 * 1024 * 1024         # 128 MiB cap for ephemeral metadata staging
MAX_CARVED_PAYLOAD_BYTES = 4 * 1024 * 1024         # 4 MiB per carved gap/orphan/slack/xattr payload
MAX_CARVED_PAYLOADS = 64                           # Max carved payload escalations per scan
MAX_HEARTHPROBE_TARGETS = 2048                     # Max deep HearthProbe scans per volume
MAX_DIR_DEPTH = 128
MAX_INODES_WALK = 200_000
MAX_SYMLINK_TARGET_BYTES = 4096

DEFAULT_GUARDIAN_TIER_CAPS: Dict[str, int] = {
    "CRITICAL_COMPROMISE": 512,
    "HIGH_RISK": 512,
    "MEDIUM_SUSPICIOUS": 256,
    "LOW_REVIEW": 128,
    "GAP_INCOMPLETE": 128,
}

# System & suspicious ELF directories for embedded EM_BPF skeleton carving
_EBPF_CARVE_PREFIXES: Tuple[str, ...] = (
    "/usr/libexec/",
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/usr/local/",
    "/var/cache/",
    "/opt/",
    "/etc/",
)

# Directories / files whose raw ext4 contents should be staged for
# RootfsProvenanceOracle, analyze_initramfs cross-verify, and scan_offline_persistence
_STAGE_PREFIXES: Tuple[str, ...] = (
    "/etc/",
    "/var/lib/dpkg/",
    "/lib/modules/",
    "/usr/lib/modules/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/lib/udev/",
    "/usr/lib/udev/",
    "/lib/modules-load.d/",
    "/usr/lib/modules-load.d/",
    "/run/modules-load.d/",
    "/usr/local/lib/python",
    "/usr/lib/python",
    "/var/spool/cron/",
    "/boot/",
    "/lib/x86_64-linux-gnu/security/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/lib/aarch64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
    "/lib/security/",
    "/usr/lib/security/",
    "/lib64/security/",
    "/usr/lib64/security/",
)

# Paths that always deserve deep HearthProbe inspection even if small or text-like
_PERSISTENCE_PROBE_PREFIXES: Tuple[str, ...] = (
    "/etc/ld.so.preload",
    "/etc/systemd/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
    "/etc/cron",
    "/var/spool/cron/",
    "/etc/pam.d/",
    "/etc/sudoers",
    "/etc/apt/apt.conf.d/",
    "/etc/udev/rules.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/profile",
    "/etc/init.d/",
    "/etc/rc.local",
    "/etc/ssh/",
    "/etc/modules-load.d/",
    "/usr/local/lib/python",
    "/opt/",
    "/var/cache/",
)

_SCRIPT_AND_ARCHIVE_EXTS: Tuple[str, ...] = (
    ".sh", ".bash", ".zsh", ".dash", ".py", ".pyc", ".pl", ".rb", ".lua", ".luac",
    ".js", ".mjs", ".awk", ".php", ".wasm", ".pth", ".so", ".elf", ".bin", ".out",
    ".zip", ".jar", ".whl", ".gz", ".tgz", ".xz", ".zst", ".bz2", ".png", ".jpg",
    ".jpeg", ".pdf", ".service", ".timer", ".conf", ".rules",
    ".b64", ".base64", ".hex", ".enc",
)

_LKM_EXTS: Tuple[str, ...] = (
    ".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4",
)

_EXT4_INODE_TYPE_MAP = {
    0x8000: "reg",
    0x4000: "dir",
    0xA000: "lnk",
    0x2000: "chr",
    0x6000: "blk",
    0x1000: "fifo",
    0xC000: "sock",
}


# =============================================================================
# RFC 8259 Sanitization & Deterministic Canonical JSON Utilities
# =============================================================================

def sanitize_str(s: str) -> str:
    """RFC 8259 + C0/C1/ANSI/Bidi/surrogate sanitizer."""
    return pers.sanitize_str_rfc8259(s)


def sanitize_obj(obj: Any) -> Any:
    """Recursively sanitize any Python object for strict deterministic RFC 8259 JSON."""
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return obj
    if isinstance(obj, str):
        return sanitize_str(obj)
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {
            sanitize_str(str(k)): sanitize_obj(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(obj, (list, tuple)):
        return [sanitize_obj(x) for x in obj]
    if isinstance(obj, set):
        return sorted(sanitize_obj(x) for x in obj)
    return sanitize_str(str(obj))


def strict_json_dumps(obj: Any, indent: Optional[int] = 2) -> str:
    """Deterministic RFC 8259 canonical JSON serialization."""
    return json.dumps(
        sanitize_obj(obj),
        sort_keys=True,
        indent=indent,
        ensure_ascii=True,
        allow_nan=False,
    )


def _strip_stage_paths(obj: Any, stage_roots: Sequence[str]) -> Any:
    """Remove ephemeral staging root prefixes so temp paths NEVER leak into output."""
    if not stage_roots:
        return obj
    prefixes: List[str] = []
    for r in stage_roots:
        if not r:
            continue
        for variant in (r, os.path.realpath(r)):
            v = variant.rstrip("/")
            if v and v not in prefixes:
                prefixes.append(v)
    prefixes.sort(key=len, reverse=True)

    def _clean_str(s: str) -> str:
        out = s
        for pref in prefixes:
            if pref in out:
                out = out.replace(pref + "/", "/")
                out = out.replace(pref, "/")
        return out

    if isinstance(obj, str):
        return _clean_str(obj)
    if isinstance(obj, dict):
        return {(_clean_str(k) if isinstance(k, str) else k): _strip_stage_paths(v, prefixes) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_strip_stage_paths(x, prefixes) for x in obj]
    if isinstance(obj, tuple):
        return [_strip_stage_paths(x, prefixes) for x in obj]
    return obj


def _load_json_or_dict(val: Optional[Union[Dict[str, Any], bytes, str, os.PathLike[str]]]) -> Tuple[Optional[Any], Optional[str]]:
    """
    Accept a Python dict, raw JSON bytes/str, or filesystem path to a JSON file.
    Returns (parsed_or_raw_object, error_message_or_None).
    """
    if val is None:
        return None, None
    if isinstance(val, dict):
        return val, None
    if isinstance(val, os.PathLike):
        p = Path(val)
        try:
            raw = p.read_bytes()
            return json.loads(raw.decode("utf-8")), None
        except Exception as exc:
            return None, f"Failed to load JSON file {p}: {exc}"
    if isinstance(val, bytes):
        try:
            return json.loads(val.decode("utf-8")), None
        except Exception as exc:
            return val, f"JSON decode error: {exc}"
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                return json.loads(s), None
            except Exception as exc:
                return val, f"JSON decode error: {exc}"
        p = Path(val)
        if p.is_file():
            try:
                return json.loads(p.read_bytes().decode("utf-8")), None
            except Exception as exc:
                return None, f"Failed to load JSON file {p}: {exc}"
        try:
            return json.loads(s), None
        except Exception as exc:
            return val, f"Invalid JSON or missing path '{val}': {exc}"
    return val, None


# =============================================================================
# In-Memory HearthProbe Tier 0-4 Execution (Zero Temp Files!)
# =============================================================================

def scan_bytes_with_hearthprobe(
    data: bytes,
    virtual_path: str,
    file_mode: int = 0o100644,
    rootfs_oracle: Optional[hp.RootfsProvenanceOracle] = None,
    oracle_target_path: Optional[str] = None,
    logical_size: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Execute the complete 5-tier HearthProbe investigation (Tier 0-4) directly
    on in-memory raw bytes (`data`), with ZERO temp files and ZERO host mounts.
    Preserves 100% parity with `hearthprobe.scan_file()`.
    """
    core = hp.get_native_core()
    safe_path, path_raw_hex, path_anoms = hp.sanitize_path(virtual_path)
    gap_bits = 0

    file_size = int(logical_size) if logical_size is not None else len(data)
    if len(data) > hp.MAX_FILE_FULL_READ:
        buf = data[: hp.MAX_FILE_FULL_READ]
        gap_bits |= hp.GAP_OVERSIZE_SAMPLED
    else:
        buf = data
        if file_size > hp.MAX_FILE_FULL_READ:
            gap_bits |= hp.GAP_OVERSIZE_SAMPLED

    sha256_hex = hashlib.sha256(data).hexdigest()
    md5_hex = hashlib.md5(data).hexdigest()

    container = hp._detect_container(buf, safe_path)

    # --- Tier 1: Info-Theory + Container & ELF Audit ---
    ent_sample = buf[: hp.MAX_T1_ENTROPY_BYTES]
    entropy = core.analyze_entropy(ent_sample)

    lz_sample = buf[:131072]
    lz_ratio = (len(zlib.compress(lz_sample, 1)) / len(lz_sample)) if lz_sample else 0.0
    ext = os.path.splitext(safe_path)[1].lower()
    if container in ("PNG", "JPEG", "ZIP", "GZIP", "XZ", "ZSTD", "BZIP2", "PDF") or ext in hp._EXPECTED_HIGH_ENT_EXTS:
        expected_lz = 0.99
    elif container.startswith("ELF"):
        expected_lz = 0.50
    elif container == "SCRIPT":
        expected_lz = 0.38
    else:
        expected_lz = 0.65
    lz_delta = round(lz_ratio - expected_lz, 4)

    t1_anomalies: List[str] = list(path_anoms)
    carved_blobs: List[Tuple[str, bytes, bool]] = []
    elf_info: Optional[Dict[str, Any]] = None
    fdo_note: Optional[Dict[str, str]] = None

    norm_slash_path = safe_path.replace("\\", "/")
    if (
        norm_slash_path.endswith("/etc/ld.so.preload")
        or os.path.basename(norm_slash_path) == "ld.so.preload"
    ) and len(buf) > 0:
        try:
            preload_lines = [
                ln.strip()
                for ln in buf[:65536].decode("utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if any((".so" in ln or ln.startswith("/")) for ln in preload_lines):
                t1_anomalies.append("PERSISTENCE_LD_SO_PRELOAD")
        except Exception:
            pass

    if container.startswith("ELF"):
        elf_info = hp.parse_elf(buf, file_size)
        t1_anomalies.extend(elf_info["anomalies"])
        gap_bits |= elf_info["gap_bits"]
        fdo_note = elf_info.get("fdo_package_note")
        for tag, blob in elf_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
        if elf_info["pf_x_segments"]:
            code_sample = elf_info["pf_x_segments"][0][1][:131072]
            if len(code_sample) >= 256:
                lz_ratio = len(zlib.compress(code_sample, 1)) / len(code_sample)
                lz_delta = round(lz_ratio - 0.50, 4)
    elif container == "PNG":
        p_info = hp.parse_png(buf)
        t1_anomalies.extend(p_info["anomalies"])
        gap_bits |= p_info["gap_bits"]
        for tag, blob in p_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "JPEG":
        j_info = hp.parse_jpeg(buf)
        t1_anomalies.extend(j_info["anomalies"])
        gap_bits |= j_info["gap_bits"]
        for tag, blob in j_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "PDF":
        pdf_info = hp.parse_pdf(buf)
        t1_anomalies.extend(pdf_info["anomalies"])
        gap_bits |= pdf_info["gap_bits"]
        for tag, blob in pdf_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "ZIP":
        z_info = hp.parse_zip(buf, depth=0)
        t1_anomalies.extend(z_info["anomalies"])
        gap_bits |= z_info["gap_bits"]
        for tag, blob in z_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
        for fname, mblob in z_info["member_blobs"][:32]:
            if (
                mblob.startswith((b"\x7fELF", b"#!", b"\x00asm", b"\x1bLua", b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd"))
                or hp._is_pyc_header(mblob)[0]
                or os.path.splitext(fname)[1].lower() in (".sh", ".py", ".pl", ".lua", ".js", ".awk", ".wasm", ".pyc", ".luac", ".bin", ".so")
            ):
                carved_blobs.append((f"ZIP_MEMBER:{fname}", mblob, True))

    # --- Tier 0: Package Provenance Classification ---
    if rootfs_oracle is not None and oracle_target_path is not None:
        prov = rootfs_oracle.classify(oracle_target_path, md5_hex, file_mode, buf[:16], fdo_note=fdo_note)
    else:
        prov = {
            "class": "UNPACKAGED",
            "rel_path": None,
            "package_owner": None,
            "md5_match": None,
            "is_critical_target": False,
            "anomalies": [],
        }

    t1_summary: Dict[str, Any] = {
        "container": container,
        "entropy": entropy,
        "lz_ratio": round(lz_ratio, 4),
        "lz_delta": lz_delta,
        "anomalies": sorted(set(t1_anomalies)),
        "build_id": elf_info["build_id"] if elf_info else None,
        "fdo_package_note": fdo_note,
        "has_shdrs": elf_info["has_shdrs"] if elf_info else False,
        "is_static": elf_info["is_static"] if elf_info else False,
        "is_stripped": elf_info["is_stripped"] if elf_info else False,
        "e_machine": elf_info["e_machine"] if elf_info else None,
        "interp": elf_info["interp"] if elf_info else None,
        "dt_needed_count": len(elf_info["dt_needed"]) if elf_info else 0,
        "dt_runpath": elf_info["dt_runpath"] if elf_info else [],
    }

    # --- Tier 2: Syscall Capability Graph & Runtime/Bytecode Fingerprinting ---
    t2_summary: Dict[str, Any] = {
        "runtime": None,
        "syscalls": None,
        "capability_graph": {"capabilities": [], "high_risk_combos": [], "resolved_syscall_names": []},
        "bytecode_anomalies": [],
        "bytecode_details": None,
    }

    if elf_info and elf_info["valid"]:
        t2_summary["runtime"] = hp.fingerprint_elf_runtime(buf, elf_info.get("sec_names", []))
        if elf_info["e_machine"] == 62 and elf_info["pf_x_segments"]:
            skip_t2 = (
                prov["class"] == "VERIFIED_PKG"
                and not prov.get("is_critical_target")
                and not t1_summary["anomalies"]
                and not elf_info["is_static"]
            )
            if not skip_t2:
                va0, code0 = elf_info["pf_x_segments"][0]
                sc_sum = core.extract_x86_64_syscalls(code0, va0)
                t2_summary["syscalls"] = sc_sum
                t2_summary["capability_graph"] = hp.build_capability_graph(
                    sc_sum, elf_info["dynsym_imports"], buf,
                    elf_info["is_static"], elf_info["is_stripped"],
                )
            else:
                t2_summary["capability_graph"] = hp.build_capability_graph(
                    None, elf_info["dynsym_imports"], buf,
                    elf_info["is_static"], elf_info["is_stripped"],
                )
        else:
            t2_summary["capability_graph"] = hp.build_capability_graph(
                None, elf_info["dynsym_imports"], buf,
                elf_info["is_static"], elf_info["is_stripped"],
            )
    elif container == "WASM":
        w_info = hp.parse_wasm(buf)
        t2_summary["runtime"] = {"lang": "wasm", "markers": ["wasm_v1"]}
        t2_summary["bytecode_anomalies"] = w_info["anomalies"]
        t2_summary["bytecode_details"] = {
            "imports": w_info["imports"][:64],
            "suspicious_imports": w_info["suspicious_imports"],
            "exports": w_info["exports"][:32],
            "data_segment_count": len(w_info["data_segments"]),
        }
        gap_bits |= w_info["gap_bits"]
        for idx, dseg in enumerate(w_info["data_segments"][:16]):
            carved_blobs.append((f"WASM_DATA_{idx}", dseg, True))
    elif container == "PYC":
        pyc_info = hp.parse_pyc_safe(buf)
        t2_summary["runtime"] = {"lang": "python_bytecode", "markers": ["pyc_marshal_safe"]}
        t2_summary["bytecode_anomalies"] = pyc_info["anomalies"]
        t2_summary["bytecode_details"] = {
            "string_count": len(pyc_info["strings"]),
            "bytes_blob_count": len(pyc_info["bytes_blobs"]),
        }
        gap_bits |= pyc_info["gap_bits"]
        for idx, bblob in enumerate(pyc_info["bytes_blobs"][:8]):
            carved_blobs.append((f"PYC_BYTES_{idx}", bblob, True))
        joined_pyc = "\n".join(pyc_info["strings"][:256]).encode("utf-8", errors="replace")
        if len(joined_pyc) >= 24:
            carved_blobs.append(("PYC_STRINGS", joined_pyc, False))
    elif container == "LUAC":
        lu_info = hp.parse_luac_safe(buf)
        t2_summary["runtime"] = {"lang": "lua_bytecode", "markers": [lu_info["version"]]}
        t2_summary["bytecode_anomalies"] = lu_info["anomalies"]
        t2_summary["bytecode_details"] = {"string_count": len(lu_info["strings"])}
        gap_bits |= lu_info["gap_bits"]

    # --- Tier 3: Bounded Universal De-Obfuscation Peeler & Script Capability IR ---
    script_ir: Dict[str, Any] = {
        "language": None, "capabilities": [], "predicates": [], "obfuscation_markers": [], "gap_bits": 0,
    }
    deobf_inputs: List[Tuple[str, bytes, bool]] = list(carved_blobs)

    is_text_like = (entropy["printable_ratio"] >= 0.85 and container in ("SCRIPT", "RAW"))
    if is_text_like:
        txt = buf[: 512 * 1024].decode("utf-8", errors="replace")
        script_ir = hp.analyze_script_ir(txt, safe_path, deobf_depth=0)
        gap_bits |= script_ir["gap_bits"]
        for etag, eblob in script_ir.pop("extracted_blobs", []):
            deobf_inputs.append((etag, eblob[: hp.MAX_DEOBF_BYTES], False))
        if (
            prov["class"] != "VERIFIED_PKG"
            or script_ir["predicates"]
            or script_ir["obfuscation_markers"]
        ):
            allow_crypt_text = (
                container == "RAW"
                and script_ir["language"] is None
                and prov["class"] != "VERIFIED_PKG"
            )
            deobf_inputs.append(("ROOT", buf[: hp.MAX_DEOBF_BYTES], allow_crypt_text))
    elif container in ("GZIP", "XZ", "ZSTD", "BZIP2"):
        deobf_inputs.append(("ROOT", buf[: hp.MAX_DEOBF_BYTES], False))
    elif container == "RAW" and len(buf) >= 16:
        deobf_inputs.append(("ROOT", buf[: hp.MAX_DEOBF_BYTES], True))
        if len(buf) <= 65536 and (b"\x0f\x05" in buf or b"\xcd\x80" in buf):
            sc_raw = core.extract_x86_64_syscalls(buf, 0)
            if sc_raw["entries"]:
                cap_raw = hp.build_capability_graph(sc_raw, [], buf, True, True)
                if cap_raw["high_risk_combos"] or (
                    sc_raw["resolved_direct_sites"] + sc_raw["resolved_folded_sites"] >= 2
                ):
                    t2_summary["syscalls"] = sc_raw
                    t2_summary["capability_graph"] = cap_raw
                    t2_summary["runtime"] = {"lang": "raw_x86_64_shellcode", "markers": ["direct_syscall"]}

    if deobf_inputs:
        t3_summary = hp.run_deobf_peeler(deobf_inputs, safe_path)
        gap_bits |= t3_summary["gap_bits"]
    else:
        t3_summary = {
            "max_depth_reached": 0, "total_decoded_bytes": 0, "total_nodes": 0,
            "elapsed_ms": 0.0, "gap_bits": 0, "anomalies": [], "crypt_hits": [],
            "deobf_chains": [], "recovered_scripts": [], "recovered_elfs": [],
            "recovered_wasms": [], "recovered_pycs": [], "recovered_luacs": [],
        }

    # --- Tier 4: Calibrated Correlation-Grouped Bayesian Fusion ---
    fusion = hp.fuse_evidence_bayesian(
        prov=prov,
        t1=t1_summary,
        t2=t2_summary,
        t3=t3_summary,
        script_ir=script_ir,
        file_path=safe_path,
        file_mode=file_mode,
        gap_bits=gap_bits,
    )

    coverage_gaps = sorted(name for bit, name in hp.GAP_NAMES.items() if gap_bits & bit)

    res: Dict[str, Any] = {
        "schema": hp.SCHEMA_VERSION,
        "calibration_id": hp.CALIBRATION_ID,
        "path": safe_path,
        "sha256": sha256_hex,
        "md5": md5_hex,
        "size_bytes": file_size,
        "verdict": fusion["verdict"],
        "exit_code": fusion["exit_code"],
        "posterior_p": fusion["posterior_p"],
        "logit_breakdown": fusion["logit_breakdown"],
        "tier0_provenance": prov,
        "tier1_structural": t1_summary,
        "tier2_capabilities": t2_summary,
        "tier3_deobf": {
            "max_depth_reached": t3_summary["max_depth_reached"],
            "total_decoded_bytes": t3_summary["total_decoded_bytes"],
            "anomalies": sorted(set(t3_summary["anomalies"])),
            "crypt_hits": t3_summary["crypt_hits"],
            "deobf_chains": t3_summary["deobf_chains"],
            "recovered_scripts": t3_summary["recovered_scripts"],
            "recovered_elfs": t3_summary["recovered_elfs"],
            "script_ir": script_ir,
        },
        "coverage_gaps": coverage_gaps,
    }
    if path_raw_hex is not None:
        res["path_raw_hex"] = path_raw_hex
    return res


# =============================================================================
# Stage 0 — Pre-OS TPM2 Attestation & Phase-0 Hardware Latch
# =============================================================================

def _execute_stage0_tpm(
    tpm_boot_context: Optional[Union[Dict[str, Any], str, os.PathLike[str]]],
    queue: pers.PrioritizedFindingQueue,
) -> Tuple[Dict[str, Any], Optional[tpm_mod.HearthBootSupervisor], Optional[tpm_mod.EnrollmentState]]:
    """
    Execute Stage 0 STRICTLY BEFORE touching a single byte of the target disk!

    Supports:
      1. Live Python objects in `tpm_boot_context`:
           {"supervisor": HearthBootSupervisor, "uki": GuardianUKI, ...}
         or {"tpm": SoftwareTPM2, "firmware": UEFIFirmware, "enrollment": EnrollmentState, "uki": GuardianUKI, ...}
      2. Declarative JSON/dict context describing a pre-OS boot/TPM state:
           {"profile": "A"|"B", "boot_mode": "guardian_uki"|"normal_os_spoof"|
            "kexec_pivot"|"secure_boot_bypass"|"corrupt_pcrsig"|"unencrypted_unseal",
            "uki_svn": 1, "nv_min_ver": 1, "firmware_pcr_drift": {...},
            "rtc_unix": ..., "prior_rtc_unix": ..., "uki_manifest": {...}, ...}
    """
    if tpm_boot_context is None:
        return {
            "status": "SKIPPED_NO_TPM_CONTEXT",
            "phase0_latched": False,
            "proof_seed_zeroized": False,
            "disk_bytes_read_before_latch": 0,
        }, None, None

    ctx_obj, load_err = _load_json_or_dict(tpm_boot_context)
    if load_err is not None or not isinstance(ctx_obj, dict):
        queue.add(
            code="TPM_CONTEXT_MALFORMED",
            severity="HIGH_RISK",
            category="tpm_boot",
            path="tpm://phase0",
            summary=f"Invalid TPM boot context supplied: {load_err or 'expected dict'}",
            evidence={"error": load_err or "not_a_dict"},
        )
        return {
            "status": "ERROR_MALFORMED_CONTEXT",
            "phase0_latched": False,
            "proof_seed_zeroized": False,
            "disk_bytes_read_before_latch": 0,
        }, None, None

    bus_tap: Optional[tpm_mod.TPMBusTap] = ctx_obj.get("bus_tap")
    supervisor: Optional[tpm_mod.HearthBootSupervisor] = ctx_obj.get("supervisor")
    enrollment: Optional[tpm_mod.EnrollmentState] = ctx_obj.get("enrollment")
    uki: Optional[tpm_mod.GuardianUKI] = ctx_obj.get("uki")
    tpm_dev: Optional[tpm_mod.SoftwareTPM2] = ctx_obj.get("tpm")
    firmware: Optional[tpm_mod.UEFIFirmware] = ctx_obj.get("firmware")
    require_encrypted_unseal = bool(ctx_obj.get("require_encrypted_unseal", True))
    upgrade_nv_min_ver = bool(ctx_obj.get("upgrade_nv_min_ver", False))

    # Optional UKI build/manifest hardening verification (H-01/H-02)
    uki_manifest_result: Optional[Dict[str, Any]] = None
    if isinstance(ctx_obj.get("uki_manifest"), dict):
        uki_manifest_result = tpm_mod.HearthBootUKIVerifier.verify_uki_manifest(ctx_obj["uki_manifest"])
        for f in uki_manifest_result.get("findings", []):
            queue.add(
                code=str(f.get("code", "UKI_MANIFEST_VIOLATION")),
                severity=str(f.get("severity", "HIGH")),
                category="tpm_boot",
                path="uki://manifest",
                summary=str(f.get("summary", "UKI manifest hardening violation")),
                evidence=dict(f.get("evidence", {})),
            )

    # Mode A: Live Python objects provided directly
    if supervisor is not None:
        tpm_dev = supervisor.tpm
        firmware = supervisor.firmware
        enrollment = supervisor.enrollment
        if bus_tap is None:
            bus_tap = getattr(tpm_dev, "bus_tap", None)
    elif tpm_dev is not None and firmware is not None and enrollment is not None:
        if bus_tap is None:
            bus_tap = getattr(tpm_dev, "bus_tap", None)
        supervisor = tpm_mod.HearthBootSupervisor(
            tpm=tpm_dev,
            firmware=firmware,
            enrollment=enrollment,
            watchdog=ctx_obj.get("watchdog"),
        )
    else:
        # Mode B: Declarative JSON/dict pre-OS TPM scenario
        # Supports BOTH flat declarative dicts AND canonical Cycle 5/6
        # `hearthboot-h1-scenario-v1` nested schema (`enrolled`, `boot_state`, `attack_actions`).
        is_h1_schema = (
            str(ctx_obj.get("schema", "")) == "hearthboot-h1-scenario-v1"
            or (isinstance(ctx_obj.get("enrolled"), dict) and isinstance(ctx_obj.get("boot_state"), dict))
        )
        attack_actions: List[Dict[str, Any]] = list(ctx_obj.get("attack_actions") or [])

        if is_h1_schema:
            enrolled_cfg = ctx_obj.get("enrolled") or {}
            boot_state = ctx_obj.get("boot_state") or {}
            tpm_nv = enrolled_cfg.get("tpm_nv") or {}
            active_uki_cfg = boot_state.get("active_uki") or {}
            uefi_cfg = boot_state.get("uefi") or {}

            raw_prof = str(enrolled_cfg.get("profile", "A")).upper()
            profile = "B" if "B" in raw_prof else "A"

            raw_bmode = str(boot_state.get("boot_mode", "guardian_uki")).lower()
            if uefi_cfg.get("secure_boot") is False or "secure_boot_bypass" in raw_bmode:
                boot_mode = "secure_boot_bypass"
            elif raw_bmode in ("live_os_normal_linux", "normal_os_spoof") or "live_os" in raw_bmode:
                boot_mode = "normal_os_spoof"
            elif "kexec" in raw_bmode:
                boot_mode = "kexec_pivot"
            elif "corrupt_pcrsig" in raw_bmode or (
                isinstance(active_uki_cfg.get("pcrsig"), dict) and active_uki_cfg["pcrsig"].get("corrupt")
            ):
                boot_mode = "corrupt_pcrsig"
            else:
                boot_mode = "guardian_uki"

            nv_min_ver_val = int(tpm_nv.get("nv_min_ver", 1))
            enrolled_svn = max(1, nv_min_ver_val)
            target_svn = int(active_uki_cfg.get("uki_svn", active_uki_cfg.get("svn", enrolled_svn)))
            target_nv_min_ver = nv_min_ver_val

            seed_hex = str(
                (enrolled_cfg.get("tpm_objects") or {}).get("proof_seed_hex")
                or ctx_obj.get("seed_hex")
                or "486561727468426f6f7454504d53656564"
            )
            canary_phrase = str(
                (enrolled_cfg.get("tpm_objects") or {}).get("sealed_canary_phrase")
                or ctx_obj.get("personal_canary_phrase")
                or "copper-owl-lantern"
            )
            non_clearing_quirk = (uefi_cfg.get("boot_next_auto_clear") is False)
            prior_rtc_val = tpm_nv.get("last_rtc_utc")
            cur_rtc_val = boot_state.get("rtc_utc")

            # Detect firmware platform PCR drift (PCR 0, 2, 7, 14) in runtime_pcrs vs enrolled_platform_pcrs
            h1_drift: Dict[str, str] = {}
            enr_pcrs = enrolled_cfg.get("enrolled_platform_pcrs") or {}
            run_pcrs = boot_state.get("runtime_pcrs") or {}
            for p_idx in ("0", "2", "7", "14"):
                if p_idx in enr_pcrs and p_idx in run_pcrs and enr_pcrs[p_idx] != run_pcrs[p_idx]:
                    h1_drift[p_idx] = str(run_pcrs[p_idx])
            drift_spec = h1_drift if h1_drift else ctx_obj.get("firmware_pcr_drift")
        else:
            profile = str(ctx_obj.get("profile", "A")).upper()
            if profile not in ("A", "B"):
                profile = "A"
            boot_mode = str(ctx_obj.get("boot_mode", "guardian_uki")).lower()
            seed_hex = str(ctx_obj.get("seed_hex", "486561727468426f6f7454504d53656564"))
            enrolled_svn = int(ctx_obj.get("enrolled_svn", max(1, int(ctx_obj.get("uki_svn", 1)))))
            target_svn = int(ctx_obj.get("uki_svn", enrolled_svn))
            target_nv_min_ver = ctx_obj.get("nv_min_ver")
            canary_phrase = str(ctx_obj.get("personal_canary_phrase", "copper-owl-lantern"))
            non_clearing_quirk = bool(ctx_obj.get("non_clearing_bootnext_quirk", False))
            prior_rtc_val = ctx_obj.get("prior_rtc_unix")
            cur_rtc_val = ctx_obj.get("rtc_unix")
            drift_spec = ctx_obj.get("firmware_pcr_drift")

        try:
            base_seed = bytes.fromhex(seed_hex)
        except ValueError:
            base_seed = seed_hex.encode("utf-8")

        signer_key = tpm_mod.P256KeyPair.from_seed(base_seed + b":uki-signer")
        policy_auth_key = tpm_mod.P256KeyPair.from_seed(base_seed + b":policy-auth")
        rogue_key = tpm_mod.P256KeyPair.from_seed(base_seed + b":rogue-signer")
        ms_ca_key = tpm_mod.P256KeyPair.from_seed(base_seed + b":ms-3p-ca")

        bus_tap = tpm_mod.TPMBusTap()
        tpm_dev = tpm_mod.SoftwareTPM2(bus_tap=bus_tap)
        shim_img = b"shimx64.efi-signed-distro-v15.8"
        shim_dig = hashlib.sha256(shim_img).digest()

        if profile == "A":
            firmware = tpm_mod.UEFIFirmware(
                tpm=tpm_dev,
                profile="A",
                db_pubkeys=[signer_key.public_bytes],
                non_clearing_bootnext_quirk=non_clearing_quirk,
            )
        else:
            firmware = tpm_mod.UEFIFirmware(
                tpm=tpm_dev,
                profile="B",
                db_pubkeys=[ms_ca_key.public_bytes],
                mok_pubkeys=[signer_key.public_bytes],
                shim_image=shim_img,
                non_clearing_bootnext_quirk=non_clearing_quirk,
            )

        if prior_rtc_val is not None:
            firmware.hardware_rtc_unix = int(prior_rtc_val)

        initial_uki = tpm_mod.build_signed_uki(
            slot="a",
            svn=enrolled_svn,
            signer_key=signer_key,
            policy_authority_key=policy_auth_key,
            profile=profile,
            shim_digest=shim_dig if profile == "B" else None,
        )
        enrollment = tpm_mod.enroll_hearthboot(
            tpm=tpm_dev,
            firmware=firmware,
            policy_authority_key=policy_auth_key,
            initial_uki=initial_uki,
            personal_canary_phrase=canary_phrase,
        )

        # If caller explicitly requests higher NV_MIN_VER (e.g., to test downgrade rollback)
        if target_nv_min_ver is not None and int(target_nv_min_ver) > enrolled_svn:
            ratchet_svn = int(target_nv_min_ver)
            ratchet_uki = tpm_mod.build_signed_uki(
                slot="b",
                svn=ratchet_svn,
                signer_key=signer_key,
                policy_authority_key=policy_auth_key,
                profile=profile,
                shim_digest=shim_dig if profile == "B" else None,
            )
            firmware.cold_boot_guardian_uki(ratchet_uki)
            ratchet_sup = tpm_mod.HearthBootSupervisor(tpm_dev, firmware, enrollment)
            ratchet_sup.run_phase0(ratchet_uki, upgrade_nv_min_ver=True)

        # Apply optional RTC adjustment (including rollback!)
        if cur_rtc_val is not None:
            firmware.hardware_rtc_unix = int(cur_rtc_val)

        # Build the UKI to boot in this scan
        use_signer = rogue_key if boot_mode == "secure_boot_bypass" else signer_key
        uki = tpm_mod.build_signed_uki(
            slot="a" if target_svn <= enrolled_svn else "b",
            svn=target_svn,
            signer_key=use_signer,
            policy_authority_key=policy_auth_key,
            profile=profile,
            shim_digest=shim_dig if profile == "B" else None,
        )
        if boot_mode == "corrupt_pcrsig":
            uki.pcrsig_json = b"{corrupt-pcrsig-json"
        if boot_mode == "unencrypted_unseal":
            require_encrypted_unseal = False

        bus_tap.clear()
        firmware.arm_boot_next("0002")

        # Execute simulated UEFI cold boot / attack vector
        try:
            if boot_mode == "normal_os_spoof":
                firmware.cold_boot_normal_os()
            elif boot_mode == "kexec_pivot":
                firmware.cold_boot_normal_os()
                firmware.simulate_kexec_pivot(uki)
            else:
                firmware.cold_boot_guardian_uki(uki)
        except tpm_mod.SecureBootError as exc:
            queue.add(
                code="TPM_SECURE_BOOT_VIOLATION",
                severity="CRITICAL_COMPROMISE",
                category="tpm_boot",
                path="tpm://uefi/secure_boot",
                summary=f"UEFI Secure Boot rejected Guardian UKI before Phase 0: {exc}",
                evidence={"profile": profile, "boot_mode": boot_mode, "error": str(exc)},
                aliases=["SECURE_BOOT_REJECTED"],
            )
            return {
                "status": "DENIED",
                "code": "TPM_SECURE_BOOT_VIOLATION",
                "profile": profile,
                "phase0_latched": False,
                "proof_seed_zeroized": True,
                "luks_prompt_allowed": False,
                "disk_bytes_read_before_latch": 0,
            }, None, enrollment

        # Apply optional firmware PCR 0/2/7/14 drift after cold boot
        if drift_spec:
            if isinstance(drift_spec, bool):
                tpm_dev.pcr_extend(0, hashlib.sha256(b"rogue-spi-firmware-drift").digest())
            elif isinstance(drift_spec, dict):
                for pcr_k, val in sorted(drift_spec.items()):
                    pcr_idx = int(pcr_k)
                    dig = hashlib.sha256(str(val).encode("utf-8")).digest()
                    tpm_dev.pcr_extend(pcr_idx, dig)

        supervisor = tpm_mod.HearthBootSupervisor(tpm_dev, firmware, enrollment)

    assert supervisor is not None
    if uki is None:
        queue.add(
            code="TPM_CONTEXT_MISSING_UKI",
            severity="HIGH_RISK",
            category="tpm_boot",
            path="tpm://phase0",
            summary="TPM boot context omitted GuardianUKI object",
            evidence={},
        )
        return {
            "status": "ERROR_MISSING_UKI",
            "phase0_latched": False,
            "proof_seed_zeroized": False,
            "disk_bytes_read_before_latch": 0,
        }, None, enrollment

    # Snapshot ProofSeed plaintext (for bus-tap confidentiality check only in simulator)
    raw_sealed_seed: Optional[bytes] = None
    if bus_tap is not None and tpm_dev is not None and hasattr(tpm_dev, "_sealed_objects"):
        sobj = tpm_dev._sealed_objects.get(tpm_mod.PROOF_SEED_HANDLE)
        if sobj is not None:
            raw_sealed_seed = sobj.secret

    # Execute Phase 0 (PolicyPCR + PolicyNV + PolicyAuthorize + salted unseal + zeroize + PCR 11 latch!)
    phase0_res = supervisor.run_phase0(
        uki=uki,
        require_encrypted_unseal=require_encrypted_unseal,
        upgrade_nv_min_ver=upgrade_nv_min_ver,
    )

    bus_plaintext_leak = False
    if bus_tap is not None and raw_sealed_seed is not None:
        bus_plaintext_leak = bus_tap.contains_secret_plaintext(raw_sealed_seed)
        if bus_plaintext_leak:
            queue.add(
                code="TPM_BUS_PLAINTEXT_PROOFSEED_LEAK",
                severity="CRITICAL_COMPROMISE",
                category="tpm_boot",
                path="tpm://bus/unseal",
                summary="ProofSeed detected in plaintext on TPM bus during Phase-0 unseal!",
                evidence={"handle": hex(tpm_mod.PROOF_SEED_HANDLE)},
            )

    status = str(phase0_res.get("status", "UNKNOWN"))
    code = str(phase0_res.get("code", ""))

    # Record exact Stage 0 findings on escalation / denial / RTC rollback
    if status == "ESCALATE":
        queue.add(
            code=code or "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
            severity="CRITICAL_COMPROMISE",
            category="tpm_boot",
            path="tpm://pcr/platform",
            summary=f"Stage 0 fail-closed escalation: {code or 'TPM_FIRMWARE_PCR_DRIFT_ESCALATE'} (LUKS prompt blocked)",
            evidence={
                "status": status,
                "drifted_pcrs": phase0_res.get("drifted_pcrs", []),
                "luks_prompt_allowed": False,
                "silent_bypass": False,
                "escalation_banner": phase0_res.get("escalation_banner", ""),
            },
            aliases=["TPM_FIRMWARE_PCR_DRIFT_ESCALATE"],
        )
    elif status == "DENIED":
        sev = "CRITICAL_COMPROMISE"
        denied_aliases: List[str] = [code] if code else []
        if code == "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION":
            denied_aliases.append("TPM_ROLLBACK_DENIED_POLICY_NV")
        queue.add(
            code=code or "TPM_PHASE0_ATTESTATION_DENIED",
            severity=sev,
            category="tpm_boot",
            path="tpm://phase0/attestation",
            summary=str(phase0_res.get("summary") or f"Stage 0 TPM attestation denied ({code})"),
            evidence={
                "status": status,
                "code": code,
                "nv_min_ver": phase0_res.get("nv_min_ver"),
                "uki_svn": phase0_res.get("uki_svn"),
                "luks_prompt_allowed": bool(phase0_res.get("luks_prompt_allowed", False)),
            },
            aliases=sorted(set(denied_aliases)) if denied_aliases else None,
        )

        # Verify direct TPM2_Unseal and TPM2_Quote PCR enforcement when attack_actions
        # or PCR-mismatch boot modes attempt ProofSeed unseal / Quote forgery.
        h1_actions = list(ctx_obj.get("attack_actions") or [])
        action_ops = {str(a.get("op", "")) for a in h1_actions if isinstance(a, dict)}
        want_unseal_probe = ("TPM2_Unseal" in action_ops and code != "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION") or (
            code in ("TPM_PCR89_NONZERO_KEXEC_OR_GRUB", "TPM_POLICY_PCR_MISMATCH")
        )
        want_quote_probe = ("TPM2_Quote" in action_ops) or (
            code in ("TPM_PCR89_NONZERO_KEXEC_OR_GRUB", "TPM_POLICY_PCR_MISMATCH")
        )
        if tpm_dev is not None and (want_unseal_probe or want_quote_probe):
            sess, _ = tpm_dev.start_auth_session(encrypt_response=True)
            try:
                if want_unseal_probe:
                    try:
                        tpm_dev.unseal(tpm_mod.PROOF_SEED_HANDLE, sess)
                    except tpm_mod.TPM2Error as u_exc:
                        queue.add(
                            code="TPM_UNSEAL_DENIED_PCR_MISMATCH",
                            severity="CRITICAL_COMPROMISE",
                            category="tpm_boot",
                            path="tpm://handle/0x81000041",
                            summary=f"TPM2_Unseal of ProofSeed (0x81000041) denied due to PCR policy mismatch: {u_exc}",
                            evidence={"handle": hex(tpm_mod.PROOF_SEED_HANDLE), "unseal_allowed": False},
                        )
                if want_quote_probe:
                    try:
                        tpm_dev.quote(
                            tpm_mod.GUARDIAN_AK_HANDLE,
                            sess,
                            b"forged-guardian-session",
                            [0, 2, 4, 7, 8, 9, 11],
                        )
                    except tpm_mod.TPM2Error as q_exc:
                        queue.add(
                            code="TPM_QUOTE_DENIED_PCR_MISMATCH",
                            severity="CRITICAL_COMPROMISE",
                            category="tpm_boot",
                            path="tpm://handle/0x81000040",
                            summary=f"TPM2_Quote with Guardian AK (0x81000040) denied due to PCR policy mismatch: {q_exc}",
                            evidence={"handle": hex(tpm_mod.GUARDIAN_AK_HANDLE), "quote_allowed": False},
                        )
            finally:
                tpm_dev.flush_session(sess)
    elif status == "ATTESTED_AND_LATCHED":
        # Verify Epoch-HOTP authenticity proof against enrollment copy when available
        hotp_verified = None
        if enrollment is not None and "scan_epoch" in phase0_res and "epoch_hotp" in phase0_res:
            expected_hotp = tpm_mod.compute_rfc4226_hotp(
                enrollment.user_k_hotp,
                int(phase0_res["scan_epoch"]),
                digits=6,
            )
            hotp_verified = (phase0_res["epoch_hotp"] == expected_hotp)
            if not hotp_verified:
                queue.add(
                    code="TPM_EPOCH_HOTP_MISMATCH",
                    severity="CRITICAL_COMPROMISE",
                    category="tpm_boot",
                    path="tpm://phase0/hotp",
                    summary="Phase-0 Epoch-HOTP authenticity proof did not match enrolled K_hotp",
                    evidence={"scan_epoch": phase0_res["scan_epoch"]},
                )

        if phase0_res.get("rtc_regression_detected"):
            queue.add(
                code="TPM_RTC_ROLLBACK_DETECTED",
                severity="HIGH_RISK",
                category="tpm_boot",
                path="tpm://rtc",
                summary=(
                    f"Hardware RTC rolled back ({phase0_res.get('hardware_rtc_unix')} < "
                    f"{phase0_res.get('prior_observed_rtc_unix')}); monotonic NV_SCAN_EPOCH HOTP defeated replay"
                ),
                evidence={
                    "hardware_rtc_unix": phase0_res.get("hardware_rtc_unix"),
                    "prior_observed_rtc_unix": phase0_res.get("prior_observed_rtc_unix"),
                    "scan_epoch": phase0_res.get("scan_epoch"),
                    "epoch_hotp_verified": hotp_verified,
                },
            )

        if not phase0_res.get("proof_seed_zeroized", False):
            queue.add(
                code="TPM_PROOFSEED_NOT_ZEROIZED",
                severity="CRITICAL_COMPROMISE",
                category="tpm_boot",
                path="tpm://phase0/zeroize",
                summary="ProofSeed was NOT zeroized prior to Phase-1 disk inspection",
                evidence={},
            )

        # Optional self-check that post-latch PCR 11 rejects any re-unseal attempt
        post_latch_reunseal_blocked = None
        if ctx_obj.get("post_latch_reunseal_probe") and tpm_dev is not None and firmware is not None and enrollment is not None:
            probe_res = tpm_mod.HearthBootSupervisor(tpm_dev, firmware, enrollment).run_phase0(uki)
            post_latch_reunseal_blocked = (probe_res.get("status") == "DENIED")
            if not post_latch_reunseal_blocked:
                queue.add(
                    code="TPM_PHASE0_LATCH_BYPASSED",
                    severity="CRITICAL_COMPROMISE",
                    category="tpm_boot",
                    path="tpm://pcr11/latch",
                    summary="Phase-0 PCR 11 hardware latch failed to block post-latch re-unseal!",
                    evidence={"probe_status": probe_res.get("status")},
                )

        stage0_out: Dict[str, Any] = {
            "status": status,
            "phase": phase0_res.get("phase"),
            "profile": phase0_res.get("profile"),
            "uki_svn": phase0_res.get("uki_svn"),
            "nv_min_ver": phase0_res.get("nv_min_ver"),
            "scan_epoch": phase0_res.get("scan_epoch"),
            "epoch_hotp": phase0_res.get("epoch_hotp"),
            "epoch_hotp_verified": hotp_verified,
            "rtc_totp": phase0_res.get("rtc_totp"),
            "hardware_rtc_unix": phase0_res.get("hardware_rtc_unix"),
            "prior_observed_rtc_unix": phase0_res.get("prior_observed_rtc_unix"),
            "rtc_regression_detected": bool(phase0_res.get("rtc_regression_detected", False)),
            "personal_canary": phase0_res.get("personal_canary"),
            "pcr11_post_latch_hex": phase0_res.get("pcr11_post_latch_hex"),
            "phase0_latched": True,
            "proof_seed_zeroized": bool(phase0_res.get("proof_seed_zeroized", False)),
            "phase0_cleared_bootnext": bool(phase0_res.get("phase0_cleared_bootnext", False)),
            "boot_next_current": phase0_res.get("boot_next_current"),
            "bus_plaintext_leak_detected": bus_plaintext_leak,
            "luks_prompt_allowed": bool(phase0_res.get("luks_prompt_allowed", False)),
            "watchdog": phase0_res.get("watchdog"),
            "disk_bytes_read_before_latch": 0,
        }
        if post_latch_reunseal_blocked is not None:
            stage0_out["post_latch_reunseal_blocked"] = post_latch_reunseal_blocked
        if uki_manifest_result is not None:
            stage0_out["uki_manifest_verdict"] = uki_manifest_result.get("verdict")
        return stage0_out, supervisor, enrollment

    stage0_denied: Dict[str, Any] = {
        "status": status,
        "code": code,
        "summary": phase0_res.get("summary", ""),
        "phase": supervisor.phase,
        "uki_svn": phase0_res.get("uki_svn", getattr(uki, "svn", None)),
        "nv_min_ver": phase0_res.get("nv_min_ver"),
        "phase0_latched": False,
        "proof_seed_zeroized": True,
        "luks_prompt_allowed": False,
        "bus_plaintext_leak_detected": bus_plaintext_leak,
        "disk_bytes_read_before_latch": 0,
    }
    if "drifted_pcrs" in phase0_res:
        stage0_denied["drifted_pcrs"] = phase0_res["drifted_pcrs"]
    if uki_manifest_result is not None:
        stage0_denied["uki_manifest_verdict"] = uki_manifest_result.get("verdict")
    return stage0_denied, supervisor, enrollment


# =============================================================================
# Stage 1 Helpers — Partition Discovery & Raw-Carved Payload Seam Closure
# =============================================================================

def _discover_ext4_slices(
    reader: rawfs.RawImageReader,
    rawfs_report: Dict[str, Any],
) -> Dict[str, rawfs.PartitionSlice]:
    """
    Build a mapping {partition_label: PartitionSlice} for every ext4 partition
    discovered in the raw disk image (GPT, MBR, or standalone ext4).
    """
    slices: Dict[str, rawfs.PartitionSlice] = {}
    img_type = rawfs_report.get("image_type", "")

    if img_type == "ext4_partition":
        slices["ext4_root"] = rawfs.PartitionSlice(reader, 0, reader.size, name="ext4_root")
        return slices

    sector_size = 512
    for pinfo in rawfs_report.get("partitions", []):
        if pinfo.get("detected_fs") != "ext4":
            continue
        idx = int(pinfo.get("index", 0))
        start_lba = int(pinfo.get("start_lba", 0))
        size_bytes = int(pinfo.get("size_bytes", 0))
        if size_bytes <= 0:
            continue
        if img_type == "mbr_disk":
            label = f"mbr_p{idx}"
        else:
            label = f"gpt_p{idx}"
        slices[label] = rawfs.PartitionSlice(
            reader,
            start_lba * sector_size,
            size_bytes,
            name=label,
        )

    # Fallback direct superblock probe if image_type was unknown or partitions empty
    if not slices:
        sb = reader.pread(1024 + 56, 2)
        if len(sb) == 2 and struct.unpack("<H", sb)[0] == 0xEF53:
            slices["ext4_root"] = rawfs.PartitionSlice(reader, 0, reader.size, name="ext4_root")

    return slices


def _extract_xattr_value_bytes(
    vol: rawfs.Ext4Volume,
    inode: Dict[str, Any],
    target_xattr_name: str,
) -> bytes:
    """Extract raw value bytes of a specific xattr from inline inode or external ACL block."""
    all_xattrs: List[Dict[str, Any]] = []
    raw = inode["raw"]

    if vol.inode_size > 128:
        ibody_start = 128 + inode["extra_isize"]
        if ibody_start + 4 <= len(raw):
            magic = struct.unpack_from("<I", raw, ibody_start)[0]
            if magic == 0xEA020000:
                all_xattrs.extend(
                    vol._parse_xattr_entries(
                        raw,
                        entry_start=ibody_start + 4,
                        val_base=ibody_start + 4,
                        location="inline",
                        external_block=None,
                    )
                )

    acl_blk = inode["file_acl"]
    if acl_blk != 0 and acl_blk < vol.blocks_count:
        blk = vol.read_block(acl_blk)
        if blk is not None and len(blk) >= 32 and struct.unpack_from("<I", blk, 0)[0] == 0xEA020000:
            all_xattrs.extend(
                vol._parse_xattr_entries(
                    blk,
                    entry_start=32,
                    val_base=0,
                    location="external_block",
                    external_block=acl_blk,
                )
            )

    for xa in all_xattrs:
        if xa["name"] == target_xattr_name and xa["value"]:
            return bytes(xa["value"])
    return b""


def _trim_raw_carved_blob(blob: bytes) -> bytes:
    """
    Prepare a raw sector-aligned gap or tail-slack blob for forensic analysis:
      - If an embedded ELF header or shebang starts after leading zero padding,
        slice from that magic offset.
      - Strip trailing null padding on raw non-ELF blobs (preserving ELF intact).
    """
    if not blob:
        return b""
    stripped_lead = blob.lstrip(b"\x00")
    if not stripped_lead:
        return b""
    if stripped_lead.startswith(b"\x7fELF"):
        return stripped_lead
    elf_pos = blob.find(b"\x7fELF")
    if 0 < elf_pos <= 4096:
        return blob[elf_pos:]
    if stripped_lead.startswith(b"#!"):
        return stripped_lead.rstrip(b"\x00")
    return stripped_lead.rstrip(b"\x00")


def _inspect_blob_pillar_c(blob: bytes, display_name: str) -> Dict[str, Any]:
    """
    Run Pillar C (`hearthboot_kernel_forensics`) checks on a raw carved or
    extracted binary blob: standalone EM_BPF, ET_REL LKM (.modinfo), or
    ET_EXEC/ET_DYN embedded libbpf EM_BPF skeleton carving.
    """
    result: Dict[str, Any] = {
        "kind": None,
        "verdict": "CLEAN",
        "findings": [],
        "gaps": [],
        "indicators": [],
    }
    if len(blob) < 20:
        return result

    # Transparently check compressed .ko or raw ELF
    if blob[:4] == kf.ELF_MAGIC:
        ei_class = blob[4]
        ei_data = blob[5]
        if ei_class in (1, 2) and ei_data in (1, 2):
            endian = "<" if ei_data == 1 else ">"
            e_type, e_machine = struct.unpack_from(endian + "HH", blob, 16)
            if e_machine == kf.EM_BPF:
                rep = kf.analyze_ebpf(blob, name=display_name, embedded=False, check_extension=False)
                result["kind"] = "ebpf"
                result["verdict"] = rep["verdict"]
                result["findings"] = rep["findings"]
                result["gaps"] = rep["gaps"]
                result["indicators"] = rep["indicators"]
                return result
            if e_type == kf.ET_REL and (b".modinfo" in blob or b"__this_module" in blob):
                rep = kf.analyze_lkm(blob, name=display_name, check_location=False)
                result["kind"] = "lkm"
                result["verdict"] = rep["verdict"]
                result["findings"] = rep["findings"]
                result["gaps"] = rep["gaps"]
                result["indicators"] = rep["indicators"]
                return result
            if e_type in (kf.ET_EXEC, kf.ET_DYN):
                rep = kf.carve_embedded_ebpf(blob, name=display_name)
                if rep["findings"] or rep["gaps"]:
                    result["kind"] = "embedded_ebpf"
                    result["verdict"] = rep["verdict"]
                    result["findings"] = rep["findings"]
                    result["gaps"] = rep["gaps"]
                    result["indicators"] = rep["indicators"]
                return result
    return result


def _describe_carved_payload(
    source_desc: str,
    hp_res: Dict[str, Any],
    pc_res: Dict[str, Any],
) -> str:
    """
    Build a precise, analyst-grade summary proving what a carved hidden payload
    actually is (e.g., 'Detached orphan inode #104 contains a stripped static
    x86-64 ELF invoking memfd_create+execveat+socket+connect').
    """
    t1 = hp_res.get("tier1_structural", {})
    t2 = hp_res.get("tier2_capabilities", {})
    t3 = hp_res.get("tier3_deobf", {})
    container = str(t1.get("container", "RAW"))
    cap = t2.get("capability_graph") or {}
    syscalls = list(cap.get("resolved_syscall_names") or [])
    combos = list(cap.get("high_risk_combos") or [])
    script_ir = t3.get("script_ir") or {}
    crypt_hits = list(t3.get("crypt_hits") or [])
    rec_elfs = list(t3.get("recovered_elfs") or [])

    parts: List[str] = []
    if container.startswith("ELF"):
        adjs: List[str] = []
        if t1.get("is_stripped"):
            adjs.append("stripped")
        if t1.get("is_static"):
            adjs.append("static")
        em = t1.get("e_machine")
        arch = "x86-64 " if em == 62 else ("AArch64 " if em == 183 else ("eBPF " if em == 247 else ""))
        desc = f"{' '.join(adjs)} {arch}ELF".strip()
        if pc_res.get("kind") == "ebpf":
            desc = "EM_BPF eBPF object"
        elif pc_res.get("kind") == "lkm":
            desc = "ET_REL Linux kernel module (LKM)"
        elif pc_res.get("kind") == "embedded_ebpf":
            desc += " with embedded EM_BPF skeleton"
        parts.append(f"a {desc}")
        if syscalls:
            parts.append(f"invoking {'+'.join(syscalls[:10])}")
        if combos:
            parts.append(f"combos=[{','.join(combos[:6])}]")
    elif t2.get("runtime") and t2["runtime"].get("lang") == "raw_x86_64_shellcode":
        parts.append("raw x86-64 direct-syscall shellcode")
        if syscalls:
            parts.append(f"invoking {'+'.join(syscalls[:10])}")
    elif script_ir.get("language"):
        lang = script_ir["language"]
        preds = list(script_ir.get("predicates") or [])
        caps = list(script_ir.get("capabilities") or [])
        parts.append(f"an obfuscated/hidden {lang} script")
        if preds:
            parts.append(f"predicates=[{','.join(preds[:6])}]")
        elif caps:
            parts.append(f"capabilities=[{','.join(caps[:6])}]")
    else:
        parts.append(f"a {container} payload ({hp_res.get('size_bytes', 0)}B)")

    if crypt_hits:
        parts.append(f"XOR/crypt decoded ({len(crypt_hits)} hit(s))")
    if rec_elfs:
        parts.append(f"peeled {len(rec_elfs)} embedded ELF(s)")

    verdict_tag = hp_res.get("verdict", "CLEAN")
    post_p = float(hp_res.get("posterior_p", 0.0))
    if pc_res.get("verdict") in ("CRITICAL_COMPROMISE", "HIGH_RISK"):
        verdict_tag = f"{verdict_tag}/PillarC:{pc_res['verdict']}"

    return f"{source_desc} contains {' '.join(parts)} (HearthProbe={verdict_tag}, p={post_p:.3f})"


def _decode_crypt_hit_blob(raw_blob: bytes, hit: Dict[str, Any]) -> Optional[bytes]:
    """Reconstruct decrypted plaintext bytes from a HearthProbe Tier 3 crypt hit."""
    method = str(hit.get("method", "")).upper()
    key_hex = str(hit.get("key_hex", ""))
    param = int(hit.get("param", 0) or 0)
    if not raw_blob:
        return None
    try:
        if method == "XOR_1B" and key_hex:
            k = int(key_hex, 16) & 0xFF
            return bytes(b ^ k for b in raw_blob)
        if method in ("XOR_MB", "XOR_MULTI", "XOR_KEY") and key_hex:
            key = bytes.fromhex(key_hex)
            if not key:
                return None
            kl = len(key)
            return bytes(raw_blob[i] ^ key[i % kl] for i in range(len(raw_blob)))
        if method == "ADD":
            return bytes((b - param) & 0xFF for b in raw_blob)
        if method == "SUB":
            return bytes((b + param) & 0xFF for b in raw_blob)
        if method == "NOT":
            return bytes((~b) & 0xFF for b in raw_blob)
        if method == "ROL":
            r = param & 7
            return bytes(((b >> r) | ((b << (8 - r)) & 0xFF)) & 0xFF for b in raw_blob)
        if method == "ROR":
            r = param & 7
            return bytes((((b << r) & 0xFF) | (b >> (8 - r))) & 0xFF for b in raw_blob)
    except Exception:
        return None
    return None


def _extract_esp_bootloader_initrds(
    reader: rawfs.RawImageReader,
    rawfs_report: Dict[str, Any],
) -> Tuple[List[Tuple[str, bytes]], Set[str]]:
    """
    Zero-mount, strictly read-only FAT32 ESP bootloader parser & initramfs carver.
    Reads `grub.cfg` and `/loader/entries/*.conf` directly from raw FAT32 clusters
    (cycle-safe, bounded) to discover:
      1. ESP-hosted initramfs blobs (e.g. `/EFI/ubuntu/initrd.img`) to cross-verify
         against raw ext4 `/lib/modules/`.
      2. Non-standard ext4 `/boot/*` initramfs paths referenced by GRUB2 `initrd`
         directives (e.g. `/boot/earlyboot-6.8.0-generic.img`).
    """
    esp_initrd_blobs: List[Tuple[str, bytes]] = []
    ext4_extra_initrd_paths: Set[str] = set()
    seen_esp_paths: Set[str] = set()

    img_type = rawfs_report.get("image_type", "")
    fat_slices: List[Tuple[str, rawfs.PartitionSlice]] = []
    if img_type == "fat32_partition":
        fat_slices.append(("fat32_root", rawfs.PartitionSlice(reader, 0, reader.size, name="fat32_root")))
    else:
        for pinfo in rawfs_report.get("partitions", []):
            if pinfo.get("detected_fs") != "fat32":
                continue
            idx = int(pinfo.get("index", 0))
            start_lba = int(pinfo.get("start_lba", 0))
            size_bytes = int(pinfo.get("size_bytes", 0))
            if size_bytes <= 0:
                continue
            lbl = f"mbr_p{idx}" if img_type == "mbr_disk" else f"gpt_p{idx}"
            fat_slices.append((lbl, rawfs.PartitionSlice(reader, start_lba * 512, size_bytes, name=lbl)))

    for _lbl, pslice in fat_slices:
        vbr = pslice.pread(0, 512)
        if len(vbr) < 512:
            continue
        byts_per_sec = struct.unpack_from("<H", vbr, 11)[0]
        sec_per_clus = vbr[13]
        rsvd_sec_cnt = struct.unpack_from("<H", vbr, 14)[0]
        num_fats = vbr[16]
        tot_sec = struct.unpack_from("<I", vbr, 32)[0] or struct.unpack_from("<H", vbr, 19)[0]
        fat_sz = struct.unpack_from("<I", vbr, 36)[0] or struct.unpack_from("<H", vbr, 22)[0]
        root_clus = struct.unpack_from("<I", vbr, 44)[0]
        if (
            byts_per_sec not in (512, 1024, 2048, 4096)
            or sec_per_clus == 0
            or (sec_per_clus & (sec_per_clus - 1)) != 0
            or rsvd_sec_cnt == 0
            or num_fats not in (1, 2)
            or fat_sz == 0
            or tot_sec == 0
        ):
            continue
        cluster_size = byts_per_sec * sec_per_clus
        data_start_sec = rsvd_sec_cnt + num_fats * fat_sz
        if data_start_sec >= tot_sec:
            continue
        max_valid_clus = ((tot_sec - data_start_sec) // sec_per_clus) + 2
        if root_clus < 2 or root_clus >= max_valid_clus:
            continue
        fat1_off = rsvd_sec_cnt * byts_per_sec
        fat_bytes = fat_sz * byts_per_sec
        data_off = data_start_sec * byts_per_sec
        if fat1_off + fat_bytes > pslice.size or data_off >= pslice.size:
            continue

        fat_cache: Dict[int, bytes] = {}

        def _read_fat(c: int) -> int:
            boff = c * 4
            if boff + 4 > fat_bytes:
                return 0x0FFFFFFF
            pidx = boff // 65536
            pg = fat_cache.get(pidx)
            if pg is None:
                pg = pslice.pread(fat1_off + pidx * 65536, min(65536, fat_bytes - pidx * 65536))
                if len(fat_cache) > 64:
                    fat_cache.clear()
                fat_cache[pidx] = pg
            rel = boff - pidx * 65536
            if rel + 4 > len(pg):
                return 0x0FFFFFFF
            return struct.unpack_from("<I", pg, rel)[0] & 0x0FFFFFFF

        def _read_chain(start_c: int, max_bytes: int) -> bytes:
            if start_c < 2 or start_c >= max_valid_clus or max_bytes <= 0:
                return b""
            out = bytearray()
            seen: Set[int] = set()
            cur = start_c
            max_clus = min(16384, (max_bytes + cluster_size - 1) // cluster_size + 2)
            while 2 <= cur < max_valid_clus and cur not in seen and len(seen) < max_clus:
                seen.add(cur)
                off = data_off + (cur - 2) * cluster_size
                need = min(cluster_size, max_bytes - len(out))
                if need <= 0:
                    break
                out.extend(pslice.pread(off, need))
                if len(out) >= max_bytes:
                    break
                nxt = _read_fat(cur)
                if nxt >= 0x0FFFFFF8 or nxt < 2:
                    break
                cur = nxt
            return bytes(out)

        # Walk FAT32 directory tree (bounded depth & count)
        esp_files: Dict[str, Tuple[str, int, int]] = {}  # lower_path -> (orig_path, start_clus, fsize)
        visited_dirs: Set[int] = set()
        q_dirs: deque[Tuple[int, str, int]] = deque([(root_clus, "", 0)])

        while q_dirs and len(esp_files) < 2048:
            d_clus, d_path, depth = q_dirs.popleft()
            if d_clus in visited_dirs or depth > 16:
                continue
            visited_dirs.add(d_clus)
            dir_bytes = _read_chain(d_clus, 512 * 1024)
            lfn_parts: List[Tuple[int, str]] = []
            for pos in range(0, len(dir_bytes) - 31, 32):
                ent = dir_bytes[pos : pos + 32]
                first = ent[0]
                if first == 0x00:
                    break
                if first == 0xE5:
                    lfn_parts.clear()
                    continue
                attr = ent[11]
                if attr == 0x0F:
                    seq = first & 0x1F
                    if first & 0x40:
                        lfn_parts.clear()
                    chars = ent[1:11] + ent[14:26] + ent[28:32]
                    try:
                        frag = chars.decode("utf-16-le", errors="ignore").split("\x00", 1)[0].rstrip("\uffff")
                    except Exception:
                        frag = ""
                    lfn_parts.append((seq, frag))
                    continue
                if attr & 0x08:  # volume label
                    lfn_parts.clear()
                    continue
                if lfn_parts:
                    lfn_parts.sort(key=lambda x: x[0])
                    name = "".join(p[1] for p in lfn_parts)
                    lfn_parts.clear()
                else:
                    name = rawfs._decode_fat_short_name(ent[:11])
                if not name or name in (".", ".."):
                    continue
                hi = struct.unpack_from("<H", ent, 20)[0]
                lo = struct.unpack_from("<H", ent, 26)[0]
                start_c = (hi << 16) | lo
                fsize = struct.unpack_from("<I", ent, 28)[0]
                fpath = f"{d_path}/{name}"
                if attr & 0x10:
                    if start_c >= 2 and start_c not in visited_dirs:
                        q_dirs.append((start_c, fpath, depth + 1))
                else:
                    esp_files[fpath.lower()] = (fpath, start_c, fsize)

        # Parse GRUB2 grub.cfg and systemd-boot loader/entries/*.conf for initrd references
        referenced_esp_initrds: Set[str] = set()
        for lp, (orig_p, sc, fsz) in sorted(esp_files.items()):
            base = posixpath.basename(lp)
            is_grub = base == "grub.cfg"
            is_sdboot = lp.startswith("/loader/entries/") and lp.endswith(".conf")
            if (is_grub or is_sdboot) and 0 < fsz <= 256 * 1024:
                cfg_txt = _read_chain(sc, fsz).decode("utf-8", errors="replace")
                for ln in cfg_txt.splitlines():
                    s = ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    m = re.match(r"^(?:initrd|initrd16|initrdefi)\s+(.+)$", s, re.IGNORECASE)
                    if not m:
                        continue
                    for tok in m.group(1).strip().split():
                        tok_clean = tok.strip("\"'")
                        if not tok_clean.startswith("/"):
                            continue
                        norm_tok = posixpath.normpath(tok_clean)
                        if norm_tok.lower() in esp_files:
                            referenced_esp_initrds.add(norm_tok.lower())
                        elif norm_tok.lower().startswith("/boot/"):
                            ext4_extra_initrd_paths.add(norm_tok)
            # Also auto-discover any initrd*/initramfs* file placed directly on the ESP
            if lp.startswith("/efi/") and base.startswith(("initrd", "initramfs")) and fsz >= 64:
                referenced_esp_initrds.add(lp)

        for lp in sorted(referenced_esp_initrds):
            entry = esp_files.get(lp)
            if entry is None:
                continue
            orig_p, sc, fsz = entry
            if fsz < 64 or fsz > MAX_SINGLE_FILE_EXTRACT_BYTES or lp in seen_esp_paths:
                continue
            seen_esp_paths.add(lp)
            blob = _read_chain(sc, fsz)
            if len(blob) >= 64:
                esp_initrd_blobs.append((orig_p, blob))

    return esp_initrd_blobs, ext4_extra_initrd_paths


def _run_stage1_carved_escalations(
    reader: rawfs.RawImageReader,
    rawfs_report: Dict[str, Any],
    ext4_vols: Dict[str, rawfs.Ext4Volume],
    queue: pers.PrioritizedFindingQueue,
) -> List[Dict[str, Any]]:
    """
    CRITICAL SEAM CLOSURE:
    Carve raw bytes for hidden Stage 1 discoveries in:
      (a) post-GPT / inter-partition / MBR gaps
      (b) detached / unreachable / active orphan allocated ext4 inodes
      (c) hidden `rec_len` dir-slack target inodes
      (d) large non-allowlisted xattrs & file tail slack
    and stream them directly into HearthProbe (Tier 1-4) AND Pillar C (`EM_BPF`/LKM).
    """
    escalations: List[Dict[str, Any]] = []
    seen_carves: Set[Tuple[str, str]] = set()

    for f in rawfs_report.get("findings", []):
        if len(escalations) >= MAX_CARVED_PAYLOADS:
            queue.add_gap(
                code="GUARDIAN_CARVE_CAP_REACHED",
                path="raw://carve_escalations",
                summary=f"Raw-carved payload escalation cap ({MAX_CARVED_PAYLOADS}) reached",
                evidence={"cap": MAX_CARVED_PAYLOADS},
            )
            break

        code = str(f.get("code", ""))
        aliases = set(f.get("aliases") or [])
        ev = f.get("evidence") or {}

        raw_blob: bytes = b""
        virtual_path = ""
        source_kind = ""
        source_desc = ""
        file_mode = 0o100755

        # (a) Post-GPT / inter-partition / MBR gaps
        if code in ("BOOT_POST_GPT_GAP_NONZERO", "BOOT_INTER_PARTITION_GAP_NONZERO", "BOOT_MBR_GAP_NONZERO") or "BOOT_GAP_NONZERO" in aliases:
            byte_off = ev.get("byte_offset")
            byte_cnt = ev.get("byte_count")
            if isinstance(byte_off, int) and isinstance(byte_cnt, int) and byte_cnt > 0:
                read_len = min(byte_cnt, MAX_CARVED_PAYLOAD_BYTES)
                raw_blob = _trim_raw_carved_blob(reader.pread(byte_off, read_len))
                gap_lbl = sanitize_str(str(ev.get("gap_label", "gap")))
                lba_s = ev.get("lba_start", 0)
                lba_e = ev.get("lba_end", 0)
                virtual_path = f"raw://gap/{gap_lbl}@lba_{lba_s}_{lba_e}"
                source_kind = "disk_gap"
                source_desc = f"Hidden {gap_lbl} (LBA {lba_s}..{lba_e})"

        # (b) Detached / active orphan allocated ext4 inodes
        elif code in ("EXT4_ORPHAN_INODE_ACTIVE", "EXT4_UNREACHABLE_ALLOCATED_INODE"):
            part = str(ev.get("partition", ""))
            ino = ev.get("inode")
            vol = ext4_vols.get(part)
            if vol is not None and isinstance(ino, int):
                inode = vol.read_inode(ino)
                if inode is not None and inode["size"] > 0:
                    exts, _ = vol.get_extents_or_blocks(inode, f"<carve_orphan:#{ino}>")
                    raw_blob = vol.read_inode_data(inode, exts, max_bytes=MAX_CARVED_PAYLOAD_BYTES)
                    file_mode = int(inode["mode"]) or 0o100755
                    virtual_path = f"ext4://{part}/orphan/inode_{ino}"
                    source_kind = "orphan_inode"
                    label_kind = "Active orphan" if code == "EXT4_ORPHAN_INODE_ACTIVE" else "Detached orphan"
                    source_desc = f"{label_kind} inode #{ino}"

        # (c) Hidden rec_len dir-slack target inodes
        elif code == "EXT4_DIRENT_SLACK_HIDDEN":
            part = str(ev.get("partition", ""))
            ino = ev.get("target_inode")
            hname = sanitize_str(str(ev.get("hidden_name", f"inode_{ino}")))
            ddir = sanitize_str(str(ev.get("directory", "/")))
            vol = ext4_vols.get(part)
            if vol is not None and isinstance(ino, int):
                inode = vol.read_inode(ino)
                if inode is not None and inode["type"] == 0x8000 and inode["size"] > 0:
                    exts, _ = vol.get_extents_or_blocks(inode, f"<carve_dirslack:#{ino}>")
                    raw_blob = vol.read_inode_data(inode, exts, max_bytes=MAX_CARVED_PAYLOAD_BYTES)
                    file_mode = int(inode["mode"]) or 0o100755
                    virtual_path = f"ext4://{part}{ddir.rstrip('/')}/{hname}#dirslack_inode_{ino}"
                    source_kind = "dir_slack_inode"
                    source_desc = f"Hidden dir-slack entry '{hname}' (inode #{ino} in {ddir})"

        # (d1) Large/non-allowlisted xattrs
        elif code in ("EXT4_XATTR_UNEXPECTED_NAMESPACE", "EXT4_XATTR_LARGE_PAYLOAD"):
            part = str(ev.get("partition", ""))
            ino = ev.get("inode")
            xname = str(ev.get("xattr_name", ""))
            fpath = sanitize_str(str(ev.get("path", f"inode_{ino}")))
            vol = ext4_vols.get(part)
            if vol is not None and isinstance(ino, int) and xname:
                inode = vol.read_inode(ino)
                if inode is not None:
                    raw_blob = _extract_xattr_value_bytes(vol, inode, xname)[:MAX_CARVED_PAYLOAD_BYTES]
                    virtual_path = f"ext4://{part}{fpath}#xattr:{xname}"
                    source_kind = "xattr_payload"
                    source_desc = f"Xattr '{xname}' on {fpath} (inode #{ino})"

        # (d2) File tail slack
        elif code == "EXT4_FILE_TAIL_SLACK":
            part = str(ev.get("partition", ""))
            pblk = ev.get("physical_block")
            fsize = ev.get("logical_size")
            bs = ev.get("block_size")
            fpath = sanitize_str(str(ev.get("path", "unknown")))
            vol = ext4_vols.get(part)
            if vol is not None and isinstance(pblk, int) and isinstance(fsize, int) and isinstance(bs, int) and bs > 0:
                blk = vol.read_block(pblk)
                if blk is not None:
                    slack = blk[fsize % bs :]
                    raw_blob = _trim_raw_carved_blob(slack)
                    virtual_path = f"ext4://{part}{fpath}#tail_slack_blk_{pblk}"
                    source_kind = "tail_slack"
                    source_desc = f"File tail slack on {fpath} (block #{pblk})"

        if not raw_blob or len(raw_blob) < 4:
            continue

        blob_sha = hashlib.sha256(raw_blob).hexdigest()
        dedup_k = (virtual_path, blob_sha)
        if dedup_k in seen_carves:
            continue
        seen_carves.add(dedup_k)

        # Stream carved bytes directly into HearthProbe (Tier 1-4) AND Pillar C!
        hp_res = scan_bytes_with_hearthprobe(
            data=raw_blob,
            virtual_path=virtual_path,
            file_mode=file_mode,
            rootfs_oracle=None,
        )
        pc_res = _inspect_blob_pillar_c(raw_blob, virtual_path)

        t1 = hp_res["tier1_structural"]
        t2 = hp_res["tier2_capabilities"]
        t3 = hp_res["tier3_deobf"]
        cap = t2.get("capability_graph") or {}
        syscalls = list(cap.get("resolved_syscall_names") or [])
        combos = list(cap.get("high_risk_combos") or [])
        eff_is_static = bool(t1.get("is_static", False))
        eff_is_stripped = bool(t1.get("is_stripped", False))

        # SEAM-01 CLOSURE: Harvest XOR/crypt-decoded recovered ELFs from Tier 3!
        # When an ELF hidden in ext4 xattr or tail-slack is XOR/crypt-obfuscated,
        # outer container is RAW so t2 is empty; re-analyze the decrypted plaintext
        # ELF directly with Tier 2 syscall extraction AND Pillar C (EM_BPF/LKM)!
        crypt_hits = list(t3.get("crypt_hits") or [])
        recovered_elfs = list(t3.get("recovered_elfs") or [])
        for relf in recovered_elfs:
            for c in relf.get("high_risk_combos") or []:
                if c not in combos:
                    combos.append(c)

        decoded_elf_methods: List[str] = []
        core = hp.get_native_core()
        for hit in crypt_hits[:4]:
            dec_blob = _decode_crypt_hit_blob(raw_blob, hit)
            if not dec_blob or len(dec_blob) < 52:
                continue
            dec_trimmed = _trim_raw_carved_blob(dec_blob)
            if dec_trimmed.startswith(b"\x7fELF") and len(dec_trimmed) >= 52:
                decoded_elf_methods.append(str(hit.get("method", "CRYPT")))
                d_elf = hp.parse_elf(dec_trimmed, len(dec_trimmed))
                if d_elf.get("is_static"):
                    eff_is_static = True
                if d_elf.get("is_stripped"):
                    eff_is_stripped = True
                d_sc = None
                if d_elf.get("e_machine") == 62 and d_elf.get("pf_x_segments"):
                    d_va, d_code = d_elf["pf_x_segments"][0]
                    d_sc = core.extract_x86_64_syscalls(d_code, d_va)
                d_cap = hp.build_capability_graph(
                    d_sc,
                    d_elf.get("dynsym_imports", []),
                    dec_trimmed,
                    bool(d_elf.get("is_static", False)),
                    bool(d_elf.get("is_stripped", False)),
                )
                for sn in d_cap.get("resolved_syscall_names") or []:
                    if sn not in syscalls:
                        syscalls.append(sn)
                for c in d_cap.get("high_risk_combos") or []:
                    if c not in combos:
                        combos.append(c)
                if pc_res.get("kind") is None:
                    dec_pc = _inspect_blob_pillar_c(dec_trimmed, f"{virtual_path}#decoded:{hit.get('method')}")
                    if dec_pc.get("kind") is not None:
                        pc_res = dec_pc

        syscalls.sort()
        combos.sort()
        summary = _describe_carved_payload(source_desc, hp_res, pc_res)
        if decoded_elf_methods and syscalls:
            summary += f" [decrypted {'/'.join(sorted(set(decoded_elf_methods)))} ELF syscalls={'+'.join(syscalls[:8])}]"

        # Determine escalated severity
        is_crit = (
            hp_res["verdict"] == "CRITICAL_COMPROMISE"
            or pc_res["verdict"] == "CRITICAL_COMPROMISE"
            or bool(combos)
            or (t1["container"].startswith("ELF") and (bool(syscalls) or eff_is_static or eff_is_stripped))
            or bool(recovered_elfs)
            or (t2.get("runtime") is not None and t2["runtime"].get("lang") == "raw_x86_64_shellcode")
            or pc_res.get("kind") in ("ebpf", "lkm", "embedded_ebpf")
        )
        is_high = (
            is_crit
            or hp_res["verdict"] == "HIGH_RISK"
            or pc_res["verdict"] == "HIGH_RISK"
            or bool(crypt_hits)
            or bool((t3.get("script_ir") or {}).get("predicates"))
            or t1["container"] in ("ELF64", "ELF32", "SCRIPT", "WASM", "PYC", "LUAC")
        )
        is_med = (
            is_high
            or hp_res["verdict"] == "SUSPICIOUS"
            or pc_res["verdict"] == "SUSPICIOUS"
            or bool(t1.get("anomalies"))
        )

        esc_record: Dict[str, Any] = {
            "source_finding_code": code,
            "source_kind": source_kind,
            "virtual_path": sanitize_str(virtual_path),
            "sha256": blob_sha,
            "size_bytes": len(raw_blob),
            "container": t1["container"],
            "hearthprobe_verdict": hp_res["verdict"],
            "hearthprobe_posterior_p": hp_res["posterior_p"],
            "resolved_syscalls": syscalls,
            "high_risk_combos": combos,
            "decoded_elf_methods": sorted(set(decoded_elf_methods)),
            "pillar_c_kind": pc_res["kind"],
            "pillar_c_verdict": pc_res["verdict"],
            "summary": sanitize_str(summary),
        }
        escalations.append(esc_record)

        if is_med:
            esc_sev = "CRITICAL_COMPROMISE" if is_crit else ("HIGH_RISK" if is_high else "MEDIUM_SUSPICIOUS")
            esc_aliases = ["RAW_CARVED_PAYLOAD_ESCALATION"]
            if source_kind in ("orphan_inode", "dir_slack_inode") and (t1["container"].startswith("ELF") or t1["container"] == "SCRIPT" or bool(recovered_elfs)):
                esc_aliases.append("CV_ORPHAN_INODE_EXEC")
            if source_kind == "xattr_payload":
                esc_aliases.append("RAW_CARVED_XATTR_IMPLANT")
            elif source_kind == "tail_slack":
                esc_aliases.append("RAW_CARVED_TAIL_SLACK_IMPLANT")
            if crypt_hits:
                if any("XOR" in str(h.get("method", "")).upper() for h in crypt_hits):
                    esc_aliases.append("DEOBF_XOR_DECODED")
                esc_aliases.append("DEOBF_CRYPT_DECODED")
            sc_set = set(syscalls)
            combo_set = set(combos)
            if len(sc_set & {"memfd_create", "execveat", "socket", "connect"}) >= 3 or "CAP_OBFUSCATED_SYSCALL_FOLDED" in combo_set:
                esc_aliases.append("ASM_DIRECT_SYSCALL_SEQUENCE")
            if (eff_is_static or bool(recovered_elfs)) and (
                {"memfd_create", "execveat"}.issubset(sc_set)
                or bool(combo_set & {"CAP_COMBO_FILELESS_EXEC", "CAP_COMBO_FILELESS_C2"})
            ):
                esc_aliases.append("STATIC_CAP_MEMEXEC")
            for c in combos:
                esc_aliases.append(f"SYSCALL_COMBO_{c}")
            if pc_res["kind"] in ("ebpf", "embedded_ebpf"):
                esc_aliases.append("RAW_CARVED_EBPF_IMPLANT")
            elif pc_res["kind"] == "lkm":
                esc_aliases.append("RAW_CARVED_LKM_IMPLANT")

            queue.add(
                code="RAW_CARVED_PAYLOAD_ESCALATION",
                severity=esc_sev,
                category="carved_payload",
                path=virtual_path,
                summary=summary,
                evidence={
                    "source_finding_code": code,
                    "source_kind": source_kind,
                    "sha256": blob_sha,
                    "size_bytes": len(raw_blob),
                    "container": t1["container"],
                    "is_static": eff_is_static,
                    "is_stripped": eff_is_stripped,
                    "resolved_syscalls": syscalls,
                    "high_risk_combos": combos,
                    "hearthprobe_verdict": hp_res["verdict"],
                    "hearthprobe_posterior_p": hp_res["posterior_p"],
                    "t1_anomalies": t1.get("anomalies", []),
                    "t3_crypt_hits": len(crypt_hits),
                    "t3_crypt_methods": sorted({str(h.get("method", "")) for h in crypt_hits}),
                    "t3_deobf_chains": t3.get("deobf_chains", [])[:8],
                    "script_ir_predicates": (t3.get("script_ir") or {}).get("predicates", []),
                    "pillar_c_kind": pc_res["kind"],
                    "pillar_c_verdict": pc_res["verdict"],
                    "pillar_c_indicators": pc_res["indicators"],
                },
                aliases=sorted(set(esc_aliases)),
                dedup_key=f"carved_esc:{virtual_path}:{blob_sha}",
            )

        # Propagate any Pillar C findings & gaps from the carved payload directly into the unified queue
        for pf in pc_res["findings"]:
            queue.add(
                code=pf["code"],
                severity=pf["severity"],
                category="carved_kernel_ebpf",
                path=virtual_path,
                summary=f"[Carved {source_kind}] {pf['summary']}",
                evidence=dict(pf.get("evidence", {}), source_finding_code=code, carved_sha256=blob_sha),
                aliases=pf.get("aliases"),
                dedup_key=f"carved_pc:{pf['code']}:{virtual_path}:{blob_sha}",
            )
        for pg in pc_res["gaps"]:
            queue.add_gap(
                code=pg["code"],
                path=virtual_path,
                summary=f"[Carved {source_kind}] {pg['summary']}",
                evidence=dict(pg.get("evidence", {}), source_finding_code=code),
            )
        for gap_name in hp_res.get("coverage_gaps", []):
            queue.add_gap(
                code=gap_name,
                path=virtual_path,
                summary=f"[Carved {source_kind}] HearthProbe coverage gap: {gap_name}",
                evidence={"source_finding_code": code, "sha256": blob_sha},
            )

    escalations.sort(key=lambda e: (e["virtual_path"], e["sha256"]))
    return escalations


# =============================================================================
# Stage 2 — Zero-Mount Raw Ext4 Single-Pass Extractor + Pillar C + HearthProbe
# =============================================================================

def _read_ext4_symlink_target(vol: rawfs.Ext4Volume, inode: Dict[str, Any], full_path: str) -> bytes:
    """Safely read raw ext4 symlink target bytes without ever following it."""
    if inode["blocks_512"] == 0 and inode["size"] <= 60:
        return bytes(inode["i_block"][: inode["size"]])
    exts, _ = vol.get_extents_or_blocks(inode, full_path)
    return vol.read_inode_data(inode, exts, max_bytes=MAX_SYMLINK_TARGET_BYTES)


def _should_stage_path(full_path: str) -> bool:
    if full_path in ("/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"):
        return True
    if any(full_path.startswith(p) for p in _STAGE_PREFIXES):
        return True
    base = posixpath.basename(full_path)
    if base in ("sitecustomize.py", "usercustomize.py") or base.endswith(".pth"):
        return True
    return False


def _safe_stage_relpath(full_path: str) -> Optional[str]:
    """Ensure a canonical ext4 path cannot escape the ephemeral staging directory."""
    if not full_path.startswith("/"):
        return None
    parts = [p for p in full_path.split("/") if p]
    if not parts:
        return None
    for seg in parts:
        if seg in (".", "..") or "\x00" in seg or "/" in seg:
            return None
    return os.path.join(*parts)


def _stage_mkdir(stage_root: str, full_path: str, mode: Optional[int] = None) -> None:
    """
    Create staged directory hierarchy with explicit umask-independent permissions
    preserving raw ext4 inode mode (preventing host `umask 0000` from creating
    false-positive 0777 directories while preserving genuinely unsafe ext4 modes).
    """
    rel = _safe_stage_relpath(full_path)
    if rel is None:
        return
    parts = [p for p in full_path.split("/") if p]
    cur = stage_root
    try:
        for i, seg in enumerate(parts):
            cur = os.path.join(cur, seg)
            if not os.path.lexists(cur):
                os.mkdir(cur, 0o755)
                os.chmod(cur, 0o755)
            if i == len(parts) - 1 and mode is not None and not os.path.islink(cur):
                os.chmod(cur, (mode & 0o777) | 0o700)
    except OSError:
        pass


def _stage_write_file(stage_root: str, full_path: str, data: bytes, mode: int) -> Optional[str]:
    rel = _safe_stage_relpath(full_path)
    if rel is None:
        return None
    dst = os.path.join(stage_root, rel)
    try:
        parent_virtual = posixpath.dirname(full_path)
        if parent_virtual and parent_virtual != "/":
            _stage_mkdir(stage_root, parent_virtual, mode=None)
        # Never overwrite an existing symlink (avoid symlink follow during staging)
        if os.path.lexists(dst):
            return dst
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(dst, flags, 0o600)
        try:
            mv = memoryview(data)
            written = 0
            while written < len(mv):
                written += os.write(fd, mv[written:])
            # Preserve exact raw ext4 group/other permission bits (umask-independent)
            os.fchmod(fd, (mode & 0o777) | 0o600)
        finally:
            os.close(fd)
        return dst
    except OSError:
        return None


def _stage_write_symlink(stage_root: str, full_path: str, target_bytes: bytes) -> None:
    rel = _safe_stage_relpath(full_path)
    if rel is None:
        return
    dst = os.path.join(stage_root, rel)
    try:
        parent_virtual = posixpath.dirname(full_path)
        if parent_virtual and parent_virtual != "/":
            _stage_mkdir(stage_root, parent_virtual, mode=None)
        if not os.path.lexists(dst):
            tgt_str = os.fsdecode(target_bytes.split(b"\x00", 1)[0])
            os.symlink(tgt_str, dst)
    except OSError:
        pass


def _select_root_and_boot_ext4(
    ext4_vols: Dict[str, rawfs.Ext4Volume],
) -> Tuple[Optional[str], Optional[str]]:
    """
    Classify ext4 volumes into (root_label, separate_boot_label).
    Prefers the partition containing `/etc`, `/usr`, or `/var` as rootfs;
    if another ext4 partition contains `/grub` or `/initrd*`/`/initramfs*`
    without `/etc`, identifies it as a separate `/boot` partition.
    """
    if not ext4_vols:
        return None, None
    if len(ext4_vols) == 1:
        only = next(iter(ext4_vols.keys()))
        return only, None

    root_scores: Dict[str, Tuple[int, int]] = {}
    boot_candidates: List[str] = []

    for label, vol in sorted(ext4_vols.items()):
        top_names: Set[str] = set()
        root_ino = vol.read_inode(2)
        if root_ino is not None and root_ino["type"] == 0x4000:
            exts, _ = vol.get_extents_or_blocks(root_ino, "/")
            for _lblk, pblk, count, unw in exts:
                if unw:
                    continue
                for bi in range(count):
                    blk = vol.read_block(pblk + bi)
                    if not blk:
                        continue
                    off = 0
                    while off + 8 <= len(blk):
                        e_ino, rlen, nlen, _ft = struct.unpack_from("<IHBB", blk, off)
                        if rlen < 8 or (rlen % 4) != 0 or off + rlen > len(blk):
                            break
                        if e_ino != 0 and nlen > 0 and off + 8 + nlen <= off + rlen:
                            nm = blk[off + 8 : off + 8 + nlen].decode("utf-8", errors="replace")
                            if nm not in (".", ".."):
                                top_names.add(nm)
                        off += rlen
        r_score = sum(1 for k in ("etc", "usr", "var", "bin", "lib") if k in top_names)
        root_scores[label] = (r_score, vol.blocks_count * vol.block_size)
        is_boot_like = (
            "etc" not in top_names
            and (
                "grub" in top_names
                or "grub2" in top_names
                or any(n.startswith(("initrd", "initramfs", "vmlinuz")) for n in top_names)
            )
        )
        if is_boot_like:
            boot_candidates.append(label)

    root_label = max(root_scores.keys(), key=lambda lbl: (root_scores[lbl][0], root_scores[lbl][1], lbl))
    sep_boot = next((b for b in sorted(boot_candidates) if b != root_label), None)
    return root_label, sep_boot


def _extract_raw_ext4_volume(
    vol: rawfs.Ext4Volume,
    vol_label: str,
    stage_root: str,
    queue: pers.PrioritizedFindingQueue,
    extract_all_contents_for_stage: bool = False,
) -> Dict[str, Any]:
    """
    Single-pass pure-userspace read-only raw ext4 traversal.
    Performs inode deduplication (hardlinks read/hashed once), enforces strict
    per-file (32 MiB) and total (256 MiB) byte caps, builds V_off + dpkg maps,
    and populates the ephemeral staging directory with metadata/config/module/dpkg files.
    """
    files_voff: Dict[str, Dict[str, Any]] = {}
    inode_content_cache: Dict[int, Dict[str, Any]] = {}  # ino -> {bytes, sha256, md5, size, mode, truncated}
    path_to_ino: Dict[str, int] = {}
    dpkg_md5_raw: Dict[str, bytes] = {}
    dpkg_list_raw: Dict[str, bytes] = {}
    embedded_snapshot_bytes: Optional[bytes] = None
    usrmerge = False
    dirty_journal = bool(vol.feature_incompat & 0x0004)
    total_read_bytes = 0
    total_staged_bytes = 0
    budget_exhausted = False
    stage_budget_exhausted = False
    inodes_visited = 0
    hardlinks_deduped = 0

    visited_dirs: Set[int] = set()
    bfs: deque[Tuple[int, str, int]] = deque([(2, "", 0)])

    while bfs:
        dir_ino, dir_path, depth = bfs.popleft()
        if dir_ino in visited_dirs or depth > MAX_DIR_DEPTH:
            continue
        visited_dirs.add(dir_ino)

        dir_inode = vol.read_inode(dir_ino)
        if dir_inode is None or dir_inode["type"] != 0x4000:
            continue

        if dir_path and (extract_all_contents_for_stage or _should_stage_path(dir_path + "/")):
            _stage_mkdir(stage_root, dir_path, mode=int(dir_inode["mode"]))

        is_htree = bool(dir_inode["flags"] & 0x00001000)
        dir_exts, _ = vol.get_extents_or_blocks(dir_inode, dir_path or "/")

        # Collect entries in deterministic name order per directory
        dir_children: List[Tuple[str, int, bytes]] = []
        for lblk, pblk, count, is_unwritten in dir_exts:
            if is_unwritten:
                continue
            for bi in range(count):
                blk_data = vol.read_block(pblk + bi)
                if blk_data is None:
                    continue
                if is_htree and (lblk + bi) > 0 and len(blk_data) >= 8:
                    i0, r0 = struct.unpack_from("<IH", blk_data, 0)
                    if i0 == 0 and r0 == vol.block_size:
                        continue
                off = 0
                bsize = len(blk_data)
                while off + 8 <= bsize:
                    e_ino, rec_len, name_len, _ft = struct.unpack_from("<IHBB", blk_data, off)
                    if rec_len < 8 or (rec_len % 4) != 0 or off + rec_len > bsize:
                        break
                    if e_ino != 0 and name_len > 0 and off + 8 + name_len <= off + rec_len:
                        raw_name = blk_data[off + 8 : off + 8 + name_len]
                        if raw_name not in (b".", b".."):
                            clean_name = rawfs.sanitize_bytes_name(raw_name)["text"]
                            dir_children.append((clean_name, e_ino, raw_name))
                    off += rec_len

        dir_children.sort(key=lambda item: (item[0], item[1]))

        for clean_name, e_ino, _raw_name in dir_children:
            inodes_visited += 1
            if inodes_visited > MAX_INODES_WALK:
                queue.add_gap(
                    code="GUARDIAN_INODE_WALK_CAP_EXCEEDED",
                    path=dir_path or "/",
                    summary=f"Stage 2 raw ext4 walk cap ({MAX_INODES_WALK} entries) reached on {vol_label}",
                    evidence={"partition": vol_label, "cap": MAX_INODES_WALK},
                    dedup_key=f"s2_walk_cap:{vol_label}",
                )
                bfs.clear()
                break

            full_path = f"{dir_path}/{clean_name}"
            child_inode = vol.read_inode(e_ino)
            if child_inode is None:
                continue

            ctype = child_inode["type"]
            ftype = _EXT4_INODE_TYPE_MAP.get(ctype, "other")

            if ftype == "dir":
                if e_ino not in visited_dirs:
                    bfs.append((e_ino, full_path, depth + 1))
                continue

            if ftype == "lnk":
                tgt_bytes = _read_ext4_symlink_target(vol, child_inode, full_path)
                tgt_str = rawfs.sanitize_bytes_name(tgt_bytes)["text"]
                if full_path in ("/bin", "/sbin", "/lib"):
                    norm_t = tgt_str.lstrip("/")
                    if norm_t == f"usr{full_path}" or norm_t.endswith(f"/usr{full_path}"):
                        usrmerge = True
                if extract_all_contents_for_stage or _should_stage_path(full_path):
                    _stage_write_symlink(stage_root, full_path, tgt_bytes)
                xattrs = cv._extract_inode_xattrs_raw(vol, child_inode)
                files_voff[full_path] = {
                    "vol": vol_label,
                    "path": full_path,
                    "ino": int(child_inode["ino"]),
                    "type": "lnk",
                    "size": int(child_inode["size"]),
                    "mode": f"0{child_inode['mode']:o}",
                    "uid": int(child_inode["uid"]),
                    "gid": int(child_inode["gid"]),
                    "mtime_ns": int(child_inode["mtime_s"]) * 1_000_000_000 + int(child_inode["mtime_ns"]),
                    "ctime_ns": int(child_inode["ctime_s"]) * 1_000_000_000 + int(child_inode["ctime_ns"]),
                    "crtime_ns": (
                        int(child_inode["crtime_s"]) * 1_000_000_000 + int(child_inode["crtime_ns"])
                        if child_inode.get("has_crtime")
                        else 0
                    ),
                    "sha256": None,
                    "md5": None,
                    "symlink_target": tgt_str,
                    "xattrs": xattrs,
                    "xattr_sha256": cv.compute_xattr_sha256(xattrs),
                    "security_capability": xattrs.get("security.capability"),
                }
                continue

            if ftype != "reg":
                continue

            # Regular file with inode deduplication (hardlinks read once!)
            path_to_ino[full_path] = e_ino
            fsize = int(child_inode["size"])
            cached = inode_content_cache.get(e_ino)
            if cached is not None:
                hardlinks_deduped += 1
                data_bytes: Optional[bytes] = cached["bytes"]
                sha256_hex: Optional[str] = cached["sha256"]
                md5_hex: Optional[str] = cached["md5"]
            else:
                data_bytes = None
                sha256_hex = None
                md5_hex = None
                if fsize > MAX_SINGLE_FILE_EXTRACT_BYTES:
                    queue.add_gap(
                        code="GUARDIAN_FILE_OVERSIZE_SKIPPED",
                        path=full_path,
                        summary=f"Regular file exceeded per-file extraction cap ({fsize}B > {MAX_SINGLE_FILE_EXTRACT_BYTES}B): {full_path}",
                        evidence={"partition": vol_label, "inode": e_ino, "size": fsize, "cap": MAX_SINGLE_FILE_EXTRACT_BYTES},
                        dedup_key=f"s2_oversize:{vol_label}:{e_ino}",
                    )
                elif total_read_bytes + fsize > MAX_TOTAL_EXTRACT_BYTES:
                    if not budget_exhausted:
                        budget_exhausted = True
                        queue.add_gap(
                            code="GUARDIAN_EXTRACT_BUDGET_EXCEEDED",
                            path=full_path,
                            summary=f"Total raw ext4 extraction memory budget ({MAX_TOTAL_EXTRACT_BYTES}B) exceeded on {vol_label}",
                            evidence={"partition": vol_label, "total_read_bytes": total_read_bytes, "cap": MAX_TOTAL_EXTRACT_BYTES},
                            dedup_key=f"s2_budget:{vol_label}",
                        )
                else:
                    child_exts, _ = vol.get_extents_or_blocks(child_inode, full_path)
                    data_bytes = vol.read_inode_data(child_inode, child_exts, max_bytes=MAX_SINGLE_FILE_EXTRACT_BYTES)
                    total_read_bytes += len(data_bytes)
                    sha256_hex = hashlib.sha256(data_bytes).hexdigest()
                    md5_hex = hashlib.md5(data_bytes).hexdigest()

                inode_content_cache[e_ino] = {
                    "bytes": data_bytes,
                    "sha256": sha256_hex,
                    "md5": md5_hex,
                    "size": fsize,
                    "mode": int(child_inode["mode"]),
                    "primary_path": full_path,
                }

            # Capture raw dpkg provenance files & embedded live snapshot
            if data_bytes is not None:
                if full_path.startswith("/var/lib/dpkg/info/"):
                    if full_path.endswith(".md5sums"):
                        pkg = posixpath.basename(full_path)[:-8].split(":")[0]
                        dpkg_md5_raw[pkg] = data_bytes
                    elif full_path.endswith(".list"):
                        pkg = posixpath.basename(full_path)[:-5].split(":")[0]
                        dpkg_list_raw[pkg] = data_bytes
                if full_path in (
                    "/var/lib/hearthav/snapshots/latest.json",
                    "/var/lib/hearthav/snapshots/latest.cbor",
                ):
                    embedded_snapshot_bytes = data_bytes

                # Stage bounded metadata/config/dpkg/module files for Tier 0, Pillar C cross-verify, and Persistence
                if extract_all_contents_for_stage or _should_stage_path(full_path):
                    if len(data_bytes) <= MAX_STAGED_FILE_BYTES and total_staged_bytes + len(data_bytes) <= MAX_STAGED_TOTAL_BYTES:
                        if _stage_write_file(stage_root, full_path, data_bytes, int(child_inode["mode"])) is not None:
                            total_staged_bytes += len(data_bytes)
                    elif not stage_budget_exhausted and total_staged_bytes + len(data_bytes) > MAX_STAGED_TOTAL_BYTES:
                        stage_budget_exhausted = True
                        queue.add_gap(
                            code="GUARDIAN_STAGE_BUDGET_EXCEEDED",
                            path=full_path,
                            summary=f"Ephemeral metadata staging budget ({MAX_STAGED_TOTAL_BYTES}B) exceeded",
                            evidence={"partition": vol_label, "staged_bytes": total_staged_bytes},
                            dedup_key=f"s2_stage_budget:{vol_label}",
                        )

            xattrs = cv._extract_inode_xattrs_raw(vol, child_inode)
            files_voff[full_path] = {
                "vol": vol_label,
                "path": full_path,
                "ino": int(child_inode["ino"]),
                "type": "reg",
                "size": fsize,
                "mode": f"0{child_inode['mode']:o}",
                "uid": int(child_inode["uid"]),
                "gid": int(child_inode["gid"]),
                "mtime_ns": int(child_inode["mtime_s"]) * 1_000_000_000 + int(child_inode["mtime_ns"]),
                "ctime_ns": int(child_inode["ctime_s"]) * 1_000_000_000 + int(child_inode["ctime_ns"]),
                "crtime_ns": (
                    int(child_inode["crtime_s"]) * 1_000_000_000 + int(child_inode["crtime_ns"])
                    if child_inode.get("has_crtime")
                    else 0
                ),
                "sha256": sha256_hex,
                "md5": md5_hex,
                "xattrs": xattrs,
                "xattr_sha256": cv.compute_xattr_sha256(xattrs),
                "security_capability": xattrs.get("security.capability"),
            }

    dpkg_pkg_view = cv._parse_raw_dpkg_maps(dpkg_md5_raw, dpkg_list_raw, usrmerge=usrmerge)

    return {
        "vol_label": vol_label,
        "usrmerge": usrmerge,
        "dirty_journal": dirty_journal,
        "files_voff": files_voff,
        "inode_cache": inode_content_cache,
        "path_to_ino": path_to_ino,
        "dpkg_pkg_view": dpkg_pkg_view,
        "embedded_snapshot_bytes": embedded_snapshot_bytes,
        "stats": {
            "entries_walked": inodes_visited,
            "regular_files_indexed": len(path_to_ino),
            "unique_inodes_cached": len(inode_content_cache),
            "hardlinks_deduped": hardlinks_deduped,
            "total_read_bytes": total_read_bytes,
            "total_staged_bytes": total_staged_bytes,
        },
    }


def _infer_expected_kernel_release(files_voff: Dict[str, Dict[str, Any]]) -> Optional[str]:
    """Infer kernel release string if a single `/lib/modules/<ver>/` or `/usr/lib/modules/<ver>/` exists."""
    releases: Set[str] = set()
    for p in files_voff:
        for pref in ("/lib/modules/", "/usr/lib/modules/"):
            if p.startswith(pref):
                rest = p[len(pref):]
                ver = rest.split("/", 1)[0]
                if ver and any(ch.isdigit() for ch in ver):
                    releases.add(ver)
    if len(releases) == 1:
        return next(iter(releases))
    return None


def _should_deep_probe_file(
    full_path: str,
    data: bytes,
    file_mode: int,
    prov: Dict[str, Any],
) -> bool:
    """
    Fast-path HearthProbe filter:
      - Skip verified-clean non-critical Tier 0 distro binaries (blazing speed!)
      - ALWAYS deep-scan TAMPERED_PKG, GHOST_SYS_BIN, UNVERIFIED_PKG_NO_MD5,
        persistence-linked files, unpackaged executables/scripts/archives/polyglots,
        and any critical target with anomalies.
    """
    pclass = prov.get("class", "UNPACKAGED")
    if pclass in ("TAMPERED_PKG", "GHOST_SYS_BIN", "UNVERIFIED_PKG_NO_MD5"):
        return True
    if prov.get("anomalies") and prov["anomalies"] != ["OWNED_NO_MD5SUMS"]:
        return True
    if full_path == "/etc/ld.so.preload":
        return True
    if any(full_path.startswith(pref) for pref in _PERSISTENCE_PROBE_PREFIXES):
        if pclass != "VERIFIED_PKG":
            return True

    # Fast-path skip for verified-clean Tier 0 distro files
    if pclass == "VERIFIED_PKG":
        return False

    # Unpackaged file: deep-scan executables, scripts, archives, polyglots, bytecode, or non-trivial payloads
    is_exec = bool(file_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
    if is_exec:
        return True
    head = data[:16]
    if head.startswith((
        b"\x7fELF", b"#!", b"\x00asm", b"\x1bLua",
        b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"%PDF-",
        b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"BZh",
    )):
        return True
    if hp._is_pyc_header(data)[0]:
        return True
    low = full_path.lower()
    if low.endswith(_SCRIPT_AND_ARCHIVE_EXTS):
        return True
    # Also scan unpackaged small/medium opaque blobs in /tmp, /var/tmp, /dev/shm, /var/cache, /opt, /usr/local
    if any(full_path.startswith(p) for p in ("/tmp/", "/var/tmp/", "/dev/shm/", "/var/cache/", "/opt/", "/usr/local/", "/root/", "/home/")):
        if 16 <= len(data) <= 2 * 1024 * 1024:
            return True
    return False


_ABS_PATH_RE = re.compile(r"(/[A-Za-z0-9._@+%-]+(?:/[A-Za-z0-9._@+%-]+)+)")


def _extract_persistence_referenced_paths(root_ext: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
    """
    SEAM-03 & APT04-B2 CLOSURE (Persistence-to-Binary / Persistence-to-Payload Chaining):
    Scan raw-extracted persistence configuration files (systemd units & drop-ins,
    APT hooks, cron, SSH configs, udev rules, ld.so.preload, rc.local, profile.d)
    and return a map `{target_abs_path: [{"source_path", "vector", "directive"}, ...]}`
    for every referenced binary/script/payload path that exists on the raw ext4 volume.
    """
    refs: Dict[str, List[Dict[str, str]]] = {}
    path_to_ino = root_ext["path_to_ino"]
    inode_cache = root_ext["inode_cache"]
    existing_paths = set(path_to_ino.keys())

    def _record(target: str, source: str, vector: str, directive: str) -> None:
        norm = posixpath.normpath(target)
        if not norm.startswith("/") or norm == source or norm not in existing_paths:
            return
        entry = {"source_path": source, "vector": vector, "directive": directive}
        lst = refs.setdefault(norm, [])
        if entry not in lst:
            lst.append(entry)

    for full_path in sorted(path_to_ino.keys()):
        is_systemd = (
            (full_path.startswith(("/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/")))
            and (full_path.endswith((".service", ".timer", ".conf")))
        )
        is_apt = full_path.startswith("/etc/apt/apt.conf.d/")
        is_ssh = full_path == "/etc/ssh/sshd_config" or full_path.startswith("/etc/ssh/")
        is_cron = full_path in ("/etc/crontab",) or full_path.startswith(("/etc/cron.d/", "/var/spool/cron/", "/etc/cron.hourly/", "/etc/cron.daily/"))
        is_udev = full_path.startswith("/etc/udev/rules.d/") and full_path.endswith(".rules")
        is_preload = full_path == "/etc/ld.so.preload"
        is_rclocal = full_path in ("/etc/rc.local",) or full_path.startswith("/etc/profile.d/")

        if not (is_systemd or is_apt or is_ssh or is_cron or is_udev or is_preload or is_rclocal):
            continue
        cached = inode_cache.get(path_to_ino[full_path])
        if cached is None or cached["bytes"] is None or len(cached["bytes"]) > 256 * 1024:
            continue
        text = cached["bytes"].decode("utf-8", errors="replace")

        if is_systemd:
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith(("#", ";")):
                    continue
                m = re.match(
                    r"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecStopPost|ExecReload|ExecCondition)\s*=\s*(.+)$",
                    s,
                )
                if not m:
                    continue
                dkey, dval = m.group(1), m.group(2).strip()
                toks = dval.split()
                if toks:
                    exec_tok = toks[0].lstrip("-+!@:").strip("\"'")
                    if exec_tok.startswith("/"):
                        _record(exec_tok, full_path, "systemd", dkey)
                for pm in _ABS_PATH_RE.findall(dval):
                    _record(pm, full_path, "systemd", dkey)
        elif is_apt:
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith(("#", "//")):
                    continue
                if any(k in s for k in ("Pre-Invoke", "Post-Invoke", "Pre-Install-Pkgs", "DPkg::", "APT::Update::")):
                    for pm in _ABS_PATH_RE.findall(s):
                        _record(pm, full_path, "apt_hook", "APT_Invoke")
        elif is_ssh:
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                m = re.match(r"^(AuthorizedKeysCommand|ForceCommand)\s+(.+)$", s, re.IGNORECASE)
                if m:
                    dkey, dval = m.group(1), m.group(2).strip()
                    toks = dval.split()
                    if toks and toks[0].startswith("/"):
                        _record(toks[0], full_path, "ssh", dkey)
                    for pm in _ABS_PATH_RE.findall(dval):
                        _record(pm, full_path, "ssh", dkey)
        elif is_udev:
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if "RUN" in s:
                    for pm in _ABS_PATH_RE.findall(s):
                        _record(pm, full_path, "udev", "RUN")
        elif is_preload:
            for ln in text.splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and s.startswith("/"):
                    _record(s, full_path, "ld_so_preload", "preload")
        elif is_cron or is_rclocal:
            vec = "cron" if is_cron else "shell_init"
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                for pm in _ABS_PATH_RE.findall(s):
                    _record(pm, full_path, vec, "exec_ref")

    return refs


def _route_kernel_forensics_report(
    rep: Dict[str, Any],
    default_path: str,
    queue: pers.PrioritizedFindingQueue,
    stage_roots: Sequence[str],
    findings_by_path: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> None:
    """Ingest a Pillar C (`hearthboot_kernel_forensics`) report into the unified queue."""
    for f in rep.get("findings", []):
        ev = _strip_stage_paths(dict(f.get("evidence", {})), stage_roots)
        fpath = str(ev.get("path") or ev.get("member_path") or ev.get("module_path") or default_path)
        fpath = _strip_stage_paths(fpath, stage_roots)
        summary = _strip_stage_paths(str(f.get("summary", "")), stage_roots)
        queue.add(
            code=str(f["code"]),
            severity=str(f["severity"]),
            category=f"kernel_forensics:{f.get('category', 'kernel')}",
            path=fpath,
            summary=summary,
            evidence=ev,
            aliases=f.get("aliases"),
        )
        if findings_by_path is not None:
            findings_by_path.setdefault(default_path, []).append({
                "code": str(f["code"]),
                "severity": str(f["severity"]),
                "source": "pillar_c",
                "summary": summary,
            })
    for g in rep.get("gaps", []):
        ev = _strip_stage_paths(dict(g.get("evidence", {})), stage_roots)
        gpath = _strip_stage_paths(str(ev.get("path") or default_path), stage_roots)
        summary = _strip_stage_paths(str(g.get("summary", "")), stage_roots)
        queue.add_gap(
            code=str(g["code"]),
            path=gpath,
            summary=summary,
            evidence=ev,
        )


def _run_stage2_extraction_and_analysis(
    root_vol: rawfs.Ext4Volume,
    root_label: str,
    boot_vol: Optional[rawfs.Ext4Volume],
    boot_label: Optional[str],
    stage_root: str,
    sep_boot_stage: Optional[str],
    expected_release: Optional[str],
    queue: pers.PrioritizedFindingQueue,
    esp_initrd_blobs: Sequence[Tuple[str, bytes]] = (),
    ext4_extra_initrd_paths: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Execute Stage 2:
      1. Zero-mount raw ext4 extraction (root + optional separate `/boot`)
      2. Tier 0 `RootfsProvenanceOracle` initialization from staged `/var/lib/dpkg`
      3. Pillar C (`hearthboot_kernel_forensics`): initramfs (ext4 `/boot/*` +
         GRUB-referenced custom paths + FAT32 ESP initrds cross-verified against
         raw ext4 `/lib/modules/`), `.ko*`, standalone & embedded `EM_BPF`
      4. HearthProbe (`hearthprobe` Tier 0-4) with fast-path skipping verified-clean
         Tier 0 binaries, PLUS Cross-Subsystem Persistence-to-Binary Chaining!
    """
    stage_roots = [stage_root] + ([sep_boot_stage] if sep_boot_stage else [])
    extra_initrds = set(ext4_extra_initrd_paths or ())

    root_ext = _extract_raw_ext4_volume(root_vol, root_label, stage_root, queue, extract_all_contents_for_stage=False)
    boot_ext: Optional[Dict[str, Any]] = None
    if boot_vol is not None and boot_label is not None and sep_boot_stage is not None:
        boot_ext = _extract_raw_ext4_volume(boot_vol, boot_label, sep_boot_stage, queue, extract_all_contents_for_stage=True)

    # Initialize Tier 0 dpkg provenance oracle on the private staged `/var/lib/dpkg`
    oracle: Optional[hp.RootfsProvenanceOracle] = None
    if os.path.isfile(os.path.join(stage_root, "var", "lib", "dpkg", "status")):
        oracle = hp.RootfsProvenanceOracle(stage_root)
        for anom in oracle.db_anomalies:
            queue.add_gap(
                code=anom,
                path="/var/lib/dpkg/status",
                summary=f"Tier 0 dpkg provenance oracle anomaly: {anom}",
                evidence={"anomaly": anom},
            )

    inferred_rel = expected_release or _infer_expected_kernel_release(root_ext["files_voff"])

    # Extract persistence-referenced target paths for Cross-Subsystem Chaining (SEAM-03 & APT04-B2)
    persistence_refs = _extract_persistence_referenced_paths(root_ext)
    target_findings_by_path: Dict[str, List[Dict[str, Any]]] = {}

    # --- Pillar C: Kernel, Initramfs, LKM, and eBPF Forensics ---
    initramfs_scanned = 0
    lkms_scanned = 0
    ebpf_standalone_scanned = 0
    ebpf_carve_scanned = 0
    pillar_c_scanned_inodes: Set[Tuple[str, int]] = set()
    scanned_initrd_paths: Set[str] = set()

    def _run_pillar_c_on_extracted(ext_data: Dict[str, Any], is_separate_boot: bool) -> None:
        nonlocal initramfs_scanned, lkms_scanned, ebpf_standalone_scanned, ebpf_carve_scanned
        inode_cache = ext_data["inode_cache"]
        for full_path in sorted(ext_data["path_to_ino"].keys()):
            ino = ext_data["path_to_ino"][full_path]
            cached = inode_cache.get(ino)
            if cached is None or cached["bytes"] is None:
                continue
            blob: bytes = cached["bytes"]
            low = full_path.lower()
            base_low = posixpath.basename(low)
            display_p = f"/boot{full_path}" if (is_separate_boot and not full_path.startswith("/boot/")) else full_path

            # 1. Initramfs images (/boot/initrd.img*, /boot/initramfs*, OR bootloader-referenced initrd!)
            in_boot = is_separate_boot or low.startswith("/boot/")
            is_boot_ref_initrd = (display_p in extra_initrds) or (full_path in extra_initrds)
            if (
                (in_boot and base_low.startswith(("initrd", "initramfs")) and not base_low.endswith((".json", ".txt", ".sig", ".sha256")))
                or is_boot_ref_initrd
            ):
                ck = ("initramfs", ino)
                if ck not in pillar_c_scanned_inodes:
                    pillar_c_scanned_inodes.add(ck)
                    scanned_initrd_paths.add(display_p)
                    initramfs_scanned += 1
                    init_rep = kf.analyze_initramfs(
                        blob,
                        rootfs_dir=stage_root,
                        expected_release=inferred_rel,
                        name=display_p,
                    )
                    _route_kernel_forensics_report(init_rep, display_p, queue, stage_roots, target_findings_by_path)
                continue

            # 2. Kernel modules (.ko, .ko.zst, .ko.xz, .ko.gz, .ko.bz2, .ko.lz4)
            if low.endswith(_LKM_EXTS):
                ck = ("lkm", ino)
                if ck not in pillar_c_scanned_inodes:
                    pillar_c_scanned_inodes.add(ck)
                    lkms_scanned += 1
                    lkm_rep = kf.analyze_lkm(
                        blob,
                        name=display_p.lstrip("/"),
                        expected_release=inferred_rel,
                        check_location=True,
                    )
                    _route_kernel_forensics_report(lkm_rep, display_p, queue, stage_roots, target_findings_by_path)
                continue

            # 3. ELF header sniff: standalone EM_BPF, renamed ET_REL LKM, or embedded EM_BPF skeletons
            if len(blob) >= 20 and blob[:4] == kf.ELF_MAGIC:
                ei_class = blob[4]
                ei_data = blob[5]
                if ei_class in (1, 2) and ei_data in (1, 2):
                    endian = "<" if ei_data == 1 else ">"
                    e_type, e_machine = struct.unpack_from(endian + "HH", blob, 16)
                    if e_machine == kf.EM_BPF:
                        ck = ("ebpf", ino)
                        if ck not in pillar_c_scanned_inodes:
                            pillar_c_scanned_inodes.add(ck)
                            ebpf_standalone_scanned += 1
                            bpf_rep = kf.analyze_ebpf(
                                blob,
                                name=display_p.lstrip("/"),
                                embedded=False,
                                check_extension=True,
                            )
                            _route_kernel_forensics_report(bpf_rep, display_p, queue, stage_roots, target_findings_by_path)
                    elif e_type == kf.ET_REL and low.endswith(".o") and b".modinfo" in blob:
                        ck = ("lkm_o", ino)
                        if ck not in pillar_c_scanned_inodes:
                            pillar_c_scanned_inodes.add(ck)
                            lkms_scanned += 1
                            lkm_rep = kf.analyze_lkm(
                                blob,
                                name=display_p.lstrip("/"),
                                expected_release=inferred_rel,
                                check_location=True,
                            )
                            _route_kernel_forensics_report(lkm_rep, display_p, queue, stage_roots, target_findings_by_path)
                    elif e_type in (kf.ET_EXEC, kf.ET_DYN):
                        in_carve_dir = any(display_p.startswith(pref) for pref in _EBPF_CARVE_PREFIXES) or (display_p in persistence_refs)
                        if in_carve_dir:
                            ck = ("ebpf_carve", ino)
                            if ck not in pillar_c_scanned_inodes:
                                pillar_c_scanned_inodes.add(ck)
                                ebpf_carve_scanned += 1
                                carve_rep = kf.carve_embedded_ebpf(blob, name=display_p.lstrip("/"))
                                if carve_rep["findings"] or carve_rep["gaps"]:
                                    _route_kernel_forensics_report(carve_rep, display_p, queue, stage_roots, target_findings_by_path)

    _run_pillar_c_on_extracted(root_ext, is_separate_boot=False)
    if boot_ext is not None:
        _run_pillar_c_on_extracted(boot_ext, is_separate_boot=True)

    # SEAM-02 CLOSURE: Cross-verify FAT32 ESP-hosted initramfs images against raw ext4 `/lib/modules/`!
    for esp_initrd_path, esp_blob in esp_initrd_blobs:
        initramfs_scanned += 1
        esp_disp = f"esp:{esp_initrd_path}"
        init_rep = kf.analyze_initramfs(
            esp_blob,
            rootfs_dir=stage_root,
            expected_release=inferred_rel,
            name=esp_disp,
        )
        _route_kernel_forensics_report(init_rep, esp_disp, queue, stage_roots, target_findings_by_path)

    # --- HearthProbe (Tier 0-4) over Raw-Extracted Ext4 Regular Files ---
    hp_scanned = 0
    hp_fastpath_skipped = 0
    hp_findings_emitted = 0
    hp_scanned_inodes: Set[int] = set()
    inode_cache = root_ext["inode_cache"]

    for full_path in sorted(root_ext["path_to_ino"].keys()):
        # Skip raw dpkg metadata files themselves from HearthProbe noise
        if full_path.startswith("/var/lib/dpkg/"):
            continue
        # Skip initramfs images already analyzed by Pillar C
        low = full_path.lower()
        base_low = posixpath.basename(low)
        if (low.startswith("/boot/") and base_low.startswith(("initrd", "initramfs"))) or (full_path in scanned_initrd_paths):
            continue

        ino = root_ext["path_to_ino"][full_path]
        cached = inode_cache.get(ino)
        if cached is None or cached["bytes"] is None:
            continue
        blob = cached["bytes"]
        fmode = cached["mode"]
        md5_hex = cached["md5"] or ""

        # Compute Tier 0 classification (also checking FDO note on ELF)
        oracle_path = os.path.join(stage_root, full_path.lstrip("/")) if oracle is not None else None
        quick_fdo = None
        if oracle is not None and blob[:4] == b"\x7fELF":
            try:
                e_tmp = hp.parse_elf(blob, cached["size"])
                quick_fdo = e_tmp.get("fdo_package_note")
            except Exception:
                quick_fdo = None

        if oracle is not None and oracle_path is not None:
            prov = oracle.classify(oracle_path, md5_hex, fmode, blob[:16], fdo_note=quick_fdo)
        else:
            prov = {
                "class": "UNPACKAGED",
                "rel_path": full_path.lstrip("/"),
                "package_owner": None,
                "md5_match": None,
                "is_critical_target": False,
                "anomalies": [],
            }

        is_persistence_target = (full_path in persistence_refs) and (prov["class"] != "VERIFIED_PKG")
        if not is_persistence_target and not _should_deep_probe_file(full_path, blob, fmode, prov):
            hp_fastpath_skipped += 1
            continue

        # Inode deduplication for hardlinks (only skip if inode already scanned AND same provenance class)
        if ino in hp_scanned_inodes and prov["class"] not in ("TAMPERED_PKG", "GHOST_SYS_BIN"):
            continue
        hp_scanned_inodes.add(ino)

        if hp_scanned >= MAX_HEARTHPROBE_TARGETS:
            queue.add_gap(
                code="GUARDIAN_HEARTHPROBE_TARGET_CAP_REACHED",
                path=full_path,
                summary=f"Stage 2 HearthProbe deep-scan cap ({MAX_HEARTHPROBE_TARGETS} files) reached",
                evidence={"cap": MAX_HEARTHPROBE_TARGETS},
                dedup_key="s2_hp_cap",
            )
            break

        hp_scanned += 1
        hp_res = scan_bytes_with_hearthprobe(
            data=blob,
            virtual_path=full_path,
            file_mode=fmode,
            rootfs_oracle=oracle,
            oracle_target_path=oracle_path,
            logical_size=cached["size"],
        )

        # Also check embedded EM_BPF on any unpackaged/tampered ELF outside standard prefixes
        if blob[:4] == kf.ELF_MAGIC and ("ebpf_carve", ino) not in pillar_c_scanned_inodes:
            if len(blob) >= 20 and blob[4] in (1, 2) and blob[5] in (1, 2):
                endian = "<" if blob[5] == 1 else ">"
                e_type, e_machine = struct.unpack_from(endian + "HH", blob, 16)
                if e_type in (kf.ET_EXEC, kf.ET_DYN) and e_machine != kf.EM_BPF:
                    pillar_c_scanned_inodes.add(("ebpf_carve", ino))
                    ebpf_carve_scanned += 1
                    carve_rep = kf.carve_embedded_ebpf(blob, name=full_path.lstrip("/"))
                    if carve_rep["findings"] or carve_rep["gaps"]:
                        _route_kernel_forensics_report(carve_rep, full_path, queue, stage_roots, target_findings_by_path)

        # Route HearthProbe verdicts & coverage gaps to unified PrioritizedFindingQueue
        verdict = hp_res["verdict"]
        for gap_name in hp_res.get("coverage_gaps", []):
            queue.add_gap(
                code=gap_name,
                path=full_path,
                summary=f"HearthProbe coverage gap ({gap_name}) on {full_path}",
                evidence={"sha256": hp_res["sha256"], "size_bytes": hp_res["size_bytes"]},
            )

        if verdict in ("CRITICAL_COMPROMISE", "HIGH_RISK", "SUSPICIOUS"):
            hp_findings_emitted += 1
            t0_prov = hp_res["tier0_provenance"]
            t1 = hp_res["tier1_structural"]
            t2 = hp_res["tier2_capabilities"]
            t3 = hp_res["tier3_deobf"]
            cap = t2.get("capability_graph") or {}
            syscalls = list(cap.get("resolved_syscall_names") or [])
            combos = list(cap.get("high_risk_combos") or [])
            script_preds = list((t3.get("script_ir") or {}).get("predicates") or [])

            # Choose primary code & aliases for accurate cross-stage kill-chain correlation
            if t0_prov["class"] == "TAMPERED_PKG":
                primary_code = "HEARTHPROBE_TAMPERED_PKG"
            elif t0_prov["class"] == "GHOST_SYS_BIN":
                primary_code = "HEARTHPROBE_GHOST_SYS_BIN"
            elif "PERSISTENCE_LD_SO_PRELOAD" in t1.get("anomalies", []):
                primary_code = "PERSISTENCE_LD_SO_PRELOAD"
            elif combos:
                primary_code = "HEARTHPROBE_DIRECT_SYSCALL_IMPLANT"
            elif t3.get("crypt_hits") or t3.get("deobf_chains"):
                primary_code = "HEARTHPROBE_OBFUSCATED_PAYLOAD"
            elif script_preds:
                primary_code = "HEARTHPROBE_MALICIOUS_SCRIPT"
            else:
                primary_code = f"HEARTHPROBE_{verdict}"

            aliases: List[str] = []
            for a in t0_prov.get("anomalies", []):
                aliases.append(a)
            if t0_prov["class"] in ("TAMPERED_PKG", "GHOST_SYS_BIN", "UNVERIFIED_PKG_NO_MD5"):
                aliases.append(t0_prov["class"])
            for a in t1.get("anomalies", []):
                aliases.append(a)
            for c in combos:
                aliases.append(f"SYSCALL_COMBO_{c}")
            for p in script_preds:
                aliases.append(f"SCRIPT_PRED_{p}")
            if int(t3.get("max_depth_reached", 0) or 0) >= 3 and (
                t3.get("recovered_scripts") or t3.get("recovered_elfs") or t3.get("deobf_chains")
            ):
                aliases.append("DEOBF_NESTED_CHAIN_UNWRAPPED")
            if t3.get("crypt_hits") and any("XOR" in str(h.get("method", "")).upper() for h in t3.get("crypt_hits", [])):
                aliases.append("DEOBF_XOR_DECODED")
            sc_set = set(syscalls)
            combo_set = set(combos)
            if len(sc_set & {"memfd_create", "execveat", "socket", "connect"}) >= 3 or "CAP_OBFUSCATED_SYSCALL_FOLDED" in combo_set:
                aliases.append("ASM_DIRECT_SYSCALL_SEQUENCE")
            if t1.get("is_static") and (
                {"memfd_create", "execveat"}.issubset(sc_set)
                or bool(combo_set & {"CAP_COMBO_FILELESS_EXEC", "CAP_COMBO_FILELESS_C2"})
            ):
                aliases.append("STATIC_CAP_MEMEXEC")

            detail_bits: List[str] = [f"class={t0_prov['class']}", f"container={t1['container']}"]
            if syscalls:
                detail_bits.append(f"syscalls={'+'.join(syscalls[:8])}")
            if combos:
                detail_bits.append(f"combos={','.join(combos[:4])}")
            if script_preds:
                detail_bits.append(f"script={','.join(script_preds[:4])}")
            if t3.get("crypt_hits"):
                detail_bits.append(f"crypt_hits={len(t3['crypt_hits'])}")

            queue.add(
                code=primary_code,
                severity=verdict,
                category="hearthprobe",
                path=full_path,
                summary=f"HearthProbe {verdict} (p={hp_res['posterior_p']:.3f}) on {full_path}: {', '.join(detail_bits)}",
                evidence={
                    "sha256": hp_res["sha256"],
                    "md5": hp_res["md5"],
                    "size_bytes": hp_res["size_bytes"],
                    "verdict": verdict,
                    "posterior_p": hp_res["posterior_p"],
                    "tier0_class": t0_prov["class"],
                    "package_owner": t0_prov.get("package_owner"),
                    "tier0_anomalies": t0_prov.get("anomalies", []),
                    "container": t1["container"],
                    "is_static": t1.get("is_static", False),
                    "is_stripped": t1.get("is_stripped", False),
                    "t1_anomalies": t1.get("anomalies", []),
                    "resolved_syscalls": syscalls,
                    "high_risk_combos": combos,
                    "script_predicates": script_preds,
                    "deobf_max_depth": t3.get("max_depth_reached", 0),
                    "crypt_hits_count": len(t3.get("crypt_hits", [])),
                    "hard_rules": hp_res["logit_breakdown"].get("hard_rules", []),
                },
                aliases=sorted(set(aliases)),
                dedup_key=f"hp:{full_path}:{hp_res['sha256']}",
            )
            target_findings_by_path.setdefault(full_path, []).append({
                "code": primary_code,
                "severity": verdict,
                "source": "hearthprobe",
                "sha256": hp_res["sha256"],
                "resolved_syscalls": syscalls,
                "high_risk_combos": combos,
                "deobf_max_depth": t3.get("max_depth_reached", 0),
            })

    # SEAM-03 & APT04-B2 CLOSURE: Cross-Subsystem Persistence-to-Binary Chaining!
    # Emit PERSISTENCE_CHAINED_MALICIOUS_TARGET whenever a persistence unit/config
    # (even one with completely benign syntax like `ExecStart=/opt/custom/syncd`)
    # chains to a raw-ext4 target proven malicious by HearthProbe or Pillar C!
    chained_targets_flagged = 0
    for target_path, refs in sorted(persistence_refs.items()):
        t_finds = [
            tf for tf in target_findings_by_path.get(target_path, [])
            if tf.get("severity") in ("CRITICAL_COMPROMISE", "HIGH_RISK", "CRITICAL", "HIGH")
        ]
        if not t_finds:
            continue
        t_codes = sorted({str(tf["code"]) for tf in t_finds})
        t_syscalls = sorted({s for tf in t_finds for s in (tf.get("resolved_syscalls") or [])})
        t_combos = sorted({c for tf in t_finds for c in (tf.get("high_risk_combos") or [])})
        t_sha = next((tf.get("sha256") for tf in t_finds if tf.get("sha256")), None)
        for ref in refs:
            src_p = ref["source_path"]
            vec = ref["vector"]
            directive = ref["directive"]
            chain_aliases = ["PERSISTENCE_CHAINED_MALICIOUS_TARGET"]
            if vec == "systemd":
                chain_aliases.append("PERSISTENCE_SYSTEMD_MALICIOUS_EXEC")
            elif vec == "apt_hook":
                chain_aliases.append("PERSISTENCE_APT_CHAINED_PAYLOAD")
            elif vec == "ssh":
                chain_aliases.append("PERSISTENCE_SSH_CHAINED_TARGET")
            chained_targets_flagged += 1
            sc_desc = f", syscalls={'+'.join(t_syscalls[:8])}" if t_syscalls else ""
            queue.add(
                code="PERSISTENCE_CHAINED_MALICIOUS_TARGET",
                severity="CRITICAL_COMPROMISE",
                category="persistence:chained_target",
                path=src_p,
                summary=(
                    f"Persistence {vec} config {src_p} ({directive}) chains to malicious raw-ext4 "
                    f"target {target_path} ({', '.join(t_codes[:4])}{sc_desc})"
                ),
                evidence={
                    "source_path": src_p,
                    "vector": vec,
                    "directive": directive,
                    "target_path": target_path,
                    "target_sha256": t_sha,
                    "target_finding_codes": t_codes,
                    "target_syscalls": t_syscalls,
                    "target_high_risk_combos": t_combos,
                },
                aliases=sorted(set(chain_aliases)),
                dedup_key=f"persist_chain:{src_p}:{target_path}",
            )

    # Merge dpkg_pkg_view with staged load_dpkg_pkg_view if available
    v_pkg = dict(root_ext["dpkg_pkg_view"])
    if not v_pkg and os.path.isdir(os.path.join(stage_root, "var", "lib", "dpkg")):
        v_pkg = pers.load_dpkg_pkg_view(stage_root)

    return {
        "root_ext": root_ext,
        "boot_ext": boot_ext,
        "v_pkg": v_pkg,
        "dpkg_db_loaded": bool(oracle is not None and oracle.db_loaded),
        "inferred_kernel_release": inferred_rel,
        "stats": {
            "root_partition": root_label,
            "separate_boot_partition": boot_label,
            "usrmerge": root_ext["usrmerge"],
            "dirty_journal": root_ext["dirty_journal"],
            "ext4_entries_walked": root_ext["stats"]["entries_walked"],
            "regular_files_indexed": root_ext["stats"]["regular_files_indexed"],
            "unique_inodes_cached": root_ext["stats"]["unique_inodes_cached"],
            "hardlinks_deduped": root_ext["stats"]["hardlinks_deduped"],
            "total_ext4_bytes_read": root_ext["stats"]["total_read_bytes"],
            "total_metadata_staged_bytes": root_ext["stats"]["total_staged_bytes"],
            "dpkg_pkg_entries": len(v_pkg),
            "pillar_c_initramfs_scanned": initramfs_scanned,
            "pillar_c_lkms_scanned": lkms_scanned,
            "pillar_c_ebpf_standalone_scanned": ebpf_standalone_scanned,
            "pillar_c_ebpf_carve_scanned": ebpf_carve_scanned,
            "hearthprobe_deep_scanned": hp_scanned,
            "hearthprobe_tier0_fastpath_skipped": hp_fastpath_skipped,
            "hearthprobe_findings_emitted": hp_findings_emitted,
            "persistence_chained_targets_flagged": chained_targets_flagged,
        },
    }


# =============================================================================
# Stage 3 — 3-Way Cross-View Truth Triangulation
# =============================================================================

def _run_stage3_crossview(
    disk_path: str,
    root_ext: Dict[str, Any],
    v_pkg: Dict[str, Any],
    v_live_snapshot: Optional[Union[Dict[str, Any], bytes, str, os.PathLike[str]]],
    v_prev_baseline: Optional[Union[Dict[str, Any], bytes, str, os.PathLike[str]]],
    live_verify_key: Optional[bytes],
    offline_firmware_state: Optional[Dict[str, Any]],
    require_live_snapshot: bool,
    queue: pers.PrioritizedFindingQueue,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Build `V_off` directly from Stage 2's raw ext4 traversal and triangulate
    against `V_live` (explicit or embedded `/var/lib/hearthav/snapshots/latest.json`),
    `V_prev`, and `V_pkg`.
    """
    v_off: Dict[str, Any] = {
        "source": "raw_ext4",
        "image_path": sanitize_str(disk_path),
        "usrmerge": root_ext["usrmerge"],
        "dirty_journal": root_ext["dirty_journal"],
        "files": root_ext["files_voff"],
        "dpkg_pkg_view": v_pkg,
    }

    tier_a_count = sum(1 for p in root_ext["files_voff"] if cv.is_tier_a_path(p))

    # Load optional V_prev baseline
    v_prev_obj, prev_err = _load_json_or_dict(v_prev_baseline)
    if prev_err is not None:
        queue.add(
            code="CV_PREV_BASELINE_MALFORMED",
            severity="HIGH_RISK",
            category="cross_view",
            path="baseline://v_prev",
            summary=f"Previous offline baseline V_prev failed to load: {prev_err}",
            evidence={"error": prev_err},
        )
        v_prev_obj = None

    prev_snapshot_meta: Optional[Dict[str, Any]] = None
    if isinstance(v_prev_obj, dict):
        if any(k in v_prev_obj for k in ("snap_seq", "snap_sha256", "utc_epoch_ns")):
            prev_snapshot_meta = {
                "snap_seq": v_prev_obj.get("snap_seq"),
                "snap_sha256": v_prev_obj.get("snap_sha256"),
                "utc_epoch_ns": v_prev_obj.get("utc_epoch_ns"),
            }

    # Resolve V_live (caller-supplied takes precedence over embedded ext4 snapshot)
    live_source = "none"
    raw_live_input: Any = None
    if v_live_snapshot is not None:
        live_source = "caller_supplied"
        if isinstance(v_live_snapshot, os.PathLike):
            try:
                raw_live_input = Path(v_live_snapshot).read_bytes()
            except OSError as exc:
                queue.add(
                    code="CV_SNAPSHOT_MALFORMED",
                    severity="HIGH_RISK",
                    category="cross_view_snapshot",
                    path=str(v_live_snapshot),
                    summary=f"Failed to read live snapshot file: {exc}",
                    evidence={"error": str(exc)},
                    aliases=["CV_SNAPSHOT_CHAIN_BROKEN"],
                )
        elif isinstance(v_live_snapshot, str) and not v_live_snapshot.lstrip().startswith("{") and Path(v_live_snapshot).is_file():
            try:
                raw_live_input = Path(v_live_snapshot).read_bytes()
            except OSError as exc:
                queue.add(
                    code="CV_SNAPSHOT_MALFORMED",
                    severity="HIGH_RISK",
                    category="cross_view_snapshot",
                    path=v_live_snapshot,
                    summary=f"Failed to read live snapshot file: {exc}",
                    evidence={"error": str(exc)},
                    aliases=["CV_SNAPSHOT_CHAIN_BROKEN"],
                )
        else:
            raw_live_input = v_live_snapshot
    elif root_ext.get("embedded_snapshot_bytes") is not None:
        live_source = "embedded_ext4"
        raw_live_input = root_ext["embedded_snapshot_bytes"]

    # If neither V_live nor V_prev is present and live snapshot is not required,
    # return V_off baseline summary without false-positive CV_SNAPSHOT_CHAIN_BROKEN.
    if raw_live_input is None and v_prev_obj is None and not require_live_snapshot:
        return {
            "status": "BASELINE_ONLY_NO_LIVE_SNAPSHOT",
            "live_source": "none",
            "v_off_file_count": len(root_ext["files_voff"]),
            "v_off_tier_a_count": tier_a_count,
            "usrmerge": root_ext["usrmerge"],
            "dirty_journal": root_ext["dirty_journal"],
            "benign_churn_suppressed": 0,
            "finding_count": 0,
            "gap_count": 0,
        }, v_off

    # Verify V_live if supplied/embedded
    verified_live_doc: Optional[Dict[str, Any]] = None
    live_verify_valid: Optional[bool] = None
    live_snap_sha256: Optional[str] = None

    if raw_live_input is not None:
        # Run strict verify_live_snapshot when it is JSON bytes/str or a hearthboot-live-snap-v1 dict
        should_strict_verify = (
            isinstance(raw_live_input, (bytes, bytearray, str))
            or (
                isinstance(raw_live_input, dict)
                and (
                    raw_live_input.get("schema") == cv.SNAPSHOT_SCHEMA
                    or "signature" in raw_live_input
                    or "snap_seq" in raw_live_input
                )
            )
        )
        if should_strict_verify:
            vres = cv.verify_live_snapshot(
                raw_live_input,
                verify_key=live_verify_key,
                prev_snapshot_meta=prev_snapshot_meta,
            )
            live_verify_valid = vres["valid"]
            live_snap_sha256 = vres["snap_sha256"]
            verified_live_doc = vres["snapshot"]
            for f in vres.get("findings", []):
                queue.add(
                    code=str(f["code"]),
                    severity=str(f["severity"]),
                    category="cross_view_snapshot",
                    path="/var/lib/hearthav/snapshots/latest.json",
                    summary=str(f["summary"]),
                    evidence=dict(f.get("evidence", {})),
                    aliases=f.get("aliases"),
                )
        elif isinstance(raw_live_input, dict):
            verified_live_doc = raw_live_input
            live_verify_valid = True

    # Run 3-way Cross-View Triangulation!
    cv_rep = cv.triangulate_crossview(
        v_live=verified_live_doc,
        v_off=v_off,
        v_prev=v_prev_obj,
        v_pkg=v_pkg,
        offline_firmware_state=offline_firmware_state,
        enforce_tier_a_scope=True,
    )

    for f in cv_rep.get("findings", []):
        queue.add(
            code=str(f["code"]),
            severity=str(f["severity"]),
            category="cross_view",
            path=str(f.get("path", "/")),
            summary=str(f["summary"]),
            evidence=dict(f.get("evidence", {})),
            aliases=f.get("aliases"),
        )
    for g in cv_rep.get("gaps", []):
        queue.add_gap(
            code=str(g["code"]),
            path="/",
            summary=str(g["summary"]),
            evidence=dict(g.get("evidence", {})),
        )

    return {
        "status": "TRIANGULATED",
        "verdict": cv_rep["verdict"],
        "live_source": live_source,
        "live_snapshot_valid": live_verify_valid,
        "live_snap_sha256": live_snap_sha256,
        "quiesced": cv_rep["quiesced"],
        "t_snap_ns": cv_rep["t_snap_ns"],
        "dirty_journal": cv_rep["dirty_journal"],
        "v_off_file_count": len(root_ext["files_voff"]),
        "v_off_tier_a_count": tier_a_count,
        "benign_churn_suppressed": cv_rep["benign_churn_suppressed"],
        "finding_count": cv_rep["finding_count"],
        "gap_count": cv_rep["gap_count"],
    }, v_off


# =============================================================================
# Stage 4 — Cross-Subsystem Kill-Chain Correlator
# =============================================================================

def _correlate_kill_chains(queue: pers.PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    """
    Correlate findings across Stages 0-4 into high-confidence Cross-Stage
    Kill-Chain Narratives:
      1. `KILLCHAIN_BOOT_TO_INITRAMFS`
      2. `KILLCHAIN_ROOTKIT_CLOAK_COMBO`
      3. `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`
      4. `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN`
      5. `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`
    """
    all_f = queue.all_findings(include_gaps=False)
    all_g = queue.all_gaps()

    def _matches(f: Dict[str, Any], prefixes: Tuple[str, ...], exact: Set[str]) -> bool:
        codes = [f["code"]] + list(f.get("aliases") or [])
        for c in codes:
            if c in exact or any(c.startswith(p) for p in prefixes):
                return True
        return False

    # Bucket findings by semantic subsystem role
    boot_findings = [
        f for f in all_f
        if f["category"] in ("tpm_boot", "boot_chain")
        or _matches(
            f,
            ("TPM_", "BOOT_", "GRUB_", "SDBOOT_", "EFI_", "PE_"),
            {"CV_FIRMWARE_BOOT_DRIFT", "BOOT_DECOY_SHADOWING", "PCRSIG_CORRUPT_OR_INVALID"},
        )
    ]
    initramfs_findings = [
        f for f in all_f
        if _matches(f, ("INITRAMFS_", "INITRD_"), {"BOOT_DECOY_SHADOWING"})
        or (f["category"].startswith("kernel_forensics:") and "/initr" in f["path"].lower())
    ]
    crossview_cloak_findings = [
        f for f in all_f
        if _matches(
            f,
            ("CV_CLOAKED_", "CROSSVIEW_"),
            {
                "CV_CLOAKED_FILE", "CV_CLOAKED_CONTENT", "CV_CLOAKED_SIZE", "CV_CLOAKED_XATTR",
                "CV_CONTENT_MISMATCH", "CV_PHANTOM_LIVE_ENTRY",
                "CV_XATTR_ESCALATION", "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                "CV_SNAPSHOT_TIMESTAMP_STALE", "CV_SNAPSHOT_SIG_INVALID",
            },
        )
    ]
    rootkit_or_hook_findings = [
        f for f in all_f
        if _matches(
            f,
            ("LKM_", "BPF_", "EBPF_", "PERSISTENCE_BPF_", "PERSISTENCE_LKM_", "PERSISTENCE_PAM_", "PERSISTENCE_NSS_"),
            {
                "PERSISTENCE_LD_SO_PRELOAD",
                "HEARTHPROBE_DIRECT_SYSCALL_IMPLANT",
                "RAW_CARVED_EBPF_IMPLANT",
                "RAW_CARVED_LKM_IMPLANT",
            },
        )
        or (f["category"] == "hearthprobe" and f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK"))
    ]
    raw_hidden_findings = [
        f for f in all_f
        if _matches(
            f,
            (),
            {
                "EXT4_ORPHAN_INODE_ACTIVE", "EXT4_UNREACHABLE_ALLOCATED_INODE",
                "EXT4_DIRENT_SLACK_HIDDEN", "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                "EXT4_XATTR_LARGE_PAYLOAD", "EXT4_FILE_TAIL_SLACK",
                "BOOT_POST_GPT_GAP_NONZERO", "BOOT_INTER_PARTITION_GAP_NONZERO",
            },
        )
    ]
    carved_exec_findings = [
        f for f in all_f
        if _matches(f, ("RAW_CARVED_",), {"CV_ORPHAN_INODE_EXEC"})
        and f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK")
    ]
    supply_chain_findings = [
        f for f in all_f
        if _matches(
            f,
            ("DPKG_", "PERSISTENCE_PKG_INTEGRITY", "PERSISTENCE_PYTHON_", "PERSISTENCE_APT_"),
            {
                "HEARTHPROBE_TAMPERED_PKG", "TAMPERED_PKG", "CRITICAL_CONFFILE_MODIFIED",
                "ELF_FDO_NOTE_VERSION_MISMATCH", "HEARTHPROBE_GHOST_SYS_BIN", "GHOST_SYS_BIN",
                "HEARTHPROBE_OBFUSCATED_PAYLOAD",
            },
        )
    ]
    persistence_findings = [
        f for f in all_f
        if f["category"].startswith("persistence") or _matches(f, ("PERSISTENCE_",), set())
    ]
    anti_forensic_findings = [
        f for f in all_f
        if _matches(
            f,
            ("EXT4_MACB_", "EXT4_INODE_ORDER_", "FAT_TIMESTAMP_", "OFFLINE_SYMLINK_"),
            {
                "FILENAME_BIDI_OVERRIDE_DETECTED",
                "EXT4_DIRENT_SLACK_HIDDEN",
                "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                "CV_SNAPSHOT_TIMESTAMP_STALE",
                "TPM_RTC_ROLLBACK_DETECTED",
            },
        )
    ]
    anti_forensic_gaps = [
        g for g in all_g
        if g["code"] in ("RESILIENCE_DECOMPRESSION_BOMB", "RESILIENCE_EXT4_DIR_CYCLE", "RESILIENCE_FAT_CLUSTER_CYCLE")
    ]

    kill_chains: List[Dict[str, Any]] = []

    def _emit_kc(
        code: str,
        severity: str,
        summary: str,
        stages: List[str],
        contrib_findings: List[Dict[str, Any]],
    ) -> None:
        contrib_codes = sorted({f["code"] for f in contrib_findings})
        contrib_paths = sorted({f["path"] for f in contrib_findings})[:12]
        kc_obj = {
            "code": code,
            "severity": severity,
            "contributing_stages": stages,
            "contributing_codes": contrib_codes,
            "evidence_paths": contrib_paths,
            "summary": summary,
        }
        kill_chains.append(kc_obj)
        queue.add(
            code=code,
            severity=severity,
            category="kill_chain",
            path=contrib_paths[0] if contrib_paths else "killchain://correlator",
            summary=summary,
            evidence={
                "contributing_stages": stages,
                "contributing_codes": contrib_codes,
                "evidence_paths": contrib_paths,
                "contributing_count": len(contrib_findings),
            },
            dedup_key=f"killchain:{code}",
        )

    # 1. KILLCHAIN_BOOT_TO_INITRAMFS
    pure_initramfs = [f for f in initramfs_findings if f["code"] != "BOOT_DECOY_SHADOWING"]
    if boot_findings and pure_initramfs:
        contrib = boot_findings + pure_initramfs
        _emit_kc(
            code="KILLCHAIN_BOOT_TO_INITRAMFS",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Boot-to-Initramfs compromise: boot-chain/TPM anomaly paired with "
                "initramfs tampering or kernel-stage injection"
            ),
            stages=["Stage0/Stage1_Boot", "Stage2_Initramfs_PillarC"],
            contrib_findings=contrib,
        )

    # 2. KILLCHAIN_ROOTKIT_CLOAK_COMBO
    if crossview_cloak_findings and rootkit_or_hook_findings:
        contrib = crossview_cloak_findings + rootkit_or_hook_findings
        _emit_kc(
            code="KILLCHAIN_ROOTKIT_CLOAK_COMBO",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Rootkit + Cloaking attack: live-vs-offline Cross-View deception "
                "paired with kernel/eBPF/userspace implant or preload hook"
            ),
            stages=["Stage2/Stage4_Implant_Hook", "Stage3_CrossView_Cloaking"],
            contrib_findings=contrib,
        )

    # 3. KILLCHAIN_FILELESS_ORPHAN_IMPLANT
    if raw_hidden_findings and carved_exec_findings:
        contrib = raw_hidden_findings + carved_exec_findings + [
            f for f in persistence_findings if f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK")
        ]
        _emit_kc(
            code="KILLCHAIN_FILELESS_ORPHAN_IMPLANT",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Fileless/Hidden-Storage Implant: unreferenced raw disk gap/orphan/"
                "dir-slack/xattr/tail-slack payload confirmed malicious/executable by HearthProbe/Pillar C"
            ),
            stages=["Stage1_RawDisk_HiddenStorage", "Stage1_CarvedPayload_HearthProbe_PillarC"],
            contrib_findings=contrib,
        )

    # 4. KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN
    has_gap_flood = (
        queue.dropped_by_tier.get("GAP_INCOMPLETE", 0) > 0
        or queue.total_received_by_tier.get("GAP_INCOMPLETE", 0) >= 10
    )
    has_high_or_crit = (
        queue.total_received_by_tier.get("CRITICAL_COMPROMISE", 0) > 0
        or queue.total_received_by_tier.get("HIGH_RISK", 0) > 0
    )
    if (supply_chain_findings and (persistence_findings or crossview_cloak_findings or has_gap_flood)) or (
        has_gap_flood and has_high_or_crit
    ):
        contrib = supply_chain_findings + persistence_findings[:8] + crossview_cloak_findings[:8]
        if not contrib:
            contrib = [f for f in all_f if f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK")][:8]
        stages = ["Stage2_Tier0_HearthProbe"]
        if persistence_findings:
            stages.append("Stage4_Persistence")
        if crossview_cloak_findings:
            stages.append("Stage3_CrossView")
        if has_gap_flood:
            stages.append("Stage5_AlertFlood_Smokescreen")
        _emit_kc(
            code="KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Supply-Chain / Smokescreen compromise: package-provenance tamper or "
                "high-severity implant accompanied by persistence, cross-view drift, or alert/gap flooding"
            ),
            stages=stages,
            contrib_findings=contrib,
        )

    # 5. KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK
    af_all = anti_forensic_findings + anti_forensic_gaps
    distinct_af_codes = {f["code"] for f in af_all}
    other_crit_high = [
        f for f in all_f
        if f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK")
        and f["code"] not in distinct_af_codes
    ]
    if len(distinct_af_codes) >= 2 or (len(distinct_af_codes) >= 1 and bool(other_crit_high)):
        sev = "CRITICAL_COMPROMISE" if (len(distinct_af_codes) >= 2 or any(f["severity"] == "CRITICAL_COMPROMISE" for f in other_crit_high)) else "HIGH_RISK"
        _emit_kc(
            code="KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK",
            severity=sev,
            summary=(
                f"Correlated Anti-Forensic / Hostile-Disk evasion: {len(distinct_af_codes)} distinct "
                "evasion technique(s) (timestomping, Bidi spoofing, dir-slack, symlink traps, or parser bombs)"
            ),
            stages=["Stage1_RawFS_AntiForensic", "Stage2/Stage3/Stage4_Evasion"],
            contrib_findings=af_all + other_crit_high[:6],
        )

    # 6. KILLCHAIN_INITRAMFS_ROOTFS_DRIFT (SEAM-02: Bootloader/Initramfs <-> Raw-Ext4 /lib/modules/)
    initrd_drift_findings = [
        f for f in all_f
        if _matches(
            f,
            (),
            {
                "INITRAMFS_MODULE_ROOTFS_DIVERGENCE",
                "INITRAMFS_ROOTFS_KMOD_DIVERGENCE",
                "INITRAMFS_ROGUE_MODULE",
            },
        )
    ]
    if initrd_drift_findings:
        _emit_kc(
            code="KILLCHAIN_INITRAMFS_ROOTFS_DRIFT",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Initramfs-to-Rootfs Module Consistency Drift: embedded initramfs "
                "kernel module diverges from or is absent in raw ext4 /lib/modules/ partition"
            ),
            stages=["Stage1_Bootloader_Config", "Stage2_Initramfs_PillarC", "Stage2_RawExt4_LibModules"],
            contrib_findings=initrd_drift_findings + boot_findings[:4],
        )

    # 7. KILLCHAIN_PERSISTENCE_TO_IMPLANT (SEAM-03: Persistence Unit -> Malicious Raw-Ext4 Target)
    chained_persist_findings = [
        f for f in all_f
        if _matches(
            f,
            (),
            {
                "PERSISTENCE_CHAINED_MALICIOUS_TARGET",
                "PERSISTENCE_SYSTEMD_MALICIOUS_EXEC",
                "PERSISTENCE_APT_CHAINED_PAYLOAD",
                "PERSISTENCE_SSH_CHAINED_TARGET",
            },
        )
    ]
    if chained_persist_findings:
        target_paths_linked = {
            str((f.get("evidence") or {}).get("target_path", ""))
            for f in chained_persist_findings
        }
        linked_implant_finds = [
            f for f in all_f
            if f["path"] in target_paths_linked and f["severity"] in ("CRITICAL_COMPROMISE", "HIGH_RISK")
        ]
        _emit_kc(
            code="KILLCHAIN_PERSISTENCE_TO_IMPLANT",
            severity="CRITICAL_COMPROMISE",
            summary=(
                "Correlated Persistence-to-Implant Chaining: persistence unit/config invokes an "
                "unpackaged or tampered raw-ext4 target proven malicious by HearthProbe/Pillar C"
            ),
            stages=["Stage4_Persistence_Unit", "Stage2_HearthProbe_PillarC_Target"],
            contrib_findings=chained_persist_findings + linked_implant_finds[:8],
        )

    kill_chains.sort(key=lambda k: k["code"])
    return kill_chains


# =============================================================================
# Unified End-to-End Pipeline Entrypoint: `run_guardian_scan`
# =============================================================================

def _make_ephemeral_stage_dir(prefix: str) -> str:
    """Create a private 0700 ephemeral staging directory (preferring in-memory /dev/shm)."""
    shm = "/dev/shm"
    if os.path.isdir(shm) and os.access(shm, os.W_OK | os.X_OK):
        d = tempfile.mkdtemp(prefix=prefix, dir=shm)
    else:
        d = tempfile.mkdtemp(prefix=prefix)
    os.chmod(d, 0o700)
    return d


def run_guardian_scan(
    disk_path: str,
    tpm_boot_context: Optional[Union[Dict[str, Any], str, os.PathLike[str]]] = None,
    v_live_snapshot: Optional[Union[Dict[str, Any], bytes, str, os.PathLike[str]]] = None,
    v_prev_baseline: Optional[Union[Dict[str, Any], bytes, str, os.PathLike[str]]] = None,
    *,
    live_verify_key: Optional[bytes] = None,
    expected_release: Optional[str] = None,
    tier_caps: Optional[Dict[str, int]] = None,
    require_live_snapshot: bool = False,
    hearth_recovery_service_path: Optional[str] = None,
    hearth_recovery_main_rs_path: Optional[str] = None,
    offline_firmware_state: Optional[Dict[str, Any]] = None,
    include_v_off_inventory: bool = False,
) -> Dict[str, Any]:
    """
    Execute the complete 6-stage HearthBoot Offline Guardian Pipeline strictly
    read-only (`O_RDONLY`, ZERO kernel VFS mounts, ZERO host writes to target
    disk, bounded RAM, deterministic RFC 8259 canonical output).

    Returns a canonical RFC 8259 JSON-serializable report dictionary with:
      - `verdict`: CLEAN | INCOMPLETE_GAP | SUSPICIOUS | HIGH_RISK | CRITICAL_COMPROMISE
      - `exit_code`: 0 (CLEAN) | 1 (FINDINGS) | 2 (INCOMPLETE_GAP only)
      - `incomplete`: bool (True if ANY gap occurred, even when exit_code == 1!)
      - `stage0_tpm`, `stage1_rawfs`, `stage2_extraction`, `stage3_crossview`,
        `stage4_persistence`, `kill_chains`, `findings`, `gaps`, `queue_stats`
    """
    eff_caps = dict(DEFAULT_GUARDIAN_TIER_CAPS)
    if tier_caps:
        for k, v in tier_caps.items():
            if k in eff_caps and v >= 0:
                eff_caps[k] = int(v)
    queue = pers.PrioritizedFindingQueue(tier_caps=eff_caps)

    # =========================================================================
    # STAGE 0: Pre-OS TPM2 Attestation & Irreversible Phase-0 PCR 11 Latch
    #          (EXECUTED STRICTLY BEFORE READING A SINGLE BYTE OF TARGET DISK!)
    # =========================================================================
    stage0_summary, supervisor, enrollment = _execute_stage0_tpm(tpm_boot_context, queue)

    # =========================================================================
    # STAGE 1: Zero-Mount Raw Disk & Boot-Chain Forensics + Raw-Carved Seam
    # =========================================================================
    try:
        rawfs_report = rawfs.scan_image(disk_path)
    except OSError as exc:
        queue.add_gap(
            code="GUARDIAN_DISK_OPEN_ERROR",
            path=disk_path,
            summary=f"Failed to open target disk image read-only: {exc}",
            evidence={"error": str(exc)},
        )
        return _finalize_guardian_report(
            disk_path=disk_path,
            queue=queue,
            stage0_summary=stage0_summary,
            stage1_summary={"status": "IO_ERROR", "error": str(exc)},
            stage2_summary={"status": "SKIPPED_IO_ERROR"},
            stage3_summary={"status": "SKIPPED_IO_ERROR"},
            stage4_summary={"status": "SKIPPED_IO_ERROR"},
            kill_chains=[],
            v_off_export=None,
            supervisor=supervisor,
            enrollment=enrollment,
        )

    # Route all Stage 1 findings and gaps into the unified PrioritizedFindingQueue
    for f in rawfs_report.get("findings", []):
        ev = dict(f.get("evidence", {}))
        fpath = str(ev.get("path") or ev.get("gap_label") or ev.get("partition") or disk_path)
        queue.add(
            code=str(f["code"]),
            severity=str(f["severity"]),
            category=f"rawfs:{f.get('category', 'raw')}",
            path=fpath,
            summary=str(f["summary"]),
            evidence=ev,
            aliases=f.get("aliases"),
        )
    for g in rawfs_report.get("gaps", []):
        ev = dict(g.get("evidence", {}))
        gpath = str(ev.get("path") or ev.get("partition") or disk_path)
        queue.add_gap(
            code=str(g["code"]),
            path=gpath,
            summary=str(g["summary"]),
            evidence=ev,
        )

    # Open target disk strictly read-only for Stage 1 carving & Stage 2 raw ext4 walk
    stage_root: Optional[str] = None
    sep_boot_stage: Optional[str] = None
    carved_escalations: List[Dict[str, Any]] = []
    stage2_summary: Dict[str, Any] = {"status": "SKIPPED_NO_EXT4"}
    stage3_summary: Dict[str, Any] = {"status": "SKIPPED_NO_EXT4"}
    stage4_summary: Dict[str, Any] = {"status": "SKIPPED_NO_EXT4"}
    v_off_export: Optional[Dict[str, Any]] = None

    reader = rawfs.RawImageReader(disk_path)
    try:
        ext4_slices = _discover_ext4_slices(reader, rawfs_report)
        ext4_vols: Dict[str, rawfs.Ext4Volume] = {}
        for lbl, pslice in sorted(ext4_slices.items()):
            tmp_ctx = rawfs.ScanContext(disk_path, reader.size)
            vol = rawfs.Ext4Volume(tmp_ctx, pslice, lbl)
            if vol.load_superblock():
                ext4_vols[lbl] = vol

        # Stage 1 CRITICAL SEAM CLOSURE: Raw-Carved Payload Escalation -> HearthProbe + Pillar C
        carved_escalations = _run_stage1_carved_escalations(reader, rawfs_report, ext4_vols, queue)

        # Stage 1->2 CRITICAL SEAM CLOSURE: Bootloader-referenced ESP & custom ext4 initrds (SEAM-02)
        esp_initrd_blobs, ext4_extra_initrd_paths = _extract_esp_bootloader_initrds(reader, rawfs_report)

        # =====================================================================
        # STAGE 2 + STAGE 3 + STAGE 4 (when at least one valid ext4 volume exists)
        # =====================================================================
        root_label, sep_boot_label = _select_root_and_boot_ext4(ext4_vols)
        if root_label is not None:
            stage_root = _make_ephemeral_stage_dir("hearthboot_s2_root_")
            if sep_boot_label is not None:
                sep_boot_stage = _make_ephemeral_stage_dir("hearthboot_s2_boot_")

            s2 = _run_stage2_extraction_and_analysis(
                root_vol=ext4_vols[root_label],
                root_label=root_label,
                boot_vol=ext4_vols[sep_boot_label] if sep_boot_label else None,
                boot_label=sep_boot_label,
                stage_root=stage_root,
                sep_boot_stage=sep_boot_stage,
                expected_release=expected_release,
                queue=queue,
                esp_initrd_blobs=esp_initrd_blobs,
                ext4_extra_initrd_paths=ext4_extra_initrd_paths,
            )
            stage2_summary = {
                "status": "COMPLETED",
                "dpkg_db_loaded": s2["dpkg_db_loaded"],
                "inferred_kernel_release": s2["inferred_kernel_release"],
                "stats": s2["stats"],
            }

            # =================================================================
            # STAGE 3: 3-Way Live-vs-Offline Cross-View Truth Triangulation
            # =================================================================
            stage3_summary, v_off_full = _run_stage3_crossview(
                disk_path=disk_path,
                root_ext=s2["root_ext"],
                v_pkg=s2["v_pkg"],
                v_live_snapshot=v_live_snapshot,
                v_prev_baseline=v_prev_baseline,
                live_verify_key=live_verify_key,
                offline_firmware_state=offline_firmware_state,
                require_live_snapshot=require_live_snapshot,
                queue=queue,
            )
            if include_v_off_inventory:
                v_off_export = v_off_full

            # =================================================================
            # STAGE 4: Unified Persistence Graph Audit (routed into unified queue)
            # =================================================================
            stage_roots = [stage_root] + ([sep_boot_stage] if sep_boot_stage else [])
            pers_queue = pers.PrioritizedFindingQueue(tier_caps=eff_caps)
            pers_rep = pers.scan_offline_persistence(
                rootfs_dir=stage_root,
                separate_boot_dir=sep_boot_stage,
                v_pkg=s2["v_pkg"],
                hearth_recovery_service_path=hearth_recovery_service_path,
                hearth_recovery_main_rs_path=hearth_recovery_main_rs_path,
                tier_caps=eff_caps,
                external_queue=pers_queue,
            )

            # Merge persistence findings & gaps into the unified queue with stage paths stripped
            for pf in pers_rep.get("findings", []):
                queue.add(
                    code=str(pf["code"]),
                    severity=str(pf["severity"]),
                    category=f"persistence:{pf.get('category', 'persistence')}",
                    path=_strip_stage_paths(str(pf.get("path", "/")), stage_roots),
                    summary=_strip_stage_paths(str(pf.get("summary", "")), stage_roots),
                    evidence=_strip_stage_paths(dict(pf.get("evidence", {})), stage_roots),
                    aliases=pf.get("aliases"),
                )
            for pg in pers_rep.get("gaps", []):
                queue.add_gap(
                    code=str(pg["code"]),
                    path=_strip_stage_paths(str(pg.get("path", "/")), stage_roots),
                    summary=_strip_stage_paths(str(pg.get("summary", "")), stage_roots),
                    evidence=_strip_stage_paths(dict(pg.get("evidence", {})), stage_roots),
                )

            stage4_summary = {
                "status": "COMPLETED",
                "verdict": pers_rep["verdict"],
                "usrmerge": pers_rep["usrmerge"],
                "discovered_security_dirs": pers_rep["discovered_security_dirs"],
                "boot_shadow_audit": _strip_stage_paths(pers_rep["boot_shadow_audit"], stage_roots),
                "hearth_recovery_state": pers_rep["hearth_recovery_state"],
                "persistence_graph_count": pers_rep["persistence_graph_count"],
                "persistence_graph_truncated": pers_rep["persistence_graph_truncated"],
                "persistence_graph": _strip_stage_paths(pers_rep["persistence_graph"], stage_roots),
            }
    finally:
        reader.close()
        for d in (stage_root, sep_boot_stage):
            if d and os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)

    # =========================================================================
    # STAGE 4B: Cross-Subsystem Kill-Chain Correlator (Stages 0-4)
    # =========================================================================
    kill_chains = _correlate_kill_chains(queue)

    stage1_summary: Dict[str, Any] = {
        "status": "COMPLETED",
        "image_type": rawfs_report.get("image_type"),
        "image_size_bytes": rawfs_report.get("image_size_bytes"),
        "native_accel": rawfs_report.get("native_accel"),
        "partitions": rawfs_report.get("partitions", []),
        "rawfs_verdict": rawfs_report.get("verdict"),
        "rawfs_finding_count": len(rawfs_report.get("findings", [])),
        "rawfs_gap_count": len(rawfs_report.get("gaps", [])),
        "rawfs_stats": rawfs_report.get("stats", {}),
        "carved_escalations_count": len(carved_escalations),
        "carved_escalations": carved_escalations,
    }

    # =========================================================================
    # STAGE 5: Non-Floodable Severity-Prioritized Canonical Report & Phase-2 Sign
    # =========================================================================
    return _finalize_guardian_report(
        disk_path=disk_path,
        queue=queue,
        stage0_summary=stage0_summary,
        stage1_summary=stage1_summary,
        stage2_summary=stage2_summary,
        stage3_summary=stage3_summary,
        stage4_summary=stage4_summary,
        kill_chains=kill_chains,
        v_off_export=v_off_export,
        supervisor=supervisor,
        enrollment=enrollment,
    )


def _finalize_guardian_report(
    disk_path: str,
    queue: pers.PrioritizedFindingQueue,
    stage0_summary: Dict[str, Any],
    stage1_summary: Dict[str, Any],
    stage2_summary: Dict[str, Any],
    stage3_summary: Dict[str, Any],
    stage4_summary: Dict[str, Any],
    kill_chains: List[Dict[str, Any]],
    v_off_export: Optional[Dict[str, Any]],
    supervisor: Optional[tpm_mod.HearthBootSupervisor],
    enrollment: Optional[tpm_mod.EnrollmentState],
) -> Dict[str, Any]:
    """Assemble the final canonical, deterministic, non-floodable Guardian report."""
    findings = queue.all_findings(include_gaps=False)
    gaps = queue.all_gaps()
    qstats = queue.summary_stats()
    received = qstats["total_received_by_tier"]

    incomplete = (received["GAP_INCOMPLETE"] > 0) or (len(gaps) > 0)

    if received["CRITICAL_COMPROMISE"] > 0:
        verdict = "CRITICAL_COMPROMISE"
        exit_code = 1
    elif received["HIGH_RISK"] > 0:
        verdict = "HIGH_RISK"
        exit_code = 1
    elif received["MEDIUM_SUSPICIOUS"] > 0 or received["LOW_REVIEW"] > 0:
        verdict = "SUSPICIOUS"
        exit_code = 1
    elif incomplete:
        verdict = "INCOMPLETE_GAP"
        exit_code = 2
    else:
        verdict = "CLEAN"
        exit_code = 0

    report: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "engine": ENGINE_NAME,
        "target_disk": sanitize_str(disk_path),
        "verdict": verdict,
        "exit_code": exit_code,
        "incomplete": incomplete,
        "finding_count": len(findings),
        "gap_count": len(gaps),
        "kill_chain_count": len(kill_chains),
        "indicators": sorted(queue.indicators),
        "queue_stats": qstats,
        "stage0_tpm": stage0_summary,
        "stage1_rawfs": stage1_summary,
        "stage2_extraction": stage2_summary,
        "stage3_crossview": stage3_summary,
        "stage4_persistence": stage4_summary,
        "kill_chains": kill_chains,
        "findings": findings,
        "gaps": gaps,
    }

    if v_off_export is not None:
        report["v_off_baseline"] = v_off_export

    # If Stage 0 latched cleanly via HearthBootSupervisor, seal Phase-2 signed bundle
    if supervisor is not None and supervisor.phase == "PHASE1_DISK_INSPECT_LATCHED":
        sign_payload = {
            "schema": report["schema"],
            "target_disk": report["target_disk"],
            "verdict": report["verdict"],
            "incomplete": report["incomplete"],
            "indicators": report["indicators"],
            "finding_count": report["finding_count"],
            "gap_count": report["gap_count"],
            "kill_chain_count": report["kill_chain_count"],
        }
        p2_bundle = supervisor.finalize_phase2(sign_payload, verdict=verdict)
        p2_verified = (
            tpm_mod.HearthBootSupervisor.verify_phase2_bundle(p2_bundle, sign_payload, enrollment.guardian_ak_pub)
            if enrollment is not None
            else None
        )
        report["phase2_attestation"] = {
            "bundle": p2_bundle,
            "verified": p2_verified,
        }

    return sanitize_obj(report)


# =============================================================================
# CLI Entrypoint
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hearthboot_guardian.py",
        description="HearthBoot Offline Guardian Pipeline — Zero-Mount Read-Only End-to-End Forensic Scanner",
    )
    parser.add_argument("--disk", required=True, help="Path to raw disk image (GPT/MBR + FAT32 ESP + ext4, or standalone ext4)")
    parser.add_argument("--tpm-ctx", metavar="FILE", help="Optional JSON file describing pre-OS TPM2 boot context (Stage 0)")
    parser.add_argument("--live-snap", metavar="FILE", help="Optional signed live-OS snapshot JSON file (Stage 3 V_live)")
    parser.add_argument("--prev-baseline", metavar="FILE", help="Optional prior offline baseline JSON file (Stage 3 V_prev)")
    parser.add_argument("--live-verify-key-hex", metavar="HEX", help="Optional hex key (HMAC/ECDSA pubkey) to verify V_live signature")
    parser.add_argument("--expected-release", metavar="VER", help="Optional expected kernel release (e.g. 6.8.0-generic)")
    parser.add_argument("--require-live-snap", action="store_true", help="Fail closed with CV_SNAPSHOT_CHAIN_BROKEN if V_live is absent")
    parser.add_argument("--hearth-recovery-service", metavar="FILE", help="Optional path to hearth-recovery.service")
    parser.add_argument("--hearth-recovery-main-rs", metavar="FILE", help="Optional path to hearth-recovery/src/main.rs")
    parser.add_argument("--export-v-off", metavar="FILE", help="Optional path to export canonical V_off offline baseline JSON")
    parser.add_argument("--json-out", metavar="FILE", help="Write canonical RFC 8259 JSON report to FILE")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line canonical JSON")
    args = parser.parse_args(argv)

    verify_key: Optional[bytes] = None
    if args.live_verify_key_hex:
        try:
            verify_key = bytes.fromhex(args.live_verify_key_hex.strip())
        except ValueError as exc:
            sys.stderr.write(f"Invalid --live-verify-key-hex: {exc}\n")
            return 2

    report = run_guardian_scan(
        disk_path=args.disk,
        tpm_boot_context=Path(args.tpm_ctx) if args.tpm_ctx else None,
        v_live_snapshot=Path(args.live_snap) if args.live_snap else None,
        v_prev_baseline=Path(args.prev_baseline) if args.prev_baseline else None,
        live_verify_key=verify_key,
        expected_release=args.expected_release,
        require_live_snapshot=args.require_live_snap,
        hearth_recovery_service_path=args.hearth_recovery_service,
        hearth_recovery_main_rs_path=args.hearth_recovery_main_rs,
        include_v_off_inventory=bool(args.export_v_off),
    )

    if args.export_v_off and "v_off_baseline" in report:
        v_off_blob = report.pop("v_off_baseline")
        Path(args.export_v_off).write_text(strict_json_dumps(v_off_blob, indent=None if args.compact else 2) + "\n", encoding="utf-8")

    rendered = strict_json_dumps(report, indent=None if args.compact else 2)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    else:
        sys.stdout.write(rendered + "\n")

    return int(report.get("exit_code", 2))


if __name__ == "__main__":
    raise SystemExit(main())

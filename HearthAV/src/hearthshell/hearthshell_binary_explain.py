# SPDX-License-Identifier: GPL-2.0-only
"""Deep zero-execution static binary, archive, and package explainer.

Inspects ELF32/ELF64 executables, Go `debug.BuildInfo`/`.gopclntab`, Rust
`cargo-auditable` (`.dep-v0`) SBOMs & demangled crates, Debian `.deb` control
scripts, `.tar.*`/`.zip`/`.whl` archives, and `hearthprobe_binary` signals —
translating low-level capabilities into plain English and a B0-B4 verdict.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import json
import lzma
import math
from pathlib import Path
import re
import struct
import tarfile
from typing import Any
import zipfile
import zlib

import hearthprobe_binary as hp_bin
import hearthshell_atlas as hs_atlas
import hearthshell_lex as hs_lex

MAX_BINARY_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 128
MAX_EXTRACTED_MEMBER_BYTES = 8 * 1024 * 1024
MAX_EXTRACTED_TOTAL_BYTES = 16 * 1024 * 1024
MAX_SBOM_DECOMP_BYTES = 512 * 1024
MAX_DECOMP_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 65536
MAX_LZMA_MEMORY = 64 * 1024 * 1024

# ELF constants
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_NOTE = 4
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 1
_PF_W = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DT_DEPAUDIT = 0x6FFFFEFB
_DT_AUDIT = 0x6FFFFEFC
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_NT_GNU_BUILD_ID = 3
_NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E

_MACHINE_NAMES = {
    3: "x86 (32-bit)",
    40: "ARM (32-bit)",
    62: "x86_64",
    183: "aarch64 (ARM64)",
    243: "RISC-V",
    21: "ppc64le",
    247: "eBPF",
}

_URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,160}")
_CRED_PATH_BYTES_RE = re.compile(
    rb"(?:/etc/shadow|/etc/gshadow|\.ssh/id_[A-Za-z0-9_.-]+|\.aws/credentials|\.kube/config|key4\.db|logins\.json|/proc/self/environ|169\.254\.169\.254)"
)
_PERSIST_PATH_BYTES_RE = re.compile(
    rb"(?:/etc/ld\.so\.preload|/etc/systemd/system|/etc/cron\.d/|/var/spool/cron|\.config/autostart|\.bashrc|\.profile|authorized_keys)"
)
_HEX_LOWER_BYTES = frozenset(b"0123456789abcdef")
_IDENT_START_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_IDENT_CONT_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")

_GO_KEY_PACKAGES = (
    "net/http",
    "crypto/tls",
    "net.Dial",
    "net.Listen",
    "os/exec",
    "archive/tar",
    "compress/gzip",
    "syscall.RawSyscall",
    "golang.org/x/crypto/ssh",
)
_RUST_KEY_CRATES = (
    "reqwest",
    "ureq",
    "hyper",
    "rustls",
    "tokio",
    "libloading",
    "tar",
    "flate2",
    "ring",
    "aes",
    "chacha20",
)


def _normalize_hp_signals(raw_sigs: Any) -> list[dict[str, Any]]:
    """Normalize HearthProbe Stage-3 signals (4-tuples or dicts) into canonical dicts."""
    out: list[dict[str, Any]] = []
    if not raw_sigs:
        return out
    for sig in raw_sigs:
        if isinstance(sig, dict):
            out.append({
                "code": str(sig.get("code", "")),
                "severity": float(sig.get("severity", 0.0) or 0.0),
                "mitre": str(sig.get("mitre", "")),
                "detail": str(sig.get("detail", "")),
            })
        elif isinstance(sig, (tuple, list)) and len(sig) >= 2:
            out.append({
                "code": str(sig[0]),
                "severity": float(sig[1] or 0.0),
                "mitre": str(sig[2]) if len(sig) >= 3 else "",
                "detail": str(sig[3]) if len(sig) >= 4 else "",
            })
    return out


def _safe(text: str, max_len: int = 120) -> str:
    if not text:
        return ""
    s = str(text)[: max_len * 2]
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


def _cstr(buf: bytes, off: int, cap: int = 256) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + cap))
    if end < 0:
        end = min(len(buf), off + cap)
    return buf[off:end].decode("utf-8", errors="replace")


def _vaddr_to_offset(vaddr: int, loads: list[tuple[int, int, int]]) -> int | None:
    for p_vaddr, p_offset, p_filesz in loads:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts: dict[int, int] = {}
    for b in sample:
        counts[b] = counts.get(b, 0) + 1
    n = float(len(sample))
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def _extract_elf_notes(note_bytes: bytes, endian: str) -> tuple[str | None, dict[str, Any] | None]:
    build_id: str | None = None
    fdo_meta: dict[str, Any] | None = None
    off = 0
    n = len(note_bytes)
    while off + 12 <= n:
        namesz, descsz, ntype = struct.unpack_from(f"{endian}III", note_bytes, off)
        off += 12
        if namesz > 1024 or descsz > 65536:
            break
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if off + name_aligned + desc_aligned > n:
            break
        name = note_bytes[off : off + namesz].rstrip(b"\x00").decode("ascii", errors="replace")
        desc = note_bytes[off + name_aligned : off + name_aligned + descsz]
        off += name_aligned + desc_aligned
        if name == "GNU" and ntype == _NT_GNU_BUILD_ID and 4 <= len(desc) <= 64:
            build_id = desc.hex()
        elif name == "FDO" and ntype == _NT_FDO_PACKAGING_METADATA and desc:
            try:
                parsed = json.loads(desc.rstrip(b"\x00").decode("utf-8"))
                if isinstance(parsed, dict):
                    fdo_meta = {
                        k: str(v)[:120]
                        for k, v in parsed.items()
                        if k in ("type", "name", "version", "os", "osVersion", "architecture")
                    }
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    return build_id, fdo_meta


def _extract_go_buildinfo(data: bytes) -> dict[str, Any] | None:
    """Parse Go `runtime/debug.BuildInfo` (`\\xff Go buildinf:`) from raw ELF bytes."""
    marker = b"\xff Go buildinf:"
    pos = data.find(marker)
    if pos < 0 or pos + 32 > len(data):
        return None
    flags = data[pos + 15]
    info: dict[str, Any] = {"detected": True, "go_version": "", "main_module": "", "vcs_revision": "", "vcs_modified": "", "dependencies": []}

    # Go 1.18+ inline string format (flag bit 1 set)
    if flags & 0x2:
        p = pos + 32
        def _read_uvarint(buf: bytes, idx: int) -> tuple[int, int]:
            val = 0
            shift = 0
            while idx < len(buf) and shift < 35:
                b = buf[idx]
                idx += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    return val, idx
                shift += 7
            return 0, idx

        vlen, p = _read_uvarint(data, p)
        if 0 < vlen <= 128 and p + vlen <= len(data):
            info["go_version"] = data[p : p + vlen].decode("utf-8", errors="replace")
            p += vlen
        mlen, p = _read_uvarint(data, p)
        if 0 < mlen <= 262144 and p + mlen <= len(data):
            mod_text = data[p : p + mlen].decode("utf-8", errors="replace")
            for line in mod_text.splitlines():
                parts = line.split("\t")
                if not parts:
                    continue
                if parts[0] == "mod" and len(parts) >= 2:
                    info["main_module"] = parts[1]
                elif parts[0] == "dep" and len(parts) >= 3 and len(info["dependencies"]) < 64:
                    info["dependencies"].append(f"{parts[1]}@{parts[2]}")
                elif parts[0] == "build" and len(parts) >= 2:
                    if parts[1].startswith("vcs.revision="):
                        info["vcs_revision"] = parts[1].split("=", 1)[1][:40]
                    elif parts[1].startswith("vcs.modified="):
                        info["vcs_modified"] = parts[1].split("=", 1)[1][:10]
    else:
        # Fallback regex extraction for Go version string
        m = re.search(rb"go1\.\d+(?:\.\d+)?", data[max(0, pos - 4096) : min(len(data), pos + 8192)])
        if m:
            info["go_version"] = m.group(0).decode("ascii")
    return info


def _extract_rust_cargo_auditable(sec_bytes: bytes) -> dict[str, Any] | None:
    """Decompress and parse `.dep-v0` (`cargo-auditable`) embedded Rust SBOM JSON."""
    if not sec_bytes or len(sec_bytes) > 256 * 1024:
        return None
    try:
        dec = zlib.decompressobj()
        raw = dec.decompress(sec_bytes, MAX_SBOM_DECOMP_BYTES + 1)
        if len(raw) > MAX_SBOM_DECOMP_BYTES:
            return None
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict) or not isinstance(parsed.get("packages"), list):
            return None
        pkgs = [
            f"{p.get('name', '?')}@{p.get('version', '?')}"
            for p in parsed["packages"][:128]
            if isinstance(p, dict) and p.get("name")
        ]
        return {
            "detected": True,
            "package_count": len(parsed["packages"]),
            "packages": pkgs,
        }
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _parse_rust_legacy_crate(sample: bytes, start: int) -> tuple[str | None, int]:
    """Linear-time parser for one Rust legacy `_ZN<len><name>...17h<16hex>E` symbol."""
    n = len(sample)
    pos = start + 3  # skip "_ZN"
    first_crate: str | None = None
    segments = 0
    while pos < n and segments < 16:
        d_start = pos
        while pos < n and 48 <= sample[pos] <= 57 and (pos - d_start) <= 6:
            pos += 1
        if pos == d_start or (pos - d_start) > 6:
            return None, start + 3
        seg_len = int(sample[d_start:pos])
        if seg_len == 0 or seg_len > 256 or pos + seg_len > n:
            return None, start + 3
        seg = sample[pos : pos + seg_len]
        pos += seg_len
        if seg_len == 17 and seg[0:1] == b"h" and all(b in _HEX_LOWER_BYTES for b in seg[1:]):
            if pos < n and sample[pos : pos + 1] == b"E" and segments >= 2:
                return first_crate, pos + 1
            return None, pos
        if seg[0] not in _IDENT_START_BYTES or not all(b in _IDENT_CONT_BYTES for b in seg[1:]):
            return None, pos
        if segments == 0:
            first_crate = seg.decode("ascii", errors="ignore")
        segments += 1
    return None, max(pos, start + 3)


def _demangle_rust_crates(data: bytes) -> list[str]:
    crates: set[str] = set()
    sample = data[: min(len(data), 4 * 1024 * 1024)]
    pos = 0
    while len(crates) < 64:
        idx = sample.find(b"_ZN", pos)
        if idx < 0:
            break
        name, nxt = _parse_rust_legacy_crate(sample, idx)
        if name and len(name) <= 40:
            crates.add(name)
        pos = max(nxt, idx + 3)
    for crate in _RUST_KEY_CRATES:
        if crate.encode("ascii") in sample:
            crates.add(crate)
    return sorted(crates)


def _elf_parse_sections(
    data: bytes, bits: int, endian: str, e_shoff: int, e_shnum: int, e_shentsize: int, e_shstrndx: int
) -> dict[str, tuple[int, int]]:
    """Bounds-checked ELF32/ELF64 section header table parser."""
    min_sh_sz = 40 if bits == 64 else 24
    sections: dict[str, tuple[int, int]] = {}
    if not (e_shoff and e_shnum and e_shentsize >= min_sh_sz and e_shstrndx < e_shnum):
        return sections
    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    if shstr_hdr < 0 or shstr_hdr + min_sh_sz > len(data):
        return sections
    if bits == 64:
        shstr_off, shstr_sz = struct.unpack_from(f"{endian}QQ", data, shstr_hdr + 24)
    else:
        shstr_off, shstr_sz = struct.unpack_from(f"{endian}II", data, shstr_hdr + 16)
    if shstr_off > len(data):
        return sections
    shstr = data[shstr_off : min(len(data), shstr_off + min(shstr_sz, 262144))]
    for idx in range(min(e_shnum, 512)):
        soff = e_shoff + idx * e_shentsize
        if soff < 0 or soff + min_sh_sz > len(data):
            break
        name_i = struct.unpack_from(f"{endian}I", data, soff)[0]
        if bits == 64:
            sec_off, sec_sz = struct.unpack_from(f"{endian}QQ", data, soff + 24)
        else:
            sec_off, sec_sz = struct.unpack_from(f"{endian}II", data, soff + 16)
        sname = _cstr(shstr, name_i, 64)
        if sname and sec_off + sec_sz <= len(data):
            sections[sname] = (sec_off, sec_sz)
    return sections


def _inspect_elf_deep(data: bytes, filename: str, atlas: hs_atlas.HearthShellAtlas) -> dict[str, Any]:
    """Deep pure-Python zero-exec ELF64/ELF32 structural, SBOM, and capability explainer."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"is_elf": False}
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"is_elf": True, "malformed": True}

    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"
    if bits == 64:
        e_type, e_machine, _ver, _entry, e_phoff, e_shoff, _fl, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _ver, _entry, e_phoff, e_shoff, _fl, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIIIIIHHHHHH", data, 16
        )

    loads: list[tuple[int, int, int]] = []
    interp = ""
    has_relro = False
    nx_enabled = True
    dyn_off = dyn_sz = 0
    build_id: str | None = None
    fdo_meta: dict[str, Any] | None = None

    min_ph_sz = 56 if bits == 64 else 32
    if e_phentsize >= min_ph_sz and e_phoff > 0:
        for idx in range(min(e_phnum, 256)):
            poff = e_phoff + idx * e_phentsize
            if poff + min_ph_sz > len(data):
                break
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(f"{endian}IIQQQQQQ", data, poff)
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(f"{endian}IIIIIIII", data, poff)
            if p_type == _PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == _PT_INTERP and p_offset + p_filesz <= len(data) and p_filesz <= 256:
                interp = data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("utf-8", errors="replace")
            elif p_type == _PT_DYNAMIC:
                dyn_off, dyn_sz = p_offset, p_filesz
            elif p_type == _PT_GNU_RELRO:
                has_relro = True
            elif p_type == _PT_GNU_STACK and (p_flags & _PF_X):
                nx_enabled = False
            elif p_type == _PT_NOTE and p_offset + p_filesz <= len(data) and p_filesz <= 65536:
                bid, fdo = _extract_elf_notes(data[p_offset : p_offset + p_filesz], endian)
                build_id = build_id or bid
                fdo_meta = fdo_meta or fdo

    # Parse dynamic section (DT_NEEDED, RUNPATH, AUDIT, BIND_NOW, dynstr)
    needed_offs: list[int] = []
    runpath_offs: list[int] = []
    audit_offs: list[int] = []
    dynstr_vaddr = dynstr_sz = 0
    bind_now = False
    if dyn_off and dyn_sz and dyn_off + dyn_sz <= len(data):
        step = 16 if bits == 64 else 8
        fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
        for i in range(min(dyn_sz // step, 1024)):
            tag, val = struct.unpack_from(fmt, data, dyn_off + i * step)
            if tag == _DT_NULL:
                break
            if tag == _DT_NEEDED:
                needed_offs.append(val)
            elif tag in (_DT_RUNPATH, _DT_RPATH):
                runpath_offs.append(val)
            elif tag in (_DT_AUDIT, _DT_DEPAUDIT):
                audit_offs.append(val)
            elif tag == _DT_STRTAB:
                dynstr_vaddr = val
            elif tag == _DT_STRSZ:
                dynstr_sz = min(val, 4 * 1024 * 1024)
            elif tag == _DT_BIND_NOW:
                bind_now = True
            elif tag == _DT_FLAGS and (val & _DF_BIND_NOW):
                bind_now = True
            elif tag == _DT_FLAGS_1 and (val & _DF_1_NOW):
                bind_now = True

    dynstr = b""
    if dynstr_vaddr and dynstr_sz:
        ds_off = _vaddr_to_offset(dynstr_vaddr, loads)
        if ds_off is not None and ds_off + dynstr_sz <= len(data):
            dynstr = data[ds_off : ds_off + dynstr_sz]

    dt_needed = [_cstr(dynstr, o) for o in needed_offs if _cstr(dynstr, o)][:48]
    dt_runpath = [_cstr(dynstr, o) for o in runpath_offs if _cstr(dynstr, o)][:16]
    dt_audit = [_cstr(dynstr, o) for o in audit_offs if _cstr(dynstr, o)][:8]

    # Parse section headers for .dep-v0 (cargo-auditable), .gopclntab, .note.package, .dynstr symbols
    sections = _elf_parse_sections(data, bits, endian, e_shoff, e_shnum, e_shentsize, e_shstrndx)

    if ".note.package" in sections and fdo_meta is None:
        po, ps = sections[".note.package"]
        _, fdo_meta = _extract_elf_notes(data[po : po + min(ps, 65536)], endian)

    # Extract imported symbols from dynstr
    imported_syms: set[str] = set()
    if dynstr:
        for tok in dynstr.split(b"\x00"):
            if 2 <= len(tok) <= 64 and tok.isascii():
                s = tok.decode("ascii", errors="ignore")
                if "@" in s:
                    s = s.split("@", 1)[0]
                if s:
                    imported_syms.add(s)

    # Go BuildInfo & .gopclntab package recovery
    go_info = _extract_go_buildinfo(data)
    go_pkgs: list[str] = []
    if go_info is not None or ".gopclntab" in sections or b"Go build ID:" in data[: min(len(data), 524288)]:
        if go_info is None:
            go_info = {"detected": True, "go_version": "", "main_module": "", "vcs_revision": "", "vcs_modified": "", "dependencies": []}
        scan_slice = data
        if ".gopclntab" in sections:
            po, ps = sections[".gopclntab"]
            scan_slice = data[po : po + min(ps, 4 * 1024 * 1024)]
        for pkg in _GO_KEY_PACKAGES:
            if pkg.encode("ascii") in scan_slice or pkg.encode("ascii") in data[: min(len(data), 2 * 1024 * 1024)]:
                go_pkgs.append(pkg)

    # Rust cargo-auditable SBOM & crate demangling
    rust_sbom = None
    if ".dep-v0" in sections:
        po, ps = sections[".dep-v0"]
        rust_sbom = _extract_rust_cargo_auditable(data[po : po + ps])
    is_rust = bool(rust_sbom) or b"rustc/" in data[: min(len(data), 2 * 1024 * 1024)] or b"panicked at" in data[: min(len(data), 2 * 1024 * 1024)]
    rust_crates = _demangle_rust_crates(data) if is_rust else []

    # Exploit mitigation & hardening posture
    pie = (e_type == 3) and bool(interp or e_type == 3)
    relro = "full" if (has_relro and bind_now) else ("partial" if has_relro else "none")
    canary = "__stack_chk_fail" in imported_syms
    fortify = any(s.startswith("__") and s.endswith("_chk") for s in imported_syms)
    self_sandbox = bool(imported_syms & {"seccomp", "landlock_restrict_self", "landlock_create_ruleset"})

    # Map all discovered symbols, shared libs, Go packages, Rust crates through zero-copy Atlas!
    caps_by_domain: dict[str, list[dict[str, Any]]] = {}
    seen_caps: set[str] = set()
    max_cap_risk = 0
    mitre_tags: set[str] = set()

    def _check_cap(sym: str) -> None:
        nonlocal max_cap_risk
        if sym in seen_caps:
            return
        hit = atlas.lookup_cap(sym)
        if hit is None:
            return
        seen_caps.add(sym)
        if hit.risk_level > max_cap_risk:
            max_cap_risk = hit.risk_level
        if hit.mitre:
            mitre_tags.add(hit.mitre)
        caps_by_domain.setdefault(hit.domain, []).append(
            {"symbol": hit.symbol, "desc": hit.desc, "risk_level": hit.risk_level, "mitre": hit.mitre}
        )

    for sym in sorted(imported_syms):
        _check_cap(sym)
    for lib in dt_needed:
        base_lib = lib.split(".so", 1)[0] + ".so" if ".so" in lib else lib
        _check_cap(base_lib)
    for pkg in go_pkgs:
        _check_cap(pkg)
    for cr in rust_crates:
        _check_cap(cr)
    if rust_sbom:
        for pkg_ver in rust_sbom.get("packages", []):
            _check_cap(pkg_ver.split("@", 1)[0])

    # Run HearthProbe Stage 3 deep binary analyzer (raw syscall slicing, XOR rodata, RC4, packers!)
    hp_res = hp_bin.analyze_binary_and_bytecode(Path(filename), data)
    hp_signals = _normalize_hp_signals(hp_res.get("signals", []))
    for sig in hp_signals:
        if sig.get("mitre"):
            for tok in re.split(r"[+,;\s]+", str(sig["mitre"])):
                if re.fullmatch(r"T\d{4}(?:\.\d{3})?", tok):
                    mitre_tags.add(tok)

    # Extract embedded endpoints & sensitive path strings (bounded)
    sample_scan = data[: min(len(data), 4 * 1024 * 1024)]
    emb_urls = sorted({m.group(0).decode("ascii", errors="ignore") for m in _URL_BYTES_RE.finditer(sample_scan)})[:12]
    emb_sensitive_paths = sorted({m.group(0).decode("ascii", errors="ignore") for m in _CRED_PATH_BYTES_RE.finditer(sample_scan)})[:8]
    emb_persist = sorted({m.group(0).decode("ascii", errors="ignore") for m in _PERSIST_PATH_BYTES_RE.finditer(sample_scan)})[:8]

    # Toolchain label
    if go_info is not None:
        toolchain = f"Go {go_info['go_version']}" if go_info.get("go_version") else "Go"
    elif is_rust:
        toolchain = "Rust" + (" (cargo-auditable SBOM)" if rust_sbom else "")
    elif b"PyInstaller" in sample_scan or b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-65536:]:
        toolchain = "Python (PyInstaller bundle)"
    elif b"NODE_SEA_BLOB" in sample_scan:
        toolchain = "Node.js SEA"
    else:
        toolchain = "C/C++ native ELF"

    linking = "dynamically linked" if interp else "statically linked"
    arch_name = _MACHINE_NAMES.get(e_machine, f"machine({e_machine})")
    entropy = _shannon_entropy(data[:65536])

    # Determine payload risk level B0..B4
    payload_level = 0
    high_hp = [s for s in hp_signals if float(s.get("severity", 0.0)) >= 7.0]
    med_hp = [s for s in hp_signals if 3.5 <= float(s.get("severity", 0.0)) < 7.0]
    if high_hp or dt_audit or (max_cap_risk >= 4 and (emb_sensitive_paths or "network" in caps_by_domain)):
        payload_level = 4
    elif med_hp or max_cap_risk >= 4 or (emb_sensitive_paths and "network" in caps_by_domain) or not nx_enabled:
        payload_level = 3
    elif relro == "none" or dt_runpath or (emb_persist and not fdo_meta):
        payload_level = 2
    elif "network" in caps_by_domain or "process" in caps_by_domain:
        payload_level = 1

    # Synthesize plain-English explanation (HearthRoom deterministic style!)
    sentences: list[str] = []
    id_line = f"{toolchain} ELF{bits} {arch_name} binary ({linking}, {len(data):,} bytes"
    if fdo_meta and fdo_meta.get("name"):
        id_line += f", FDO package `{_safe(fdo_meta['name'], 40)}` {_safe(fdo_meta.get('version', ''), 24)}"
    if go_info and go_info.get("main_module"):
        id_line += f", module `{_safe(go_info['main_module'], 64)}`"
        if go_info.get("vcs_revision"):
            id_line += f" @ `{_safe(go_info['vcs_revision'][:10], 12)}`"
    if rust_sbom:
        id_line += f", {rust_sbom['package_count']} embedded crates"
    id_line += ")."
    sentences.append(id_line)

    hard_bits = [f"PIE={'yes' if pie else 'no'}", f"RELRO={relro}", f"NX={'yes' if nx_enabled else 'NO (executable stack)'}", f"Canary={'yes' if canary else 'no'}"]
    if self_sandbox:
        hard_bits.append("self-sandboxes via Seccomp/Landlock")
    sentences.append("Binary hardening: " + ", ".join(hard_bits) + ".")

    if caps_by_domain:
        dom_parts: list[str] = []
        for dom in ("evasion", "kernel", "credential", "privilege", "network", "process", "filesystem", "crypto", "archive", "sandbox"):
            items = caps_by_domain.get(dom)
            if not items:
                continue
            top_descs = list(dict.fromkeys(it["desc"] for it in sorted(items, key=lambda x: -x["risk_level"])))[:2]
            dom_parts.append(f"{dom}: {'; '.join(top_descs)}")
        if dom_parts:
            sentences.append("Static capabilities — " + " | ".join(dom_parts[:5]) + ".")

    if emb_urls:
        safe_u = ", ".join(f"`{_safe(u, 72)}`" for u in emb_urls[:3])
        sentences.append(f"Embedded URLs/endpoints referenced: {safe_u}.")
    if emb_sensitive_paths:
        safe_c = ", ".join(f"`{_safe(c, 64)}`" for c in emb_sensitive_paths[:3])
        sentences.append(f"References sensitive credential paths: {safe_c}.")
    if emb_persist:
        safe_p = ", ".join(f"`{_safe(p, 64)}`" for p in emb_persist[:3])
        sentences.append(f"References startup/persistence locations: {safe_p}.")
    if hp_signals:
        codes = ", ".join(f"`{_safe(str(s.get('code', '')), 48)}`" for s in hp_signals[:4])
        sentences.append(f"HearthProbe deep binary scanner flagged: {codes}.")
    else:
        sentences.append("HearthProbe deep binary analysis found no packer, raw-syscall implant, or XOR-obfuscated IOC signals.")

    return {
        "is_elf": True,
        "kind": "elf",
        "format": f"ELF{bits}",
        "arch": arch_name,
        "toolchain": toolchain,
        "linking": linking,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy_head": entropy,
        "build_id": build_id,
        "fdo_package": fdo_meta,
        "fdo_package_note": fdo_meta,
        "go_buildinfo": go_info,
        "go_packages": go_pkgs,
        "rust_sbom": rust_sbom,
        "rust_crates": rust_crates[:24],
        "dt_needed": dt_needed,
        "dt_runpath": dt_runpath,
        "dt_audit": dt_audit,
        "interp": interp,
        "hardening": {
            "pie": pie,
            "relro": relro,
            "nx": nx_enabled,
            "nx_stack": nx_enabled,
            "stack_canary": canary,
            "fortify": fortify,
            "self_sandbox": self_sandbox,
        },
        "capabilities": caps_by_domain,
        "embedded_urls": emb_urls,
        "embedded_credential_paths": emb_sensitive_paths,
        "embedded_persistence_paths": emb_persist,
        "hearthprobe_signals": hp_signals[:16],
        "mitre_techniques": sorted(mitre_tags),
        "payload_level": payload_level,
        "payload_code": f"B{payload_level}",
        "summary": " ".join(sentences[:2]),
        "plain_english": sentences,
    }


def _parse_deb_ar(data: bytes) -> dict[str, bytes]:
    """Bounded zero-exec parser for Debian `.deb` `ar` archives."""
    members: dict[str, bytes] = {}
    if not data.startswith(b"!<arch>\n"):
        return members
    off = 8
    n = len(data)
    while off + 60 <= n and len(members) < 16:
        hdr = data[off : off + 60]
        if hdr[58:60] != b"`\n":
            break
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size_s = hdr[48:58].decode("ascii", errors="replace").strip()
        if not size_s.isdigit():
            break
        size = int(size_s)
        off += 60
        if off + size > n or size > MAX_EXTRACTED_MEMBER_BYTES:
            break
        members[name] = data[off : off + size]
        off += size + (size & 1)
    return members


def _decompress_bounded(
    raw: bytes,
    *,
    max_out: int = MAX_EXTRACTED_TOTAL_BYTES,
) -> tuple[bytes | None, str | None]:
    """Bounded streaming decompression for gzip/bzip2/xz tar streams with 100:1 bomb guard."""
    if raw[:2] == b"\x1f\x8b":
        codec = "gzip"
    elif raw[:3] == b"BZh":
        codec = "bz2"
    elif raw[:6] == b"\xfd7zXZ\x00":
        codec = "xz"
    else:
        return raw, None

    def _new_decomp():
        if codec == "gzip":
            return zlib.decompressobj(16 + zlib.MAX_WBITS)
        if codec == "bz2":
            return bz2.BZ2Decompressor()
        return lzma.LZMADecompressor(memlimit=MAX_LZMA_MEMORY)

    out = bytearray()
    total_in = 0
    pos = 0
    n = len(raw)
    chunk_size = 16384
    out_step = 65536
    decomp = _new_decomp()
    pending = b""

    try:
        while pos < n or pending:
            if not pending:
                pending = raw[pos : pos + chunk_size]
                pos += len(pending)
                total_in += len(pending)

            if codec == "gzip":
                piece = decomp.decompress(pending, out_step)
                out.extend(piece)
                # Compute bytes actually consumed so far
                unconsumed = len(decomp.unconsumed_tail)
                unused = len(decomp.unused_data)
                consumed = max(1, total_in - unconsumed - unused)
                if len(out) > MIN_RATIO_CHECK_BYTES and (len(out) / max(consumed, 512)) > MAX_DECOMP_RATIO:
                    return None, "decompression_bomb"
                if len(out) > max_out:
                    return bytes(out[:max_out]), "size_limit"
                if decomp.eof:
                    tail = decomp.unused_data
                    if tail:
                        pending = tail
                        decomp = _new_decomp()
                    else:
                        pending = b""
                elif decomp.unconsumed_tail:
                    pending = decomp.unconsumed_tail
                else:
                    pending = b""
            else:
                piece = decomp.decompress(pending, max_length=out_step)
                out.extend(piece)
                unused = len(decomp.unused_data)
                consumed = max(1, total_in - unused)
                if len(out) > MIN_RATIO_CHECK_BYTES and (len(out) / max(consumed, 512)) > MAX_DECOMP_RATIO:
                    return None, "decompression_bomb"
                if len(out) > max_out:
                    return bytes(out[:max_out]), "size_limit"
                if decomp.eof:
                    tail = decomp.unused_data
                    if tail:
                        pending = tail
                        decomp = _new_decomp()
                    else:
                        pending = b""
                elif not decomp.needs_input:
                    pending = b""
                    # Drain remaining buffered decompressed output without feeding new input
                    while not decomp.needs_input and not decomp.eof:
                        extra = decomp.decompress(b"", max_length=out_step)
                        if not extra:
                            break
                        out.extend(extra)
                        consumed = max(1, total_in - len(decomp.unused_data))
                        if len(out) > MIN_RATIO_CHECK_BYTES and (len(out) / max(consumed, 512)) > MAX_DECOMP_RATIO:
                            return None, "decompression_bomb"
                        if len(out) > max_out:
                            return bytes(out[:max_out]), "size_limit"
                    if decomp.eof and decomp.unused_data:
                        pending = decomp.unused_data
                        decomp = _new_decomp()
                else:
                    pending = b""

        if codec == "gzip":
            tail_piece = decomp.flush(out_step)
            if tail_piece:
                out.extend(tail_piece)
                if len(out) > MIN_RATIO_CHECK_BYTES and (len(out) / max(total_in, 512)) > MAX_DECOMP_RATIO:
                    return None, "decompression_bomb"
                if len(out) > max_out:
                    return bytes(out[:max_out]), "size_limit"
    except (zlib.error, lzma.LZMAError, EOFError, OSError, MemoryError):
        return None, "corrupt"

    return bytes(out), None


def _inspect_archive_or_package(data: bytes, filename: str, atlas: hs_atlas.HearthShellAtlas) -> dict[str, Any]:
    """Unpack `.deb`, `.tar.*`, or `.zip`/`.whl` safely in memory and explain contents."""
    sha = hashlib.sha256(data).hexdigest()
    extracted_binaries: list[dict[str, Any]] = []
    maintainer_scripts: list[dict[str, Any]] = []
    traversal_alerts: list[str] = []
    member_names: list[str] = []
    total_read = 0
    limited = False
    kind = "archive"

    def _scan_tar_stream(raw_tar: bytes, *, capture_scripts: bool = False, label: str = "tar_stream") -> None:
        nonlocal total_read, limited
        unpacked, derr = _decompress_bounded(raw_tar, max_out=MAX_EXTRACTED_TOTAL_BYTES)
        if derr == "decompression_bomb":
            traversal_alerts.append(f"decompression_bomb:{label}")
            return
        if derr == "size_limit":
            limited = True
        if unpacked is None:
            return
        try:
            with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as tf:
                seen_members = 0
                for m in tf:
                    seen_members += 1
                    if seen_members > MAX_ARCHIVE_MEMBERS:
                        limited = True
                        break
                    mname = m.name
                    member_names.append(mname)
                    if mname.startswith("/") or ".." in Path(mname).parts:
                        traversal_alerts.append(mname)
                        continue
                    if not m.isfile() or m.size <= 0 or m.size > MAX_EXTRACTED_MEMBER_BYTES:
                        continue
                    if total_read + m.size > MAX_EXTRACTED_TOTAL_BYTES:
                        limited = True
                        continue
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    blob = fobj.read(min(m.size, MAX_EXTRACTED_MEMBER_BYTES))
                    total_read += len(blob)
                    base = mname.rsplit("/", 1)[-1]
                    if capture_scripts and base in ("preinst", "postinst", "prerm", "postrm", "config"):
                        maintainer_scripts.append({"name": base, "size": len(blob), "text": blob[:16384].decode("utf-8", errors="replace")})
                    elif blob.startswith(b"\x7fELF") and len(extracted_binaries) < 4:
                        extracted_binaries.append({"member": mname, "report": _inspect_elf_deep(blob, base, atlas)})
        except (tarfile.TarError, OSError, EOFError, zlib.error):
            pass

    if data.startswith(b"!<arch>\n"):
        kind = "deb_package"
        ar_members = _parse_deb_ar(data)
        for name, blob in ar_members.items():
            if name.startswith("control.tar"):
                _scan_tar_stream(blob, capture_scripts=True, label=name)
            elif name.startswith("data.tar"):
                _scan_tar_stream(blob, capture_scripts=False, label=name)
    elif data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        kind = "zip_archive" if not filename.endswith(".whl") else "python_wheel"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_MEMBERS:
                    limited = True
                for info in infos[:MAX_ARCHIVE_MEMBERS]:
                    member_names.append(info.filename)
                    if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                        traversal_alerts.append(info.filename)
                        continue
                    if info.compress_size > 0 and (info.file_size / max(info.compress_size, 512)) > MAX_DECOMP_RATIO and info.file_size > MIN_RATIO_CHECK_BYTES:
                        traversal_alerts.append(f"decompression_bomb:{info.filename}")
                        continue
                    if info.file_size <= 0 or info.file_size > MAX_EXTRACTED_MEMBER_BYTES:
                        continue
                    if total_read + info.file_size > MAX_EXTRACTED_TOTAL_BYTES:
                        limited = True
                        continue
                    read_cap = min(MAX_EXTRACTED_MEMBER_BYTES, MAX_EXTRACTED_TOTAL_BYTES - total_read)
                    with zf.open(info) as zmember:
                        blob = zmember.read(read_cap + 1)
                    if len(blob) > MIN_RATIO_CHECK_BYTES and info.compress_size > 0 and (len(blob) / max(info.compress_size, 512)) > MAX_DECOMP_RATIO:
                        traversal_alerts.append(f"decompression_bomb:{info.filename}")
                        continue
                    if len(blob) > read_cap:
                        limited = True
                        continue
                    total_read += len(blob)
                    if blob.startswith(b"\x7fELF") and len(extracted_binaries) < 4:
                        extracted_binaries.append({"member": info.filename, "report": _inspect_elf_deep(blob, Path(info.filename).name, atlas)})
        except (zipfile.BadZipFile, OSError, zlib.error, RuntimeError, NotImplementedError, EOFError, lzma.LZMAError):
            pass
    else:
        kind = "tar_archive"
        _scan_tar_stream(data, capture_scripts=False, label=filename)

    # Summarize any Debian maintainer scripts via HearthShell Pillar C
    script_reports: list[dict[str, Any]] = []
    max_level = 0
    if traversal_alerts:
        max_level = 4
    for ms in maintainer_scripts:
        try:
            import hearthshell_translate as hs_translate
            pc = hs_translate.analyze_pillar_c(ms["text"].encode("utf-8", errors="replace"))
            tnum = int(pc.get("tier_num", 0))
            max_level = max(max_level, tnum)
            script_reports.append({
                "script": ms["name"],
                "tier": pc.get("tier", "T0"),
                "headline": pc.get("headline", ""),
                "steps": pc.get("plain_english_steps", [])[:5],
            })
        except Exception:
            pass
    for eb in extracted_binaries:
        max_level = max(max_level, int(eb["report"].get("payload_level", 0)))

    sentences = [
        f"Inspected `{kind}` `{_safe(filename, 64)}` ({len(data):,} bytes, {len(member_names)} entries, {len(extracted_binaries)} ELF binaries found)."
    ]
    if traversal_alerts:
        sentences.append(f"ALERT: Archive contains dangerous path-traversal or bomb entries: {', '.join(_safe(x, 64) for x in traversal_alerts[:3])}.")
    for sr in script_reports:
        sentences.append(f"Package maintainer script `{_safe(sr['script'], 32)}` rated `{sr['tier']}`: {sr['headline']}")
    for eb in extracted_binaries[:2]:
        sentences.append(f"Embedded binary `{_safe(eb['member'], 64)}`: " + " ".join(eb["report"].get("plain_english", [])[:2]))

    norm_kind = "deb" if "deb" in kind else ("zip" if "zip" in kind else ("tar" if "tar" in kind else kind))
    return {
        "is_elf": False,
        "kind": norm_kind,
        "format": kind,
        "size_bytes": len(data),
        "sha256": sha,
        "member_count": len(member_names),
        "traversal_alerts": traversal_alerts,
        "maintainer_scripts": script_reports,
        "extracted_binaries": extracted_binaries,
        "limited": limited,
        "payload_level": max_level,
        "payload_code": f"B{max_level}",
        "summary": " ".join(sentences[:3]),
        "plain_english": sentences,
    }


def explain_binary_bytes(
    data: bytes,
    filename: str = "artifact.bin",
    *,
    atlas: hs_atlas.HearthShellAtlas | None = None,
) -> dict[str, Any]:
    """Deep zero-execution static explainer for ELF, archives, packages, and bytecode."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Expected bytes")
    raw = bytes(data[:MAX_BINARY_BYTES])
    atl = atlas if atlas is not None else hs_atlas.get_atlas()

    if raw[:4] == b"\x7fELF":
        return _inspect_elf_deep(raw, filename, atl)
    if (
        raw.startswith(b"!<arch>\n")
        or raw[:4] in (b"PK\x03\x04", b"PK\x05\x06")
        or raw[:2] == b"\x1f\x8b"
        or raw[:3] == b"BZh"
        or raw[:6] == b"\xfd7zXZ\x00"
        or (len(raw) >= 265 and raw[257:262] == b"ustar")
    ):
        return _inspect_archive_or_package(raw, filename, atl)

    # Bytecode / WASM / PYC / JVM / Lua fallback via HearthProbe Stage 3
    hp_res = hp_bin.analyze_binary_and_bytecode(Path(filename), raw)
    sigs = _normalize_hp_signals(hp_res.get("signals", []))
    lvl = 4 if any(float(s.get("severity", 0.0)) >= 7.0 for s in sigs) else (3 if sigs else 0)
    summary = (
        f"Static binary/bytecode scan of `{_safe(filename, 64)}` ({len(raw):,} bytes) flagged: "
        + ", ".join(f"`{_safe(str(s.get('code', '')), 48)}`" for s in sigs[:4])
        + "."
        if sigs
        else f"Static inspection of `{_safe(filename, 64)}` ({len(raw):,} bytes) found no executable ELF/bytecode threat indicators."
    )
    return {
        "is_elf": False,
        "kind": "other_binary",
        "format": "other_binary",
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "hearthprobe_signals": sigs[:16],
        "payload_level": lvl,
        "payload_code": f"B{lvl}",
        "summary": summary,
        "plain_english": [summary],
    }

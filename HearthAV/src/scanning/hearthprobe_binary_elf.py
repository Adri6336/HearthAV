# SPDX-License-Identifier: GPL-2.0-only
"""Stage 3 ELF & eBPF structural, dynamic-linker, packer, syscall, and runtime analyzer."""

from __future__ import annotations

import base64
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hearthprobe_binary_cpu import (
    _cstr,
    _detect_rc4_ksa_sbox,
    _entropy_and_chi2,
    _extract_ascii_runs,
    _extract_pyinstaller_mei,
    _find_localized_packed_4k_blocks,
    _recover_xor_rodata,
    max_window_entropy,
    slice_arm64_syscalls,
    slice_ia32_syscalls,
    slice_x64_syscalls,
    slice_x64_trampoline_and_tables,
)
from hearthprobe_binary_defs import (
    has_valid_gopclntab,
    rescue_ebpf_tail_iocs,
    DT_AUDIT,
    DT_AUXILIARY,
    DT_DEPAUDIT,
    DT_FILTER,
    DT_FINI_ARRAY,
    DT_FINI_ARRAYSZ,
    DT_INIT_ARRAY,
    DT_INIT_ARRAYSZ,
    DT_NEEDED,
    DT_NULL,
    DT_PREINIT_ARRAY,
    DT_PREINIT_ARRAYSZ,
    DT_RPATH,
    DT_RUNPATH,
    DT_SONAME,
    DT_STRSZ,
    DT_STRTAB,
    EM_386,
    EM_AARCH64,
    EM_BPF,
    EM_RISCV,
    EM_X86_64,
    MAX_BYTECODE_SCAN_BYTES,
    MAX_CUSTOM_SEC_BYTES,
    MAX_DYN_ENTRIES,
    MAX_DYNSYM_SCAN,
    MAX_ENTROPY_SCAN_BYTES,
    MAX_EXEC_SCAN_BYTES,
    MAX_INIT_ARRAY_PTRS,
    MAX_OVERLAY_SAMPLE_BYTES,
    MAX_PHNUM,
    MAX_RODATA_XOR_BYTES,
    MAX_SHNUM,
    MAX_SYSCALL_SITES,
    MIN_OVERLAY_BYTES,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    RISCV_BACK_INSNS,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_NOBITS,
    _ARM64_SYSCALL_NAMES,
    _B64_CANDIDATE_RE,
    _CRED_MARKERS_LOWER,
    _EBPF_DANGEROUS_HELPERS,
    _IA32_SYSCALL_NAMES,
    _IMDS_MARKERS_LOWER,
    _MASQ_DOC_EXTS,
    _RISCV_SYSCALL_NAMES,
    _STD_ELF_SEC_PREFIXES,
    _STD_ELF_SECTIONS,
    _STD_INIT_ARRAY_PREFIXES,
    _STD_INIT_ARRAY_SECTIONS,
    _TRUSTED_INTERP_PREFIXES,
    _X64_SYSCALL_NAMES,
)
from hearthprobe_container_common import _is_verified_elf_trailer

# ---------------------------------------------------------------------------
# ELF & eBPF Structural Analyzer
# ---------------------------------------------------------------------------
# Linux-host ELF e_machine IDs for W^X / exec-stack rules (keeps all Metasploit
# Linux payload templates covered while exempting non-Linux DSP/MCU firmware).
_LINUX_HOST_EM: frozenset[int] = frozenset({3, 8, 20, 21, 22, 40, 62, 183, 243, 258})
_COM32R_DANGER_IA32_SYSCALLS: frozenset[int] = frozenset({11, 26, 102, 125, 348, 356, 358})
_COM32R_RODATA_CRIBS: tuple[bytes, ...] = (
    b"memfd_create", b"execveat", b"/proc/self/fd/", b".ssh/id_", b".aws/credentials",
    b"curl_easy_perform", b"169.254.169.254", b"LD_PRELOAD", b"process_vm_writev",
    b"/dev/tcp/", b"metadata.google.internal",
)


_COM32R_DANGER_X64_SYSCALLS: frozenset[int] = frozenset({
    59, 101, 41, 42, 10, 311, 319, 322,
})


def _is_verified_com32r_exempt(ctx: _ElfContext, *, packed: bool = False) -> bool:
    """True only for benign SYSLINUX COM32R modules (efi32/bios EM_386 or efi64 EM_X86_64, anti-spoofing verified)."""
    is_com32_32 = ctx.e_machine == EM_386 and not ctx.wide
    is_com32_64 = ctx.e_machine == EM_X86_64 and ctx.wide
    if not (is_com32_32 or is_com32_64) or packed or ctx.e_type != 3 or ctx.has_interp:
        return False
    has_c32_needed = any(
        n.lower().endswith(".c32") and "/" not in n and ".." not in n
        for n in ctx.dt_needed
    )
    # Real SYSLINUX COM32R modules (e.g. cat.c32, chain.c32, menu.c32) frequently have NO DT_NEEDED;
    # their structural ABI is ELF32 EM_386 ET_DYN with PT_LOAD(PF_RWX @ vaddr=0), PT_DYNAMIC(PF_W),
    # and __ctors_start/__ctors_end/__dtors_start/__dtors_end (or __module_signature) in .dynstr.
    has_rwx_v0 = any(
        seg["vaddr"] == 0 and (seg["flags"] & (PF_W | PF_X)) == (PF_W | PF_X)
        for seg in ctx.pt_loads
    )
    has_ctors_abi = False
    if has_rwx_v0 and ".dynstr" in ctx.sections:
        _st, _sf, ds_off, ds_sz = ctx.sections[".dynstr"]
        if ds_off < len(ctx.data) and ds_sz > 0:
            ds = ctx.data[ds_off : min(len(ctx.data), ds_off + min(ds_sz, 65536))]
            has_ctors_abi = (
                (b"__ctors_start\x00" in ds and b"__dtors_start\x00" in ds)
                or b"__module_signature\x00" in ds
            )
    elif has_rwx_v0 and ctx.dyn_sz > 0:
        sample_dyn = ctx.data[: min(len(ctx.data), 65536)]
        has_ctors_abi = (
            (b"__ctors_start\x00" in sample_dyn and b"__dtors_start\x00" in sample_dyn)
            or b"__module_signature\x00" in sample_dyn
        )
    if not (has_c32_needed or has_ctors_abi):
        return False
    chunks = ctx.exec_chunks
    if not chunks and ctx.pt_loads:
        chunks = [
            ctx.data[seg["offset"] : min(len(ctx.data), seg["offset"] + min(seg["filesz"], MAX_EXEC_SCAN_BYTES))]
            for seg in ctx.pt_loads
            if (seg["flags"] & PF_X) and seg["filesz"] > 0 and seg["offset"] < len(ctx.data)
        ]
    if chunks:
        if is_com32_64:
            sc_x64 = slice_x64_syscalls(chunks)
            if any(name in _COM32R_DANGER_X64_SYSCALLS for name in sc_x64):
                return False
        else:
            sc = slice_ia32_syscalls(chunks)
            if any(num in _COM32R_DANGER_IA32_SYSCALLS for num in sc):
                return False
    sample = ctx.data[: min(len(ctx.data), 1048576)]
    if any(crib in sample for crib in _COM32R_RODATA_CRIBS):
        return False
    return True


def _is_verified_qcom_mbn_firmware(ctx: _ElfContext) -> bool:
    """True only for Qualcomm MBN bare-metal firmware ELFs (ARM/ARM64/QDSP6, PT_NULL MI_PBT_* ABI)."""
    if (
        ctx.e_shnum != 0
        or ctx.data[7] not in (0, 3)
        or ctx.e_type != 2
        or ctx.e_machine not in (40, 183, 164)
        or ctx.has_interp
    ):
        return False
    has_phdr_seg = False
    has_hash_seg = False
    ph_count = min(ctx.e_phnum, MAX_PHNUM)
    for i in range(ph_count):
        off = ctx.e_phoff + i * ctx.e_phentsize
        if off + ctx.e_phentsize > len(ctx.data):
            break
        if ctx.wide:
            p_type, p_flags = struct.unpack_from(ctx.endian + "II", ctx.data, off)
        else:
            p_type = struct.unpack_from(ctx.endian + "I", ctx.data, off)[0]
            p_flags = struct.unpack_from(ctx.endian + "I", ctx.data, off + 24)[0]
        if p_type == 0:
            if p_flags == 0x07000000:
                has_phdr_seg = True
            elif (p_flags & 0x0FF00000) in (0x02200000, 0x02000000):
                has_hash_seg = True
    if not (has_phdr_seg and has_hash_seg):
        return False
    sample = ctx.data[: min(len(ctx.data), 1048576)]
    return not any(crib in sample for crib in _COM32R_RODATA_CRIBS)


_BENIGN_RPATH_DOT_SEGS: frozenset[str] = frozenset({
    ".local",
    ".venv",
    ".pyenv",
    ".conda",
    ".cargo",
    ".rustup",
    ".steam",
    ".nix-profile",
})


def _is_suspicious_rpath_entry(entry: str) -> bool:
    p = entry.strip()
    if not p:
        return False
    low = p.lower()
    if low in (".", "./", "..", "../", "$origin/.", "$origin/..", "${origin}/.", "${origin}/.."):
        return True
    if low.startswith(("/tmp", "/var/tmp", "/dev/shm", "/run/shm", "./", "../")):
        return True
    # Check for hidden dot-directories (e.g. "/.hidden_lib"), without false-positiving
    # on standard parent-directory traversals or standard user-env dot-dirs.
    segs = [s for s in low.split("/") if s]
    has_hidden_dir = False
    for idx, seg in enumerate(segs):
        if seg.startswith(".") and seg not in (".", ".."):
            if seg in _BENIGN_RPATH_DOT_SEGS:
                continue
            if seg == ".var" and idx + 1 < len(segs) and segs[idx + 1] == "app":
                continue
            has_hidden_dir = True
            break
    if has_hidden_dir and not low.startswith(("/usr/", "/lib/", "/lib64/")):
        return True
    return False


def _is_nonstandard_section(name: str) -> bool:
    if name in _STD_ELF_SECTIONS:
        return False
    for pfx in _STD_ELF_SEC_PREFIXES:
        if name.startswith(pfx):
            return False
    return True


def _analyze_ebpf(
    data: bytes,
    endian: str,
    sections: dict[str, tuple[int, int, int, int]],
    signals: list[tuple[str, float, str, str]],
    recovered_views: list[tuple[str, bytes]],
    features: dict[str, Any],
) -> None:
    """Analyze EM_BPF (e_machine == 247) eBPF relocatable ELF objects."""
    scan_buf = data[:MAX_BYTECODE_SCAN_BYTES]
    runs, _ebpf_capped = rescue_ebpf_tail_iocs(scan_buf, _extract_ascii_runs(scan_buf, min_len=3, max_runs=1024))
    if _ebpf_capped:
        features.setdefault("coverage_gaps", []).append("elf:strings_capped")
    sec_names = list(sections.keys())
    combined_strings = "\n".join(
        sec_names + [r.decode("latin1", errors="replace") for r in runs]
    )
    low = combined_strings.lower()

    if combined_strings:
        recovered_views.append(("ebpf_strings", combined_strings.encode("utf-8", errors="replace")))

    hook_tokens = (
        "kprobe/",
        "kretprobe/",
        "fentry/",
        "fexit/",
        "tracepoint/",
        "tp/",
        "raw_tp/",
        "lsm/",
        "xdp",
    )
    tamper_tokens = (
        "bpf_probe_write_user",
        "bpf_override_return",
        "bpf_send_signal",
        "getdents",
        "hide_pid",
        "sys_kill",
    )

    matched_hooks = [t for t in hook_tokens if t in low]
    matched_tamper = [t for t in tamper_tokens if t in low]

    # Walk 8-byte eBPF instructions in executable sections for BPF_CALL (0x85) helper IDs
    helper_hits: list[str] = []
    exec_slices: list[bytes] = []
    for _name, (sh_type, sh_flags, sh_off, sh_sz) in sections.items():
        if (sh_flags & SHF_EXECINSTR) and sh_type != SHT_NOBITS and sh_sz >= 8:
            end = min(len(data), sh_off + min(sh_sz, 262144))
            if sh_off < end:
                exec_slices.append(data[sh_off:end])
    for sl in exec_slices:
        n_insns = (len(sl) // 8) * 8
        for off in range(0, n_insns, 8):
            opcode = sl[off]
            regs = sl[off + 1]
            soff = struct.unpack_from(endian + "h", sl, off + 2)[0]
            if opcode == 0x85 and regs == 0 and soff == 0:
                imm = struct.unpack_from(endian + "i", sl, off + 4)[0]
                if imm in _EBPF_DANGEROUS_HELPERS:
                    hname = _EBPF_DANGEROUS_HELPERS[imm]
                    if hname not in helper_hits:
                        helper_hits.append(hname)

    features["ebpf_hooks"] = matched_hooks
    features["ebpf_tamper_markers"] = matched_tamper
    features["ebpf_helper_calls"] = helper_hits

    if (matched_hooks and (matched_tamper or helper_hits)) or (
        "bpf_probe_write_user" in helper_hits or "bpf_override_return" in helper_hits
    ):
        detail = (
            f"eBPF offensive hook/tamper combination: hooks={matched_hooks}, "
            f"tamper={matched_tamper}, helpers={helper_hits}"
        )
        signals.append(("ebpf.offensive_implant", 9.0, "T1014", detail))


@dataclass
class _ElfContext:
    """Mutable working state shared across bounded ELF analysis phases."""

    path: Path
    data: bytes
    wide: bool
    endian: str
    hdr_size: int
    e_type: int
    e_machine: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int
    exp_phent: int
    exp_shent: int
    signals: list[tuple[str, float, str, str]] = field(default_factory=list)
    recovered_views: list[tuple[str, bytes]] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)

    pt_loads: list[dict[str, int]] = field(default_factory=list)
    dyn_off: int = 0
    dyn_sz: int = 0
    has_interp: bool = False
    interp_str: str = ""
    has_rwx: bool = False
    has_exec_stack: bool = False
    has_relro: bool = False
    has_build_id: bool = False
    has_inmem_dyn_import: bool = False
    raw_syscalls: set[int] = field(default_factory=set)
    max_phdr_end: int = 0
    parsed_phnum: int = 0

    sections: dict[str, tuple[int, int, int, int]] = field(default_factory=dict)
    section_list: list[tuple[str, int, int, int, int, int]] = field(default_factory=list)
    section_entsizes: dict[str, int] = field(default_factory=dict)
    max_shdr_end: int = 0
    parsed_shnum: int = 0
    has_symtab: bool = False
    import_count: int = 0
    export_count: int = 0

    dt_needed: list[str] = field(default_factory=list)
    dt_rpaths: list[str] = field(default_factory=list)
    bad_rpaths: list[str] = field(default_factory=list)
    dt_audits: list[str] = field(default_factory=list)
    dt_auxiliaries: list[str] = field(default_factory=list)
    has_soname: bool = False
    anomalous_interp: bool = False
    init_array_entries: int = 0
    anomalous_init_ptrs: list[str] = field(default_factory=list)
    anomalous_fini_ptrs: list[str] = field(default_factory=list)

    custom_sections: list[str] = field(default_factory=list)
    elf_end: int = 0
    overlay_len: int = 0
    overlay_entropy: float = 0.0
    overlay_chi2: float = 999999.0

    exec_chunks: list[bytes] = field(default_factory=list)
    exec_segs: list[tuple[int, bytes]] = field(default_factory=list)
    exec_entropy: float = 0.0
    max_blk_ent: float = 0.0
    is_std_versioned_so: bool = False
    xor_hit: bool = False

    def vaddr_to_offset(self, va: int) -> int | None:
        n = len(self.data)
        for seg in self.pt_loads:
            v0 = seg["vaddr"]
            fsz = seg["filesz"]
            if v0 <= va < v0 + fsz:
                off = seg["offset"] + (va - v0)
                if 0 <= off < n:
                    return off
        return None


def _parse_elf_program_headers(ctx: _ElfContext) -> None:
    """Phase 1: Parse bounded ELF program headers (PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK)."""
    data = ctx.data
    ctx.max_phdr_end = ctx.hdr_size
    if (
        ctx.e_phnum > 0
        and ctx.exp_phent <= ctx.e_phentsize <= 256
        and 0 < ctx.e_phoff < len(data)
    ):
        max_fit = (len(data) - ctx.e_phoff) // ctx.e_phentsize
        if ctx.e_phnum > max_fit:
            ctx.features["parse_warnings"].append("phdr_oob")
            ctx.limits.append("elf:malformed_header")
        ph_count = min(ctx.e_phnum, MAX_PHNUM, max_fit)
        if ph_count > 0:
            ctx.max_phdr_end = max(ctx.max_phdr_end, ctx.e_phoff + ph_count * ctx.e_phentsize)
        for i in range(ph_count):
            off = ctx.e_phoff + i * ctx.e_phentsize
            if ctx.wide:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                    struct.unpack_from(ctx.endian + "IIQQQQQQ", data, off)
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                    struct.unpack_from(ctx.endian + "IIIIIIII", data, off)
                )
            ctx.parsed_phnum += 1
            if p_filesz > 0 and p_offset <= len(data) and p_offset + p_filesz <= len(data):
                ctx.max_phdr_end = max(ctx.max_phdr_end, p_offset + p_filesz)
            if p_type == PT_LOAD:
                is_rwx = (p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
                if is_rwx:
                    ctx.has_rwx = True
                ctx.pt_loads.append(
                    {
                        "flags": p_flags,
                        "offset": p_offset,
                        "vaddr": p_vaddr,
                        "filesz": p_filesz,
                        "memsz": p_memsz,
                        "is_exec": int(bool(p_flags & PF_X)),
                        "is_rwx": int(is_rwx),
                    }
                )
            elif p_type == PT_DYNAMIC:
                ctx.dyn_off, ctx.dyn_sz = p_offset, p_filesz
            elif p_type == PT_INTERP:
                ctx.has_interp = True
                if p_offset < len(data) and p_filesz > 0:
                    ctx.interp_str = _cstr(data, p_offset, min(p_filesz, 256))
            elif p_type == PT_GNU_STACK and (p_flags & PF_X):
                ctx.has_exec_stack = True
            elif p_type == PT_GNU_RELRO:
                ctx.has_relro = True
    elif ctx.e_phnum > 0:
        ctx.features["parse_warnings"].append("phdr_invalid_bounds")
        ctx.limits.append("elf:malformed_header")


def _parse_elf_section_headers(ctx: _ElfContext) -> None:
    """Phase 2: Parse bounded ELF section headers and string table."""
    data = ctx.data
    ctx.max_shdr_end = ctx.hdr_size
    shstr_bytes = b""

    if (
        ctx.e_shnum > 0
        and ctx.exp_shent <= ctx.e_shentsize <= 256
        and 0 < ctx.e_shoff < len(data)
    ):
        max_fit = (len(data) - ctx.e_shoff) // ctx.e_shentsize
        if ctx.e_shnum > max_fit:
            ctx.features["parse_warnings"].append("shdr_oob")
            ctx.limits.append("elf:malformed_header")
        sh_count = min(ctx.e_shnum, MAX_SHNUM, max_fit)
        if sh_count > 0:
            ctx.max_shdr_end = max(ctx.max_shdr_end, ctx.e_shoff + sh_count * ctx.e_shentsize)
        if ctx.e_shstrndx < sh_count:
            s_off = ctx.e_shoff + ctx.e_shstrndx * ctx.e_shentsize
            if ctx.wide:
                str_off, str_sz = struct.unpack_from(ctx.endian + "QQ", data, s_off + 24)
            else:
                str_off, str_sz = struct.unpack_from(ctx.endian + "II", data, s_off + 16)
            if str_off < len(data) and str_sz > 0:
                shstr_bytes = data[str_off : min(len(data), str_off + min(str_sz, 262144))]

        for i in range(sh_count):
            soff = ctx.e_shoff + i * ctx.e_shentsize
            if ctx.wide:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    ctx.endian + "IIQQQQ", data, soff
                )
                sh_entsize = struct.unpack_from(ctx.endian + "Q", data, soff + 56)[0]
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    ctx.endian + "IIIIII", data, soff
                )
                sh_entsize = struct.unpack_from(ctx.endian + "I", data, soff + 36)[0]
            ctx.parsed_shnum += 1
            if (
                sh_type != SHT_NOBITS
                and sh_size > 0
                and sh_offset <= len(data)
                and sh_offset + sh_size <= len(data)
            ):
                ctx.max_shdr_end = max(ctx.max_shdr_end, sh_offset + sh_size)
            sec_name = _cstr(shstr_bytes, sh_name, 128) if shstr_bytes else ""
            if sec_name and (sec_name not in ctx.sections or (ctx.sections[sec_name][3] == 0 and sh_size > 0)):
                ctx.sections[sec_name] = (sh_type, sh_flags, sh_offset, sh_size)
                ctx.section_entsizes[sec_name] = sh_entsize
            if sh_size > 0 and sh_type != 0:
                ctx.section_list.append((sec_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
    elif ctx.e_shnum > 0:
        ctx.features["parse_warnings"].append("shdr_invalid_bounds")
        ctx.limits.append("elf:malformed_header")


def _count_dynsym_imports_exports(ctx: _ElfContext) -> None:
    """Count dynamic imports/exports in .dynsym and record .symtab presence."""
    ctx.has_symtab = ".symtab" in ctx.sections
    if ".dynsym" not in ctx.sections:
        return
    data = ctx.data
    _, _, d_off, d_sz = ctx.sections[".dynsym"]
    min_entsz = 24 if ctx.wide else 16
    entsz = ctx.section_entsizes.get(".dynsym", min_entsz)
    if entsz >= min_entsz and d_off < len(data):
        n_syms = min(d_sz // entsz, MAX_DYNSYM_SCAN, (len(data) - d_off) // entsz)
        shndx_rel = 6 if ctx.wide else 14
        for i in range(1, n_syms):
            st_shndx = struct.unpack_from(ctx.endian + "H", data, d_off + i * entsz + shndx_rel)[0]
            if st_shndx == 0:
                ctx.import_count += 1
            else:
                ctx.export_count += 1


def _parse_elf_dynamic_table(
    ctx: _ElfContext,
) -> tuple[bytes, tuple[int, int, int, int, int, int]]:
    """Phase 3a: Parse PT_DYNAMIC / .dynamic entries and resolve DT_STRTAB strings."""
    data = ctx.data
    if ctx.dyn_sz == 0 and ".dynamic" in ctx.sections:
        _, _, ctx.dyn_off, ctx.dyn_sz = ctx.sections[".dynamic"]

    dynstr_slice = b""
    init_array_va = init_array_sz = 0
    fini_array_va = fini_array_sz = 0
    preinit_array_va = preinit_array_sz = 0

    if ctx.dyn_sz > 0 and 0 < ctx.dyn_off < len(data):
        dent = 16 if ctx.wide else 8
        dfmt = ctx.endian + ("qQ" if ctx.wide else "iI")
        max_ents = min(ctx.dyn_sz // dent, MAX_DYN_ENTRIES, (len(data) - ctx.dyn_off) // dent)
        strtab_va = 0
        strtab_sz = 0
        needed_offs: list[int] = []
        rpath_offs: list[int] = []
        audit_offs: list[int] = []
        aux_offs: list[int] = []
        for i in range(max_ents):
            tag, val = struct.unpack_from(dfmt, data, ctx.dyn_off + i * dent)
            if tag == DT_NULL:
                break
            if tag == DT_STRTAB:
                strtab_va = val
            elif tag == DT_STRSZ:
                strtab_sz = val
            elif tag == DT_SONAME:
                ctx.has_soname = True
            elif tag == DT_NEEDED:
                needed_offs.append(val)
            elif tag in (DT_RPATH, DT_RUNPATH):
                rpath_offs.append(val)
            elif tag in (DT_AUDIT, DT_DEPAUDIT):
                audit_offs.append(val)
            elif tag in (DT_AUXILIARY, DT_FILTER):
                aux_offs.append(val)
            elif tag == DT_INIT_ARRAY:
                init_array_va = val
            elif tag == DT_INIT_ARRAYSZ:
                init_array_sz = val
            elif tag == DT_FINI_ARRAY:
                fini_array_va = val
            elif tag == DT_FINI_ARRAYSZ:
                fini_array_sz = val
            elif tag == DT_PREINIT_ARRAY:
                preinit_array_va = val
            elif tag == DT_PREINIT_ARRAYSZ:
                preinit_array_sz = val

        strtab_off = ctx.vaddr_to_offset(strtab_va) if strtab_va else None
        if strtab_off is None and ".dynstr" in ctx.sections:
            _, _, ds_off, ds_sz = ctx.sections[".dynstr"]
            if ds_off < len(data):
                strtab_off = ds_off
                if not strtab_sz:
                    strtab_sz = ds_sz

        if strtab_off is not None and strtab_off < len(data):
            cap = min(strtab_sz if strtab_sz > 0 else 65536, 262144, len(data) - strtab_off)
            dynstr_slice = data[strtab_off : strtab_off + cap]
            for no in needed_offs[:128]:
                s = _cstr(dynstr_slice, no, 256)
                if s:
                    ctx.dt_needed.append(s)
            for ro in rpath_offs[:32]:
                s = _cstr(dynstr_slice, ro, 512)
                if s:
                    ctx.dt_rpaths.append(s)
            for ao in audit_offs[:16]:
                s = _cstr(dynstr_slice, ao, 512)
                ctx.dt_audits.append(s or f"str_off:{ao:#x}")
            for xo in aux_offs[:16]:
                s = _cstr(dynstr_slice, xo, 512)
                ctx.dt_auxiliaries.append(s or f"str_off:{xo:#x}")
        else:
            for ao in audit_offs[:16]:
                ctx.dt_audits.append(f"str_off:{ao:#x}")
            for xo in aux_offs[:16]:
                ctx.dt_auxiliaries.append(f"str_off:{xo:#x}")

    return dynstr_slice, (
        init_array_va,
        init_array_sz,
        fini_array_va,
        fini_array_sz,
        preinit_array_va,
        preinit_array_sz,
    )


def _emit_exec_stack_rwx_signal(ctx: _ElfContext) -> None:
    """Emit elf.exec_stack_rwx for non-exempt Linux-host PT_GNU_STACK (PF_X) binaries."""
    if not (ctx.has_exec_stack and ctx.e_machine in _LINUX_HOST_EM and not _is_verified_com32r_exempt(ctx)):
        return
    sev = (
        8.0
        if (
            ctx.dt_audits
            or ctx.dt_auxiliaries
            or ctx.anomalous_fini_ptrs
            or ctx.anomalous_init_ptrs
            or not ctx.has_symtab
        )
        else 6.5
    )
    ctx.signals.append(
        (
            "elf.exec_stack_rwx",
            sev,
            "T1027.002",
            f"ELF requests executable stack via PT_GNU_STACK (PF_X) (stripped={not ctx.has_symtab})",
        )
    )


def _check_elf_dynamic_hooks(
    ctx: _ElfContext,
    dynstr_slice: bytes,
    array_specs: tuple[int, int, int, int, int, int],
) -> None:
    """Phase 3b: Validate RPATH, PT_INTERP, init/fini arrays, DT_AUDIT hooks, and PT_GNU_STACK."""
    data = ctx.data
    init_array_va, init_array_sz, fini_array_va, fini_array_sz, preinit_array_va, preinit_array_sz = array_specs

    for rp in ctx.dt_rpaths:
        for part in rp.split(":"):
            if _is_suspicious_rpath_entry(part):
                ctx.bad_rpaths.append(part)
    if ctx.bad_rpaths:
        has_dl = b"dlsym" in dynstr_slice or b"dlopen" in dynstr_slice
        sev = 8.0 if has_dl else 7.0
        ctx.signals.append(
            (
                "elf.suspicious_rpath",
                sev,
                "T1574.006",
                f"Suspicious ELF RPATH/RUNPATH={ctx.bad_rpaths} (dynamic_dl={has_dl})",
            )
        )

    if ctx.has_interp and ctx.interp_str:
        is_trusted_interp = (
            ctx.interp_str.startswith(_TRUSTED_INTERP_PREFIXES)
            and ".." not in ctx.interp_str
            and "\n" not in ctx.interp_str
            and "\r" not in ctx.interp_str
        )
        if not is_trusted_interp:
            ctx.anomalous_interp = True
            low_i = ctx.interp_str.lower()
            high_risk_interp = (
                low_i.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "./", "../"))
                or not low_i.startswith("/")
                or "/." in low_i
            )
            sev = 8.5 if high_risk_interp else 7.5
            ctx.signals.append(
                (
                    "elf.anomalous_pt_interp",
                    sev,
                    "T1574.006",
                    f"Anomalous ELF PT_INTERP dynamic loader path: '{ctx.interp_str}'",
                )
            )

    ptr_size = 8 if ctx.wide else 4
    ptr_fmt = ctx.endian + ("Q" if ctx.wide else "I")
    sentinel_hi = 0xFFFFFFFFFFFFFFFF if ctx.wide else 0xFFFFFFFF

    init_sources: list[tuple[str, int, int, bool]] = []
    for dt_tag, sec_name, va, sz, is_fini in (
        ("DT_INIT_ARRAY", ".init_array", init_array_va, init_array_sz, False),
        ("DT_PREINIT_ARRAY", ".preinit_array", preinit_array_va, preinit_array_sz, False),
        ("DT_FINI_ARRAY", ".fini_array", fini_array_va, fini_array_sz, True),
    ):
        arr_off = ctx.vaddr_to_offset(va) if va and sz else None
        if arr_off is not None and sz >= ptr_size:
            init_sources.append((dt_tag, arr_off, sz, is_fini))
        elif sec_name in ctx.sections:
            s_type, _, s_off, s_sz = ctx.sections[sec_name]
            if s_type != SHT_NOBITS and s_off < len(data) and s_sz >= ptr_size:
                init_sources.append((sec_name, s_off, s_sz, is_fini))

    for src_tag, arr_off, arr_sz, is_fini in init_sources:
        target_list = ctx.anomalous_fini_ptrs if is_fini else ctx.anomalous_init_ptrs
        max_ptrs = min(arr_sz // ptr_size, MAX_INIT_ARRAY_PTRS, (len(data) - arr_off) // ptr_size)
        for idx_p in range(max_ptrs):
            ptr = struct.unpack_from(ptr_fmt, data, arr_off + idx_p * ptr_size)[0]
            if ptr == 0 or ptr == sentinel_hi:
                continue
            ctx.init_array_entries += 1

            if ctx.pt_loads:
                seg_found = None
                for seg in ctx.pt_loads:
                    if seg["vaddr"] <= ptr < seg["vaddr"] + seg["memsz"]:
                        seg_found = seg
                        break
                if seg_found is None:
                    target_list.append(f"{src_tag}:{ptr:#x}->unmapped_segment")
                    continue
                if (seg_found["flags"] & PF_W) or not (seg_found["flags"] & PF_X):
                    target_list.append(
                        f"{src_tag}:{ptr:#x}->segment_flags({seg_found['flags']:#x})"
                    )
                    continue

            if ctx.section_list:
                sec_hit = None
                for s_name, _s_type, s_flags, s_addr, _s_off, s_sz in ctx.section_list:
                    if s_addr > 0 and s_addr <= ptr < s_addr + s_sz:
                        sec_hit = (s_name, s_flags)
                        break
                if sec_hit is None:
                    target_list.append(f"{src_tag}:{ptr:#x}->outside_sections")
                else:
                    s_name, s_flags = sec_hit
                    is_std_exec = (
                        s_name in _STD_INIT_ARRAY_SECTIONS
                        or s_name.startswith(_STD_INIT_ARRAY_PREFIXES)
                    )
                    if (s_flags & SHF_WRITE) or not (s_flags & SHF_EXECINSTR) or not is_std_exec:
                        target_list.append(
                            f"{src_tag}:{ptr:#x}->{s_name or '<unnamed>'}(flags={s_flags:#x})"
                        )

    if ctx.anomalous_init_ptrs:
        ctx.signals.append(
            (
                "elf.anomalous_init_array",
                8.0,
                "T1574.006",
                f"Anomalous ELF constructor pointer(s) in init_array: {ctx.anomalous_init_ptrs[:8]}",
            )
        )
    if ctx.anomalous_fini_ptrs:
        ctx.signals.append(
            (
                "elf.anomalous_fini_array",
                8.0,
                "T1574.006",
                f"Anomalous ELF destructor pointer(s) in fini_array targeting non-exec/writable memory: {ctx.anomalous_fini_ptrs[:8]}",
            )
        )

    if ctx.dt_audits:
        ctx.signals.append(
            (
                "elf.dt_audit_hook",
                8.5,
                "T1574.006",
                f"ELF declares DT_AUDIT dynamic linker hook(s): {ctx.dt_audits[:4]}",
            )
        )
    elif ctx.dt_auxiliaries:
        susp_aux = [a for a in ctx.dt_auxiliaries if _is_suspicious_rpath_entry(a) or "/" in a]
        if susp_aux or ctx.has_exec_stack or ctx.anomalous_fini_ptrs or ctx.anomalous_init_ptrs:
            ctx.signals.append(
                (
                    "elf.dt_audit_hook",
                    8.0,
                    "T1574.006",
                    f"ELF declares suspicious DT_AUXILIARY/DT_FILTER dynamic hook(s): {ctx.dt_auxiliaries[:4]}",
                )
            )

    _emit_exec_stack_rwx_signal(ctx)


def _analyze_elf_sections_and_overlay(ctx: _ElfContext) -> None:
    """Phases 4-6: Extension masquerade, custom hidden sections, PyInstaller MEI, and high-entropy overlay."""
    data = ctx.data
    if ctx.path.suffix.lower() in _MASQ_DOC_EXTS:
        ctx.signals.append(
            (
                "elf.masqueraded_document_ext",
                6.5,
                "T1036.007",
                f"ELF executable masquerading with document/image extension '{ctx.path.suffix}'",
            )
        )

    for sec_name, (sh_type, _sh_flags, sh_off, sh_sz) in ctx.sections.items():
        if sh_type == SHT_NOBITS or sh_sz < 16 or sh_off >= len(data):
            continue
        if not _is_nonstandard_section(sec_name):
            continue
        ctx.custom_sections.append(sec_name)
        sec_bytes = data[sh_off : min(len(data), sh_off + min(sh_sz, MAX_CUSTOM_SEC_BYTES))]
        raw_runs = _extract_ascii_runs(sec_bytes, min_len=8, max_runs=128)
        if raw_runs:
            ctx.recovered_views.append((f"elf_section:{sec_name}", b"\n".join(raw_runs)))
        for m in _B64_CANDIDATE_RE.finditer(sec_bytes):
            cand = m.group(0)
            if len(cand) < 32 or len(cand) % 4 == 1:
                continue
            pad = (-len(cand)) % 4
            try:
                dec = base64.b64decode(cand + (b"=" * pad), validate=True)
            except Exception:
                continue
            if len(dec) < 16:
                continue
            printable = sum(1 for b in dec if b in (9, 10, 13) or 32 <= b <= 126)
            if printable / len(dec) >= 0.85:
                ctx.recovered_views.append((f"elf_section_b64:{sec_name}", dec))
                low_dec = dec.lower()
                if any(
                    tok in low_dec
                    for tok in (
                        b"import ",
                        b"http://",
                        b"https://",
                        b".ssh/",
                        b".aws/",
                        b"urllib",
                        b"curl ",
                        b"/bin/sh",
                        b"eval(",
                        b"exec(",
                        b"socket",
                    )
                ):
                    ctx.signals.append(
                        (
                            "elf.hidden_section_encoded_payload",
                            7.5,
                            "T1027.009",
                            f"Base64-encoded script/IOC payload hidden in custom ELF section '{sec_name}' ({len(dec)} B)",
                        )
                    )
                break

    ctx.elf_end = max(ctx.max_phdr_end, ctx.max_shdr_end)
    ctx.overlay_len = max(0, len(data) - ctx.elf_end)
    _extract_pyinstaller_mei(data, ctx.elf_end, ctx.recovered_views, ctx.features)

    valid_structure = len(ctx.pt_loads) > 0 or ctx.parsed_shnum > 0
    if valid_structure and ctx.overlay_len >= MIN_OVERLAY_BYTES:
        ov_sample = data[ctx.elf_end : min(len(data), ctx.elf_end + MAX_OVERLAY_SAMPLE_BYTES)]
        is_benign_trailer = _is_verified_elf_trailer(data, ctx.elf_end)
        ctx.overlay_entropy, ctx.overlay_chi2 = _entropy_and_chi2(ov_sample)
        if not is_benign_trailer and ctx.overlay_entropy > 7.5 and ctx.overlay_chi2 < 650.0:
            ctx.signals.append(
                ("elf.high_entropy_overlay", 7.5, "T1027",
                 f"Trailing high-entropy ELF overlay ({ctx.overlay_len} B after elf_end={ctx.elf_end:#x}, H={ctx.overlay_entropy:.3f}, chi2={ctx.overlay_chi2:.1f})")
            )
            if ctx.features["parse_warnings"]:
                ctx.signals.append(
                    ("elf.corrupt_sht_with_overlay", 8.5, "T1027",
                     f"Corrupt/warning ELF section headers paired with high-entropy overlay ({ctx.overlay_len} B, H={ctx.overlay_entropy:.3f})")
                )


def _evaluate_rwx_and_wx_signals(ctx: _ElfContext, max_expansion_ratio: float) -> None:
    """Emit RWX PT_LOAD packed / W^X violation signals scoped to Linux-host ISAs."""
    if not (ctx.has_rwx and ctx.e_machine in _LINUX_HOST_EM and not _is_verified_qcom_mbn_firmware(ctx)):
        return
    is_packed = ctx.max_blk_ent > 7.3 or ctx.exec_entropy > 7.0 or max_expansion_ratio >= 4.0
    if _is_verified_com32r_exempt(ctx, packed=is_packed):
        return
    if is_packed:
        ctx.signals.append(
            (
                "elf.rwx_packed_morphology",
                9.0,
                "T1027.002",
                f"RWX PT_LOAD segment with packed/high-entropy morphology (max_4k_H={ctx.max_blk_ent:.3f}, exec_H={ctx.exec_entropy:.3f}, mem_ratio={max_expansion_ratio:.2f})",
            )
        )
    else:
        sev = 7.0 if not ctx.has_symtab else 5.5
        ctx.signals.append(
            (
                "elf.rwx_segment_wx_violation",
                sev,
                "T1027.002",
                f"ELF violates W^X with simultaneous PF_W|PF_X PT_LOAD segment (stripped={not ctx.has_symtab}, imports={ctx.import_count})",
            )
        )


def _analyze_elf_entropy_and_packers(ctx: _ElfContext) -> None:
    """Phase 7: Collect executable chunks and evaluate multi-scale entropy / packer morphology."""
    data = ctx.data
    all_load_chunks: list[bytes] = []
    max_expansion_ratio = 1.0
    exec_budget = MAX_EXEC_SCAN_BYTES

    for seg in ctx.pt_loads:
        off = seg["offset"]
        fsz = seg["filesz"]
        msz = seg["memsz"]
        if fsz > 0 and msz > fsz:
            max_expansion_ratio = max(max_expansion_ratio, msz / float(fsz))
        if fsz > 0 and off < len(data):
            end = min(len(data), off + fsz)
            if end > off:
                chunk = data[off:end]
                all_load_chunks.append(chunk[:131072])
                if seg["is_exec"] and exec_budget > 0:
                    take = chunk[:exec_budget]
                    ctx.exec_chunks.append(take)
                    ctx.exec_segs.append((seg["vaddr"], take))
                    exec_budget -= len(take)

    if not ctx.exec_chunks and ".text" in ctx.sections:
        _, _, t_off, t_sz = ctx.sections[".text"]
        if t_off < len(data) and t_sz > 0:
            t_va = 0
            for s_name, _st, _sf, s_addr, _so, _ss in ctx.section_list:
                if s_name == ".text":
                    t_va = s_addr
                    break
            t_slice = data[t_off : min(len(data), t_off + min(t_sz, MAX_EXEC_SCAN_BYTES))]
            ctx.exec_chunks.append(t_slice)
            ctx.exec_segs.append((t_va, t_slice))

    exec_sample = b"".join(c[:MAX_ENTROPY_SCAN_BYTES] for c in ctx.exec_chunks)[:MAX_ENTROPY_SCAN_BYTES]
    ctx.exec_entropy, exec_chi2 = _entropy_and_chi2(exec_sample) if exec_sample else (0.0, 999999.0)

    ctx.is_std_versioned_so = False
    is_import_starved = (
        len(ctx.dt_needed) <= 1
        and not ctx.has_symtab
        and ctx.import_count <= 10
        and ctx.export_count < 50
        and not ctx.is_std_versioned_so
    )
    exec_hi_4k_blocks: list[tuple[int, float, float]] = []
    rodata_hi_4k_blocks: list[tuple[int, float, float]] = []

    if ctx.has_rwx:
        for c in all_load_chunks:
            h = max_window_entropy(c, window=4096, stride=2048)
            if h > ctx.max_blk_ent:
                ctx.max_blk_ent = h

    if ctx.e_shnum == 0 or ctx.has_rwx or is_import_starved:
        for c in ctx.exec_chunks:
            if len(c) >= 4096:
                blks = _find_localized_packed_4k_blocks(c)
                if blks:
                    exec_hi_4k_blocks.extend(blks)
                    ctx.max_blk_ent = max(ctx.max_blk_ent, max(b[1] for b in blks))
        for rsec in (".rodata", ".data"):
            if rsec in ctx.sections:
                sh_type, _sf, s_off, s_sz = ctx.sections[rsec]
                if sh_type != SHT_NOBITS and s_sz >= 4096 and s_off < len(data):
                    rslice = data[s_off : min(len(data), s_off + min(s_sz, 131072))]
                    blks = _find_localized_packed_4k_blocks(rslice)
                    if blks:
                        rodata_hi_4k_blocks.extend(blks)
                        ctx.max_blk_ent = max(ctx.max_blk_ent, max(b[1] for b in blks))

    # Rule A: Wiped-Packer / No-Section-Header High-Entropy ELF
    wiped_whole_hit = False
    if (
        ctx.e_shnum == 0
        and ctx.e_type in (2, 3)
        and len(exec_sample) >= 4096
        and ctx.exec_entropy > 7.4
        and exec_chi2 < 650.0
    ):
        wiped_whole_hit = True
        ctx.signals.append(
            (
                "elf.wiped_packer_morphology",
                8.5,
                "T1027.002",
                f"Wiped section headers (e_shnum=0) with high-entropy executable PT_LOAD (H={ctx.exec_entropy:.3f}, chi2={exec_chi2:.1f})",
            )
        )

    # Rule A2: Entropy-Diluted Packed ELF
    if (
        not wiped_whole_hit
        and ctx.e_type in (2, 3)
        and (ctx.e_shnum == 0 or ctx.has_rwx or is_import_starved)
        and len(exec_hi_4k_blocks) >= 2
    ):
        top_h = max(b[1] for b in exec_hi_4k_blocks)
        min_c2 = min(b[2] for b in exec_hi_4k_blocks)
        ctx.signals.append(
            (
                "elf.entropy_diluted_packed",
                8.5,
                "T1027.002",
                (
                    f"Localized packed high-entropy executable blocks ({len(exec_hi_4k_blocks)}x 4KiB blocks, "
                    f"max_H={top_h:.3f}, min_chi2={min_c2:.1f}, diluted_seg_H={ctx.exec_entropy:.3f}, "
                    f"e_shnum={ctx.e_shnum}, starved={is_import_starved})"
                ),
            )
        )

    # Rule A3: Zero-IOC Stripped Import-Starved RC4/S-Box Crypto Implant Morphology
    if (
        is_import_starved
        and ctx.e_type in (2, 3)
        and (len(rodata_hi_4k_blocks) >= 1 or len(exec_hi_4k_blocks) >= 1)
        and ctx.exec_chunks
        and _detect_rc4_ksa_sbox(ctx.exec_chunks)
    ):
        hi_src = rodata_hi_4k_blocks if rodata_hi_4k_blocks else exec_hi_4k_blocks
        ctx.signals.append(
            (
                "elf.rc4_sbox_starved_unknown",
                8.5,
                "T1027.002",
                (
                    f"Zero-IOC stripped import-starved ELF combines 256-byte RC4/S-box KSA loop "
                    f"with {len(hi_src)}x 4KiB encrypted blob(s) (max_H={max(b[1] for b in hi_src):.3f}, "
                    f"dt_needed={len(ctx.dt_needed)}, imports={ctx.import_count})"
                ),
            )
        )

    # Rule B: RWX PT_LOAD Packed / W^X Violation (scoped to Linux-host ISAs & non-COM32R/non-Qcom-MBN)
    _evaluate_rwx_and_wx_signals(ctx, max_expansion_ratio)

    # Rule C: Explicit UPX magic
    head_128k = data[:131072]
    if b"UPX!" in head_128k or (b"UPX0" in head_128k and b"UPX1" in head_128k):
        ctx.signals.append(
            (
                "elf.upx_packed",
                5.5,
                "T1027.002",
                "ELF binary contains UPX packer markers",
            )
        )


def _apply_rvc_16bit(half: int, regs: dict[int, int]) -> None:
    """Emulate key 16-bit RISC-V Compressed (RVC) register instructions in O(1)."""
    if half == 0x0001:  # c.nop
        return
    if half == 0x9002:  # c.ebreak
        regs.pop(17, None)
        return
    q = half & 0x3
    f3 = (half >> 13) & 0x7
    if q == 0x1:
        rd = (half >> 7) & 0x1F
        imm6 = (((half >> 12) & 1) << 5) | ((half >> 2) & 0x1F)
        if imm6 & 0x20:
            imm6 -= 0x40
        if f3 == 0 and rd != 0:  # c.addi rd, nzimm
            if rd in regs:
                regs[rd] = (regs[rd] + imm6) & 0xFFFFFFFF
        elif f3 == 1 and rd != 0:  # c.addiw rd, imm (RV64)
            if rd in regs:
                regs[rd] = (regs[rd] + imm6) & 0xFFFFFFFF
        elif f3 == 2 and rd != 0:  # c.li rd, imm
            regs[rd] = imm6 & 0xFFFFFFFF
        elif f3 == 3 and rd not in (0, 2):  # c.lui rd, nzimm
            regs[rd] = (imm6 << 12) & 0xFFFFFFFF
        elif f3 == 4:
            sub = (half >> 10) & 0x3
            rd_p = 8 + ((half >> 7) & 0x7)
            if sub == 2:  # c.andi
                if rd_p in regs:
                    regs[rd_p] = (regs[rd_p] & (imm6 & 0xFFFFFFFF)) & 0xFFFFFFFF
            elif sub in (0, 1):  # c.srli / c.srai
                shamt = ((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)
                if rd_p in regs:
                    regs[rd_p] = (regs[rd_p] >> shamt) & 0xFFFFFFFF
            else:
                regs.pop(rd_p, None)
    elif q == 0x2:
        rd = (half >> 7) & 0x1F
        rs2 = (half >> 2) & 0x1F
        if f3 == 0 and rd != 0:  # c.slli
            shamt = rs2 | (((half >> 12) & 1) << 5)
            if rd in regs:
                regs[rd] = (regs[rd] << shamt) & 0xFFFFFFFF
        elif f3 == 4 and rd != 0:
            bit12 = (half >> 12) & 1
            if bit12 == 0 and rs2 != 0:  # c.mv rd, rs2
                if rs2 in regs:
                    regs[rd] = regs[rs2]
                else:
                    regs.pop(rd, None)
            elif bit12 == 1 and rs2 != 0:  # c.add rd, rs2
                if rd in regs and rs2 in regs:
                    regs[rd] = (regs[rd] + regs[rs2]) & 0xFFFFFFFF
                else:
                    regs.pop(rd, None)
        elif f3 in (2, 3) and rd != 0:  # c.lwsp / c.ldsp
            regs.pop(rd, None)
    elif q == 0x0 and f3 in (2, 3):  # c.lw / c.ld
        rd_p = 8 + ((half >> 2) & 0x7)
        regs.pop(rd_p, None)


def _eval_riscv_window(chunk: bytes, start: int, site: int) -> tuple[int | None, bool]:
    """Evaluate a variable-length RV64GC (16-bit RVC + 32-bit RV) window ending at `ecall`."""
    regs: dict[int, int] = {0: 0}
    pc = start
    while pc + 2 <= site:
        half = struct.unpack_from("<H", chunk, pc)[0]
        if (half & 0x3) != 0x3:
            _apply_rvc_16bit(half, regs)
            pc += 2
            continue
        if pc + 4 > site:
            return None, False
        insn = struct.unpack_from("<I", chunk, pc)[0]
        pc += 4
        if insn in (0x00000073, 0x00100073):  # prior ecall / ebreak
            regs.pop(17, None)
            continue
        opcode = insn & 0x7F
        rd = (insn >> 7) & 0x1F
        funct3 = (insn >> 12) & 0x7
        rs1 = (insn >> 15) & 0x1F
        rs2 = (insn >> 20) & 0x1F
        if rd == 0:
            continue
        if opcode == 0x37:  # lui rd, imm
            regs[rd] = insn & 0xFFFFF000
        elif opcode in (0x13, 0x1B):  # OP-IMM / OP-IMM-32
            imm_i = (insn >> 20) - (0x1000 if (insn >> 31) else 0)
            if rs1 in regs:
                base = regs[rs1]
                if funct3 == 0:  # addi / addiw
                    regs[rd] = (base + imm_i) & 0xFFFFFFFF
                elif funct3 == 6:  # ori
                    regs[rd] = (base | (imm_i & 0xFFFFFFFF)) & 0xFFFFFFFF
                elif funct3 == 4:  # xori
                    regs[rd] = (base ^ (imm_i & 0xFFFFFFFF)) & 0xFFFFFFFF
                elif funct3 == 7:  # andi
                    regs[rd] = (base & (imm_i & 0xFFFFFFFF)) & 0xFFFFFFFF
                elif funct3 == 1:  # slli
                    regs[rd] = (base << ((insn >> 20) & 0x3F)) & 0xFFFFFFFF
                elif funct3 == 5:  # srli / srai
                    regs[rd] = (base >> ((insn >> 20) & 0x3F)) & 0xFFFFFFFF
                else:
                    regs.pop(rd, None)
            else:
                regs.pop(rd, None)
        elif opcode in (0x33, 0x3B):  # OP / OP-32
            funct7 = (insn >> 25) & 0x7F
            if rs1 in regs and rs2 in regs:
                a, b = regs[rs1], regs[rs2]
                if funct3 == 0 and funct7 == 0:
                    regs[rd] = (a + b) & 0xFFFFFFFF
                elif funct3 == 0 and funct7 == 0x20:
                    regs[rd] = (a - b) & 0xFFFFFFFF
                elif funct3 == 4 and funct7 == 0:
                    regs[rd] = (a ^ b) & 0xFFFFFFFF
                elif funct3 == 6 and funct7 == 0:
                    regs[rd] = (a | b) & 0xFFFFFFFF
                elif funct3 == 7 and funct7 == 0:
                    regs[rd] = (a & b) & 0xFFFFFFFF
                else:
                    regs.pop(rd, None)
            else:
                regs.pop(rd, None)
        elif opcode in (0x03, 0x17, 0x67, 0x6F):  # load / auipc / jalr / jal
            regs.pop(rd, None)
    synced = pc == site
    val = regs.get(17)
    if val is not None and 0 <= val <= 512:
        return val, synced
    if site >= 2:
        half = struct.unpack_from("<H", chunk, site - 2)[0]
        if (half & 0xE003) == 0x4001 and ((half >> 7) & 0x1F) == 17:  # c.li a7, imm
            imm = (((half >> 12) & 1) << 5) | ((half >> 2) & 0x1F)
            if imm < 32:
                return imm, True
    return None, synced


def slice_riscv_syscalls(exec_chunks: list[bytes]) -> set[int]:
    """Bounded O(n) RV64GC (16-bit RVC + 32-bit RV) raw-syscall (`ecall` / `a7`) backward slicer."""
    found: set[int] = set()
    sites = 0
    for chunk in exec_chunks:
        n = len(chunk)
        pos = 0
        while pos + 4 <= n and sites < MAX_SYSCALL_SITES:
            idx = chunk.find(b"\x73\x00\x00\x00", pos)
            if idx == -1:
                break
            pos = idx + 2
            if idx & 1:
                continue
            sites += 1
            base_start = max(0, idx - RISCV_BACK_INSNS * 4) & ~1
            sc, synced = _eval_riscv_window(chunk, base_start, idx)
            if (sc is None or not synced) and base_start + 2 <= idx:
                sc2, synced2 = _eval_riscv_window(chunk, base_start + 2, idx)
                if sc2 is not None and (synced2 or sc is None):
                    sc = sc2
            if sc is not None:
                found.add(sc)
    return found


def _has_dangerous_syscall_cluster(caps: set[str], *, starved_or_stripped: bool = True) -> bool:
    return (
        {"memfd_create", "execveat"}.issubset(caps)
        or (starved_or_stripped and {"memfd_create", "execve"}.issubset(caps))
        or {"ptrace", "process_vm_writev"}.issubset(caps)
        or {"bpf", "init_module"}.issubset(caps)
        or {"bpf", "finit_module"}.issubset(caps)
        or (
            ({"socket", "connect"}.issubset(caps) or "socketcall" in caps)
            and ("dup2" in caps or "dup3" in caps)
            and "execve" in caps
        )
        or {"io_uring_setup", "userfaultfd"}.issubset(caps)
        or {"unshare", "setns", "mount"}.issubset(caps)
    )


def _compute_xor_scan_cap(ctx: _ElfContext) -> int:
    """Bound .rodata/.data XOR scan depth on structurally verified dynamic runtimes/shared libs."""
    is_legit_shared_lib = (
        ctx.e_type == 3
        and not ctx.anomalous_interp
        and not ctx.anomalous_init_ptrs
        and ctx.parsed_shnum >= 10
        and (ctx.export_count >= 50 or ctx.is_std_versioned_so)
        and not ctx.has_rwx
        and not ctx.bad_rpaths
    )
    is_legit_dynamic_runtime = (
        (
            ctx.has_interp
            and not ctx.anomalous_interp
            and not ctx.anomalous_init_ptrs
            and ctx.parsed_shnum >= 10
            and ctx.import_count > 20
            and not ctx.has_rwx
            and not ctx.bad_rpaths
        )
        or is_legit_shared_lib
    )
    if is_legit_dynamic_runtime and has_valid_gopclntab(ctx.data, ctx.sections):
        return 32768
    return MAX_RODATA_XOR_BYTES


def _analyze_elf_syscalls_and_xor(ctx: _ElfContext) -> None:
    """Phases 8-9: Multi-arch static raw-syscall slicing and .rodata/.data XOR IOC recovery."""
    syscalls: set[int] = set()
    ia32_compat_syscalls: set[int] = set()
    syscall_caps: set[str] = set()
    ia32_compat_caps: set[str] = set()
    arch_label = "x86-64"

    if ctx.e_machine == EM_X86_64 and ctx.wide and ctx.endian == "<" and ctx.exec_chunks:
        syscalls = slice_x64_syscalls(ctx.exec_chunks)
        tramp_sc, used_tramp = slice_x64_trampoline_and_tables(
            ctx.exec_segs, ctx.data, ctx.sections, ctx.vaddr_to_offset
        )
        if tramp_sc:
            syscalls.update(tramp_sc)
            ctx.features["trampoline_syscalls"] = sorted(tramp_sc)
        if used_tramp:
            ctx.features["syscall_trampoline_detected"] = True
        syscall_caps.update(_X64_SYSCALL_NAMES[s] for s in syscalls if s in _X64_SYSCALL_NAMES)
        ia32_compat_syscalls = slice_ia32_syscalls(ctx.exec_chunks, is_64bit=True)
        ia32_compat_caps = {
            _IA32_SYSCALL_NAMES[s] for s in ia32_compat_syscalls if s in _IA32_SYSCALL_NAMES
        }
        syscall_caps.update(ia32_compat_caps)
    elif ctx.e_machine == EM_386 and not ctx.wide and ctx.endian == "<" and ctx.exec_chunks:
        arch_label = "IA32"
        syscalls = slice_ia32_syscalls(ctx.exec_chunks, is_64bit=False)
        syscall_caps.update(_IA32_SYSCALL_NAMES[s] for s in syscalls if s in _IA32_SYSCALL_NAMES)
    elif ctx.e_machine == EM_AARCH64 and ctx.wide and ctx.endian == "<" and ctx.exec_chunks:
        arch_label = "AArch64"
        syscalls = slice_arm64_syscalls(ctx.exec_chunks)
        syscall_caps.update(_ARM64_SYSCALL_NAMES[s] for s in syscalls if s in _ARM64_SYSCALL_NAMES)
    elif ctx.e_machine == EM_RISCV and ctx.endian == "<" and ctx.exec_chunks:
        arch_label = "RISC-V"
        syscalls = slice_riscv_syscalls(ctx.exec_chunks)
        syscall_caps.update(_RISCV_SYSCALL_NAMES[s] for s in syscalls if s in _RISCV_SYSCALL_NAMES)

    if syscalls:
        ctx.raw_syscalls.update(syscalls)
        ctx.features["syscalls"] = sorted(syscalls)
    if ia32_compat_syscalls:
        ctx.features["ia32_compat_syscalls"] = sorted(ia32_compat_syscalls)
    if syscall_caps:
        ctx.features["syscall_names"] = sorted(syscall_caps)

    starved_or_stripped = not has_valid_gopclntab(ctx.data, ctx.sections)
    eff_arch = (
        "x86-64/IA32-compat"
        if (
            arch_label == "x86-64"
            and ia32_compat_caps
            and _has_dangerous_syscall_cluster(ia32_compat_caps, starved_or_stripped=starved_or_stripped)
        )
        else arch_label
    )

    if {"memfd_create", "execveat"}.issubset(syscall_caps) or (
        starved_or_stripped and {"memfd_create", "execve"}.issubset(syscall_caps)
    ):
        exec_name = "execveat" if "execveat" in syscall_caps else "execve"
        ctx.signals.append(
            (
                "elf.raw_syscall_fileless",
                9.0,
                "T1620",
                f"Inline raw {eff_arch} syscalls memfd_create + {exec_name} recovered without symbols",
            )
        )
    if {"ptrace", "process_vm_writev"}.issubset(syscall_caps):
        ctx.signals.append(
            (
                "elf.raw_syscall_injection",
                9.0,
                "T1055",
                f"Inline raw {eff_arch} syscalls ptrace + process_vm_writev recovered without symbols",
            )
        )
    if {"bpf", "init_module"}.issubset(syscall_caps) or {"bpf", "finit_module"}.issubset(syscall_caps):
        ctx.signals.append(
            (
                "elf.raw_syscall_kernel_implant",
                9.0,
                "T1014",
                f"Inline raw {eff_arch} syscalls bpf + init_module/finit_module recovered",
            )
        )
    if (
        ({"socket", "connect"}.issubset(syscall_caps) or "socketcall" in syscall_caps)
        and ("dup2" in syscall_caps or "dup3" in syscall_caps)
        and "execve" in syscall_caps
    ):
        ctx.signals.append(
            (
                "elf.raw_syscall_net_shell",
                9.0,
                "T1059.004",
                f"Inline raw {eff_arch} reverse-shell syscall cluster socket/socketcall+dup+execve",
            )
        )
    if {"io_uring_setup", "userfaultfd"}.issubset(syscall_caps):
        ctx.signals.append(
            (
                "elf.raw_syscall_evasion_primitives",
                9.0,
                "T1055",
                f"Inline raw {eff_arch} stealth syscalls io_uring_setup + userfaultfd recovered",
            )
        )
    if {"unshare", "setns", "mount"}.issubset(syscall_caps):
        ctx.signals.append(
            (
                "elf.raw_syscall_container_escape",
                9.0,
                "T1611",
                f"Inline raw {eff_arch} namespace escape syscalls unshare+setns+mount",
            )
        )

    if (
        ctx.e_machine == EM_X86_64
        and ctx.wide
        and ia32_compat_caps
        and _has_dangerous_syscall_cluster(ia32_compat_caps)
    ):
        ctx.signals.append(
            (
                "elf.ia32_compat_syscall_in_x64",
                8.5,
                "T1055",
                (
                    f"64-bit ELFCLASS64 binary invokes dangerous IA32 compat int 0x80 syscalls: "
                    f"{sorted(ia32_compat_caps)} (ids={sorted(s for s in ia32_compat_syscalls if s in _IA32_SYSCALL_NAMES)})"
                ),
            )
        )

    xor_cap = _compute_xor_scan_cap(ctx)
    for sec_target in (".rodata", ".data"):
        if sec_target in ctx.sections:
            _, _, s_off, s_sz = ctx.sections[sec_target]
            if s_off < len(ctx.data) and s_sz >= 16:
                sec_slice = ctx.data[s_off : min(len(ctx.data), s_off + min(s_sz, xor_cap))]
                xmode, xhits, xtext = _recover_xor_rodata(sec_slice, sec_target)
                if xmode is not None and xhits:
                    ctx.xor_hit = True
                    ctx.features["xor_rodata_mode"] = xmode
                    ctx.features["xor_rodata_hits"] = xhits
                    if xtext:
                        ctx.recovered_views.append((f"elf_{sec_target.lstrip('.')}_{xmode}", xtext))
                    ctx.signals.append(
                        (
                            "elf.xor_rodata_iocs",
                            8.0,
                            "T1027",
                            f"Recovered {xmode} IOC strings in {sec_target}: {xhits}",
                        )
                    )
                    break


def _analyze_elf_go_rust_runtimes(ctx: _ElfContext, rt_blob: bytes, rt_low: bytes) -> None:
    """Phase 10a: Stripped Go and Rust runtime detection + indicator extraction."""
    is_go = (
        has_valid_gopclntab(ctx.data, ctx.sections)
        or b"\xf1\xff\xff\xff\x00\x00" in rt_blob
        or b"\xf0\xff\xff\xff\x00\x00" in rt_blob
        or b"\xfa\xff\xff\xff\x00\x00" in rt_blob
        or b"\xfb\xff\xff\xff\x00\x00" in rt_blob
        or b"Go build ID" in rt_blob
        or b"Go buildinf:" in rt_blob
    )
    is_rust = (
        b"rustc/" in rt_blob
        or b"rust_begin_unwind" in rt_blob
        or b"core::panicking" in rt_blob
        or b"cargo/registry" in rt_blob
    )
    ctx.features["is_go"] = is_go
    ctx.features["is_rust"] = is_rust

    if is_go:
        go_exec_hits = [
            m for m in (b"syscall.rawsyscall", b"syscall.syscall6", b"os/exec") if m in rt_low
        ]
        go_net_hits = [
            m for m in (b"net/http", b"(*client).do", b"http.post", b"net.dial") if m in rt_low
        ]
        go_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        go_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        go_indicator_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"syscall.",
                    b"os/exec",
                    b"net/http",
                    b"net.dial",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b".gnupg/",
                    b"169.254.169.254",
                    b"http://",
                    b"https://",
                    b"go build id",
                )
            )
        ]
        if go_indicator_runs:
            ctx.recovered_views.append(("elf_go_indicators", b"\n".join(go_indicator_runs[:256])))

        if (go_cred_hits or go_imds_hits) and (
            b"syscall.rawsyscall" in go_exec_hits
            or (go_exec_hits and go_net_hits)
            or (go_net_hits and (len(go_cred_hits) + len(go_imds_hits) >= 2))
        ):
            ctx.signals.append(
                (
                    "elf.go_implant_capabilities",
                    7.5,
                    "T1059",
                    (
                        f"Go binary combines exec/rawsyscall={[x.decode() for x in go_exec_hits]} "
                        f"with net={[x.decode() for x in go_net_hits]} and "
                        f"creds/imds={[x.decode() for x in (go_cred_hits + go_imds_hits)]}"
                    ),
                )
            )

    if is_rust:
        rs_exec_hits = [
            m for m in (b"command::spawn", b"command::new", b"std::process::command") if m in rt_low
        ]
        rs_net_hits = [
            m for m in (b"ureq::", b"reqwest::", b"hyper::", b"tcpstream::connect") if m in rt_low
        ]
        rs_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        rs_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        rs_indicator_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"rustc/",
                    b"command::",
                    b"ureq::",
                    b"reqwest::",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b".gnupg/",
                    b"169.254.169.254",
                    b"metadata.google.internal",
                    b"http://",
                    b"https://",
                )
            )
        ]
        if rs_indicator_runs:
            ctx.recovered_views.append(("elf_rust_indicators", b"\n".join(rs_indicator_runs[:256])))

        if (rs_cred_hits or rs_imds_hits) and (
            (rs_exec_hits and rs_net_hits)
            or len(rs_cred_hits) + len(rs_imds_hits) >= 2 and (rs_exec_hits or rs_net_hits)
        ):
            ctx.signals.append(
                (
                    "elf.rust_implant_capabilities",
                    7.5,
                    "T1059",
                    (
                        f"Rust binary combines exec={[x.decode() for x in rs_exec_hits]} "
                        f"with net={[x.decode() for x in rs_net_hits]} and "
                        f"creds/imds={[x.decode() for x in (rs_cred_hits + rs_imds_hits)]}"
                    ),
                )
            )


def _analyze_elf_nim_zig_nodejs_runtimes(ctx: _ElfContext, rt_blob: bytes, rt_low: bytes) -> None:
    """Phases 10b-10c: Stripped Nim/Zig and Node.js SEA/pkg runtime extraction."""
    is_nim = any(
        m in rt_low
        for m in (
            b"nimmain",
            b"nimzeromem",
            b"stdlib_osproc",
            b"stdlib_httpclient",
            b"std/osproc",
            b"std/httpclient",
            b"execcmdex",
        )
    )
    is_zig = any(
        m in rt_low
        for m in (
            b"__zig_probe_stack",
            b"std.os.linux",
            b"std.http.client",
            b"std.process.child",
            b"zig_panic",
        )
    )
    ctx.features["is_nim"] = is_nim
    ctx.features["is_zig"] = is_zig

    if is_nim or is_zig:
        nz_exec_hits = [
            m
            for m in (
                b"osproc",
                b"execcmd",
                b"std.process.child",
                b"std.os.linux.syscall",
                b"memfd_create",
                b"execve",
            )
            if m in rt_low
        ]
        nz_net_hits = [
            m
            for m in (b"httpclient", b"std.http.client", b"http://", b"https://")
            if m in rt_low
        ]
        nz_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        nz_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        nz_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"nim",
                    b"zig",
                    b"osproc",
                    b"httpclient",
                    b"std.os.",
                    b"std.http",
                    b"std.process",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b"169.254.169.254",
                    b"http://",
                    b"https://",
                )
            )
        ]
        if nz_runs:
            ctx.recovered_views.append(("elf_nim_zig_indicators", b"\n".join(nz_runs[:256])))

        if (nz_cred_hits or nz_imds_hits) and (nz_exec_hits or nz_net_hits):
            rt_name = "/".join(x for x, f in (("Nim", is_nim), ("Zig", is_zig)) if f)
            ctx.signals.append(
                (
                    "elf.nim_zig_implant_capabilities",
                    8.0,
                    "T1059",
                    (
                        f"{rt_name} binary combines exec/syscall={[x.decode() for x in nz_exec_hits]} "
                        f"and net={[x.decode() for x in nz_net_hits]} with "
                        f"creds/imds={[x.decode() for x in (nz_cred_hits + nz_imds_hits)]}"
                    ),
                )
            )

    sea_markers = (
        b"node_sea_blob",
        b"node_sea_fuse",
        b"postject",
        b"pkg/prelude/bootstrap.js",
    )
    sea_hits = [m for m in sea_markers if m in rt_low]
    if not sea_hits and ctx.overlay_len > 0:
        ov_head_low = ctx.data[ctx.elf_end : min(len(ctx.data), ctx.elf_end + 131072)].lower()
        sea_hits = [m for m in sea_markers if m in ov_head_low]
    ctx.features["is_nodejs_sea_pkg"] = bool(sea_hits)

    if sea_hits:
        sea_sources = [rt_blob]
        if ctx.overlay_len > 0:
            sea_sources.append(ctx.data[ctx.elf_end : min(len(ctx.data), ctx.elf_end + 262144)])
        sea_blob = b"\n".join(sea_sources)
        js_runs = _extract_ascii_runs(sea_blob, min_len=8, max_runs=512)
        js_payload_runs = [
            r
            for r in js_runs
            if any(
                k in r.lower()
                for k in (
                    b"require(",
                    b"import ",
                    b"child_process",
                    b"readfilesync",
                    b"https.request",
                    b"http.request",
                    b"fetch(",
                    b"eval(",
                    b"function(",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b"process.env",
                    b"http://",
                    b"https://",
                    b"node_sea",
                )
            )
        ]
        if js_payload_runs:
            js_joined = b"\n".join(js_payload_runs[:256])
            ctx.recovered_views.append(("elf_nodejs_sea_js", js_joined))
            js_low = js_joined.lower()
            sea_creds = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in js_low]
            sea_net_exec = [
                k.decode()
                for k in (
                    b"https.request",
                    b"http.request",
                    b"fetch(",
                    b"child_process",
                    b"eval(",
                    b"http://",
                    b"https://",
                )
                if k in js_low
            ]
            if sea_creds and sea_net_exec:
                ctx.signals.append(
                    (
                        "elf.nodejs_sea_pkg_implant",
                        8.0,
                        "T1059.007",
                        (
                            f"Node.js SEA/pkg binary ({[x.decode() for x in sea_hits]}) embeds JS payload "
                            f"combining creds={sea_creds} with net/exec={sea_net_exec}"
                        ),
                    )
                )


def _dynsym_has_inmem_import(ctx: _ElfContext, dynstr_slice: bytes) -> bool:
    """True if any undefined .dynsym import names memfd_create, execveat, or fexecve."""
    if not dynstr_slice or ".dynsym" not in ctx.sections:
        return False
    _, _, d_off, d_sz = ctx.sections[".dynsym"]
    min_entsz = 24 if ctx.wide else 16
    entsz = ctx.section_entsizes.get(".dynsym", min_entsz)
    if entsz < min_entsz or d_off >= len(ctx.data):
        return False
    n_syms = min(d_sz // entsz, MAX_DYNSYM_SCAN, (len(ctx.data) - d_off) // entsz)
    shndx_rel = 6 if ctx.wide else 14
    for i in range(1, n_syms):
        base = d_off + i * entsz
        st_shndx = struct.unpack_from(ctx.endian + "H", ctx.data, base + shndx_rel)[0]
        if st_shndx != 0:
            continue
        st_name = struct.unpack_from(ctx.endian + "I", ctx.data, base)[0]
        if st_name < len(dynstr_slice):
            sym = _cstr(dynstr_slice, st_name, 64)
            if sym in ("memfd_create", "execveat", "fexecve"):
                return True
    return False


def _analyze_elf_in_memory_exec_and_finalize(ctx: _ElfContext) -> None:
    """Phase 11: Calibrated in-memory execution check and summary feature population."""
    ctx.has_build_id = ".note.gnu.build-id" in ctx.sections
    is_legit_shared_lib = (
        ctx.e_type == 3
        and not ctx.anomalous_interp
        and not ctx.anomalous_init_ptrs
        and ctx.parsed_shnum >= 10
        and (ctx.export_count >= 50 or ctx.is_std_versioned_so)
        and not ctx.has_rwx
        and not ctx.bad_rpaths
    )
    is_hardened_shared_lib_rodata_safe = (
        ctx.e_type == 3
        and ctx.parsed_shnum >= 10
        and ctx.has_relro
        and ctx.has_build_id
        and not ctx.has_rwx
        and not ctx.has_exec_stack
        and not ctx.anomalous_interp
        and not ctx.anomalous_init_ptrs
        and not ctx.anomalous_fini_ptrs
        and not ctx.bad_rpaths
        and len(ctx.dt_needed) >= 1
        and ctx.import_count >= 15
        and ctx.export_count >= 15
        and not ctx.has_inmem_dyn_import
        and not (ctx.raw_syscalls & {319, 322, 356, 358, 279, 281})
    )
    is_legit_dynamic_runtime = (
        (
            ctx.has_interp
            and not ctx.anomalous_interp
            and not ctx.anomalous_init_ptrs
            and ctx.parsed_shnum >= 10
            and ctx.import_count > 20
            and not ctx.has_rwx
            and not ctx.bad_rpaths
        )
        or is_legit_shared_lib
    )
    if not is_legit_dynamic_runtime and not is_hardened_shared_lib_rodata_safe:
        body_low = ctx.data[: min(len(ctx.data), 512 * 1024)].lower()
        if b"memfd_create" in body_low and (
            b"execveat" in body_low or b"fexecve" in body_low or b"/proc/self/fd/" in body_low
        ):
            ctx.signals.append(
                (
                    "elf.in_memory_exec_loader",
                    8.0,
                    "T1620",
                    "Non-standard/starved ELF contains memfd_create + execveat/fexecve//proc/self/fd/ indicators",
                )
            )

    ctx.features.update(
        {
            "has_interp": ctx.has_interp,
            "interp": ctx.interp_str,
            "anomalous_interp": ctx.anomalous_interp,
            "init_array_entries": ctx.init_array_entries,
            "anomalous_init_ptrs": ctx.anomalous_init_ptrs,
            "has_rwx": ctx.has_rwx,
            "has_exec_stack": ctx.has_exec_stack,
            "has_symtab": ctx.has_symtab,
            "import_count": ctx.import_count,
            "dt_needed_count": len(ctx.dt_needed),
            "dt_rpaths": ctx.dt_rpaths,
            "sections_count": ctx.parsed_shnum,
            "custom_sections": ctx.custom_sections,
            "elf_end": ctx.elf_end,
            "overlay_len": ctx.overlay_len,
            "overlay_entropy": round(ctx.overlay_entropy, 4),
            "exec_entropy": round(ctx.exec_entropy, 4),
            "max_block_entropy": round(ctx.max_blk_ent, 4),
            "xor_rodata_recovered": ctx.xor_hit,
            "legitimate_dynamic_runtime": is_legit_dynamic_runtime,
        }
    )


def _analyze_elf(path: Path, data: bytes) -> dict[str, Any]:
    """Run all bounded static ELF / eBPF analysis phases."""
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []
    features: dict[str, Any] = {
        "truncated": False,
        "parse_warnings": [],
        "syscalls": [],
    }

    if len(data) < 52:
        features["truncated"] = True
        features["parse_warnings"].append("elf_header_truncated")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        features["parse_warnings"].append("invalid_elf_ident")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    wide = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    hdr_size = 64 if wide else 52
    if len(data) < hdr_size:
        features["truncated"] = True
        features["parse_warnings"].append("elf64_header_truncated")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    if wide:
        (
            e_type, e_machine, _e_version, e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
        ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        exp_phent, exp_shent = 56, 64
    else:
        (
            e_type, e_machine, _e_version, e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
        ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        exp_phent, exp_shent = 32, 40

    features.update(
        {
            "bits": 64 if wide else 32,
            "endian": "little" if endian == "<" else "big",
            "e_type": e_type,
            "e_machine": e_machine,
            "e_phnum_declared": e_phnum,
            "e_shnum_declared": e_shnum,
        }
    )

    if e_phnum > MAX_PHNUM:
        features["parse_warnings"].append(f"phnum_capped:{e_phnum}")
        limits.append("elf:malformed_header")
    if e_shnum > MAX_SHNUM:
        features["parse_warnings"].append(f"shnum_capped:{e_shnum}")
        limits.append("elf:malformed_header")

    ctx = _ElfContext(
        path=path,
        data=data,
        wide=wide,
        endian=endian,
        hdr_size=hdr_size,
        e_type=e_type,
        e_machine=e_machine,
        e_entry=e_entry,
        e_phoff=e_phoff,
        e_shoff=e_shoff,
        e_phentsize=e_phentsize,
        e_phnum=e_phnum,
        e_shentsize=e_shentsize,
        e_shnum=e_shnum,
        e_shstrndx=e_shstrndx,
        exp_phent=exp_phent,
        exp_shent=exp_shent,
        signals=signals,
        recovered_views=recovered_views,
        limits=limits,
        features=features,
    )

    _parse_elf_program_headers(ctx)
    _parse_elf_section_headers(ctx)

    if e_machine == EM_BPF:
        features["sections_count"] = ctx.parsed_shnum
        _analyze_ebpf(data, endian, ctx.sections, signals, recovered_views, features)
        return {
            "format": "ebpf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    _count_dynsym_imports_exports(ctx)
    dynstr_slice, array_specs = _parse_elf_dynamic_table(ctx)
    ctx.has_inmem_dyn_import = _dynsym_has_inmem_import(ctx, dynstr_slice)
    _check_elf_dynamic_hooks(ctx, dynstr_slice, array_specs)
    _analyze_elf_sections_and_overlay(ctx)
    _analyze_elf_entropy_and_packers(ctx)
    _analyze_elf_syscalls_and_xor(ctx)

    runtime_chunks: list[bytes] = []
    for rsec in (".gopclntab", ".go.buildinfo", ".rodata", ".data"):
        if rsec in ctx.sections:
            _, _, s_off, s_sz = ctx.sections[rsec]
            if s_off < len(data) and s_sz > 0:
                runtime_chunks.append(data[s_off : min(len(data), s_off + min(s_sz, 512 * 1024))])
    if not runtime_chunks:
        runtime_chunks.append(data[: min(len(data), 512 * 1024)])
    rt_blob = b"\x00".join(runtime_chunks)
    rt_low = rt_blob.lower()

    _analyze_elf_go_rust_runtimes(ctx, rt_blob, rt_low)
    _analyze_elf_nim_zig_nodejs_runtimes(ctx, rt_blob, rt_low)
    _analyze_elf_in_memory_exec_and_finalize(ctx)

    return {
        "format": "elf",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": features,
        "limits": limits,
    }

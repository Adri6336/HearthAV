// SPDX-License-Identifier: GPL-2.0-only
//! Stage 3 ELF32/ELF64 & eBPF structural, dynamic-linker, packer, and runtime analyzer.

use super::*;

// ---------------------------------------------------------------------------
// ELF Structural Helpers (RPATH, PT_INTERP, Non-Standard Sections, eBPF)
// ---------------------------------------------------------------------------
pub(super) fn is_suspicious_rpath_entry(entry: &str) -> bool {
    let p = entry.trim();
    if p.is_empty() {
        return false;
    }
    let low = p.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "." | "./" | ".." | "../" | "$origin/." | "$origin/.." | "${origin}/." | "${origin}/.."
    ) {
        return true;
    }
    if ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "./", "../"]
        .iter()
        .any(|pfx| low.starts_with(pfx))
    {
        return true;
    }
    // Check for hidden dot-directories (e.g. "/.hidden_lib"), without false-positiving
    // on standard parent-directory traversals (`$ORIGIN/../lib/...`) or standard
    // user-environment directories (`/.local/`, `/.venv/`, `/.pyenv/`, `/.conda/`,
    // `/.cargo/`, `/.rustup/`, `/.steam/`, `/.var/app/`, `/.nix-profile/`).
    let safe_dot_dirs = [
        ".local",
        ".venv",
        ".pyenv",
        ".conda",
        ".cargo",
        ".rustup",
        ".steam",
        ".nix-profile",
    ];
    let segs: Vec<&str> = low.split('/').filter(|s| !s.is_empty()).collect();
    let mut has_hidden_dir = false;
    for (idx, &seg) in segs.iter().enumerate() {
        if !seg.starts_with('.') || seg == "." || seg == ".." {
            continue;
        }
        if safe_dot_dirs.contains(&seg) {
            continue;
        }
        if seg == ".var" && segs.get(idx + 1) == Some(&"app") {
            continue;
        }
        has_hidden_dir = true;
        break;
    }
    if has_hidden_dir
        && !low.starts_with("/usr/")
        && !low.starts_with("/lib/")
        && !low.starts_with("/lib64/")
    {
        return true;
    }
    false
}

pub(super) fn is_anomalous_pt_interp(interp: &str) -> bool {
    let s = interp.trim();
    if s.is_empty() {
        return false;
    }
    if s.contains("..") || s.contains('\n') || s.contains('\r') {
        return true;
    }
    let safe_prefixes = [
        "/lib/",
        "/lib64/",
        "/lib32/",
        "/libx32/",
        "/usr/lib/",
        "/usr/lib64/",
        "/system/bin/linker",
        "/nix/store/",
    ];
    if safe_prefixes.iter().any(|pfx| s.starts_with(pfx)) {
        return false;
    }
    true
}

pub(super) fn is_nonstandard_section(name: &str) -> bool {
    if STD_ELF_SECTIONS.contains(&name) {
        return false;
    }
    for &pfx in STD_ELF_SEC_PREFIXES {
        if name.starts_with(pfx) {
            return false;
        }
    }
    true
}

pub(super) fn analyze_ebpf(
    data: &[u8],
    le: bool,
    sections: &HashMap<String, (u32, u64, usize, usize)>,
    signals: &mut Vec<(String, f64, String, String)>,
    recovered_views: &mut Vec<(String, Vec<u8>)>,
    coverage_gaps: &mut Vec<String>,
) {
    let scan_buf = data
        .get(..data.len().min(MAX_BYTECODE_SCAN_BYTES))
        .unwrap_or(data);
    let runs = extract_unique_ascii_runs_capped(scan_buf, 3, 1024, Some("elf:strings_capped"), coverage_gaps);
    let mut parts: Vec<String> = sections.keys().cloned().collect();
    for r in runs {
        parts.push(String::from_utf8_lossy(&r).into_owned());
    }
    append_tail_bytecode_runs(data, MAX_BYTECODE_SCAN_BYTES, &mut parts, coverage_gaps);
    let combined = parts.join("\n");
    let low = combined.to_ascii_lowercase();
    if !combined.is_empty() {
        recovered_views.push(("ebpf_strings".to_string(), combined.into_bytes()));
    }

    let hook_tokens = [
        "kprobe/",
        "kretprobe/",
        "fentry/",
        "fexit/",
        "tracepoint/",
        "tp/",
        "raw_tp/",
        "lsm/",
        "xdp",
    ];
    let tamper_tokens = [
        "bpf_probe_write_user",
        "bpf_override_return",
        "bpf_send_signal",
        "getdents",
        "hide_pid",
        "sys_kill",
    ];
    let matched_hooks: Vec<&str> = hook_tokens.iter().copied().filter(|&t| low.contains(t)).collect();
    let matched_tamper: Vec<&str> = tamper_tokens.iter().copied().filter(|&t| low.contains(t)).collect();

    let mut helper_hits: Vec<&str> = Vec::new();
    for &(sh_type, sh_flags, sh_off, sh_sz) in sections.values() {
        if (sh_flags & SHF_EXECINSTR) != 0 && sh_type != SHT_NOBITS && sh_sz >= 8 && sh_off < data.len() {
            let end = sh_off.saturating_add(sh_sz.min(262144)).min(data.len());
            let Some(sl) = data.get(sh_off..end) else {
                continue;
            };
            let mut off = 0usize;
            while off + 8 <= sl.len() {
                let (Some(opcode), Some(regs)) = (at(sl, off), at(sl, off + 1)) else {
                    break;
                };
                let soff = r_i16(sl, off + 2, le).unwrap_or(0);
                if opcode == 0x85 && regs == 0 && soff == 0 {
                    let imm = r_i32(sl, off + 4, le).unwrap_or(0);
                    let hname = match imm {
                        36 => Some("bpf_probe_write_user"),
                        58 => Some("bpf_override_return"),
                        109 => Some("bpf_send_signal"),
                        117 => Some("bpf_send_signal_thread"),
                        148 => Some("bpf_copy_from_user"),
                        _ => None,
                    };
                    if let Some(h) = hname {
                        if !helper_hits.contains(&h) {
                            helper_hits.push(h);
                        }
                    }
                }
                off += 8;
            }
        }
    }

    if (!matched_hooks.is_empty() && (!matched_tamper.is_empty() || !helper_hits.is_empty()))
        || helper_hits.contains(&"bpf_probe_write_user")
        || helper_hits.contains(&"bpf_override_return")
    {
        signals.push((
            "ebpf.offensive_implant".to_string(),
            9.0,
            "T1014".to_string(),
            format!(
                "eBPF offensive hook/tamper combination: hooks={matched_hooks:?}, tamper={matched_tamper:?}, helpers={helper_hits:?}"
            ),
        ));
    }
}

/// Detect canonical 256-byte RC4 KSA/PRGA permutation loop morphology in `.text`
/// (fast-gated to stripped, import-starved ELFs with a non-standard high-entropy `.rodata`/`.data` blob).
pub(super) fn has_rc4_ksa_morphology(exec_chunks: &[&[u8]]) -> bool {
    let mut scan_budget = 256 * 1024usize;
    for &chunk in exec_chunks {
        if scan_budget == 0 {
            break;
        }
        let take = chunk.len().min(scan_budget);
        let buf = chunk.get(..take).unwrap_or(chunk);
        scan_budget -= take;

        let mut loop256_hits = 0usize;
        let mut search = 0usize;
        while search + 4 <= buf.len() {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\x00\x01\x00\x00"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 4;
            // Check immediate precedes a compare (`3d` cmp eax, 0x100 or `81 f8..ff` cmp reg, 0x100)
            let is_cmp_256 = (idx >= 1 && at(buf, idx - 1) == Some(0x3D))
                || (idx >= 2
                    && at(buf, idx - 2) == Some(0x81)
                    && at(buf, idx - 1).is_some_and(|b| (0xF8..=0xFF).contains(&b)));
            if !is_cmp_256 {
                continue;
            }
            // Check backward loop branch right after `00 01 00 00` (`75 rel8` jne / `72` jb / `7c` jl with rel8 >= 0x80)
            let has_back_branch = at(buf, idx + 4)
                .is_some_and(|b| matches!(b, 0x75 | 0x72 | 0x76 | 0x7C | 0x7E))
                && at(buf, idx + 5).is_some_and(|b| b >= 0x80);
            if !has_back_branch {
                continue;
            }
            loop256_hits += 1;
            let w_lo = idx.saturating_sub(96);
            let w_hi = idx.saturating_add(224).min(buf.len());
            let win = buf.get(w_lo..w_hi).unwrap_or(&[]);
            let movzx_cnt = win.windows(2).filter(|w| *w == [0x0F, 0xB6]).count();
            let byte_store_cnt = win.iter().filter(|&&b| b == 0x88).count();
            let has_byte_xor = win.iter().any(|&b| b == 0x30 || b == 0x32 || b == 0x34);
            if movzx_cnt >= 3 && byte_store_cnt >= 3 && (loop256_hits >= 2 || has_byte_xor) {
                return true;
            }
        }
    }
    false
}

/// Extract compressed script/module entries from a PyInstaller MEI CArchive ELF overlay.
pub(super) fn extract_pyinstaller_mei_views(
    data: &[u8],
    elf_end: usize,
    recovered_views: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    if elf_end >= data.len() || data.len() - elf_end < 88 {
        return false;
    }
    let tail_start = elf_end.max(data.len().saturating_sub(4096));
    let Some(rel) = data
        .get(tail_start..)
        .and_then(|s| memmem::rfind(s, b"MEI\x0c\x0b\x0a\x0b\x0e"))
    else {
        return false;
    };
    let cookie_pos = tail_start + rel;
    let cookie_len = if cookie_pos + 88 <= data.len() {
        88usize
    } else if cookie_pos + 24 <= data.len() {
        24usize
    } else {
        return false;
    };
    let archive_end = cookie_pos + cookie_len;
    let Some(pkg_len) = r_u32(data, cookie_pos + 8, false).map(|v| v as usize) else {
        return false;
    };
    let Some(toc_pos) = r_u32(data, cookie_pos + 12, false).map(|v| v as usize) else {
        return false;
    };
    let Some(toc_len) = r_u32(data, cookie_pos + 16, false).map(|v| v as usize) else {
        return false;
    };
    let mut extracted_any = false;
    if pkg_len >= cookie_len && pkg_len <= archive_end {
        let pkg_start = archive_end - pkg_len;
        let toc_start = pkg_start.saturating_add(toc_pos);
        let toc_end = toc_start.saturating_add(toc_len).min(cookie_pos);
        let mut pos = toc_start;
        let mut entries = 0usize;
        while pos + 18 <= toc_end && entries < 64 && recovered_views.len() < 8 {
            entries += 1;
            let Some(elen) = r_u32(data, pos, false).map(|v| v as usize) else {
                break;
            };
            if elen < 18 || pos.saturating_add(elen) > toc_end {
                break;
            }
            let dpos = r_u32(data, pos + 4, false).unwrap_or(0) as usize;
            let dlen = r_u32(data, pos + 8, false).unwrap_or(0) as usize;
            let (Some(cflag), Some(typecode)) = (at(data, pos + 16), at(data, pos + 17)) else {
                break;
            };
            let name_raw = data.get(pos + 18..pos + elen).unwrap_or(&[]);
            let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
            let name = String::from_utf8_lossy(name_raw.get(..nul).unwrap_or(name_raw)).into_owned();
            pos += elen;

            let is_script_entry = matches!(typecode, b's' | b'm' | b'M' | b'z' | b'Z' | b'x')
                || name.to_ascii_lowercase().ends_with(".py");
            if !is_script_entry || dlen == 0 || dlen > 2 * 1024 * 1024 {
                continue;
            }
            let abs_start = pkg_start.saturating_add(dpos);
            let abs_end = abs_start.saturating_add(dlen);
            if abs_end > archive_end {
                continue;
            }
            let Some(raw_entry) = data.get(abs_start..abs_end) else {
                continue;
            };
            if cflag == 1 {
                let (out, _) = safe_decompress_stream_bounded(raw_entry, Codec::Zlib, 256 * 1024);
                if let Some(dec) = out {
                    recovered_views.push((format!("pyinstaller_mei:{name}"), dec));
                    extracted_any = true;
                }
            } else {
                let take = raw_entry.len().min(256 * 1024);
                recovered_views.push((
                    format!("pyinstaller_mei:{name}"),
                    raw_entry.get(..take).unwrap_or(raw_entry).to_vec(),
                ));
                extracted_any = true;
            }
        }
    }

    // Fallback: carve zlib streams directly from the MEI overlay if TOC yielded nothing
    if !extracted_any {
        let overlay = data
            .get(elf_end..cookie_pos.min(data.len()))
            .unwrap_or(&[]);
        let mut search = 0usize;
        let mut tries = 0usize;
        while search + 8 < overlay.len() && tries < 8 && recovered_views.len() < 8 {
            let Some(rel_z) = overlay
                .get(search..)
                .and_then(|s| memchr::memchr(0x78, s))
            else {
                break;
            };
            let idx = search + rel_z;
            search = idx + 1;
            if idx + 2 < overlay.len() {
                if let (Some(b0), Some(b1)) = (at(overlay, idx), at(overlay, idx + 1)) {
                    if ((b0 as u16) * 256 + (b1 as u16)).is_multiple_of(31) {
                        tries += 1;
                        if let Some(ov_tail) = overlay.get(idx..) {
                            let (out, _) =
                                safe_decompress_stream_bounded(ov_tail, Codec::Zlib, 256 * 1024);
                            if let Some(dec) = out {
                                if dec.len() >= 16 {
                                    recovered_views.push((format!("pyinstaller_mei_zlib@{idx}"), dec));
                                    extracted_any = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    extracted_any
}

// ---------------------------------------------------------------------------
// Main ELF32 / ELF64 Analyzer
// ---------------------------------------------------------------------------
pub(super) struct PtLoad {
    pub(super) offset: usize,
    pub(super) vaddr: u64,
    pub(super) filesz: usize,
    pub(super) memsz: usize,
    pub(super) is_exec: bool,
    pub(super) is_writable: bool,
}

struct InitFiniAudit {
    array_ptr_outside_exec: bool,
    anomalous_init_ptrs: Vec<String>,
    anomalous_fini_ptrs: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn audit_init_fini_arrays(
    data: &[u8],
    wide: bool,
    le: bool,
    pt_loads: &[PtLoad],
    sections: &HashMap<String, (u32, u64, usize, usize)>,
    vaddr_to_offset: &dyn Fn(u64) -> Option<usize>,
    init_array_va: u64,
    init_array_sz: usize,
    fini_array_va: u64,
    fini_array_sz: usize,
    preinit_array_va: u64,
    preinit_array_sz: usize,
) -> InitFiniAudit {
    let ptr_sz = if wide { 8usize } else { 4usize };
    let mut array_ptr_outside_exec = false;
    let mut anomalous_init_ptrs: Vec<String> = Vec::new();
    let mut anomalous_fini_ptrs: Vec<String> = Vec::new();
    let mut check_fn_array = |sec_nm: &str, arr_off: usize, arr_sz: usize| {
        if arr_off >= data.len() || arr_sz < ptr_sz {
            return;
        }
        let is_fini = sec_nm == ".fini_array";
        let cnt = (arr_sz / ptr_sz).min(32).min((data.len() - arr_off) / ptr_sz);
        for k in 0..cnt {
            let p_va = if wide {
                r_u64(data, arr_off + k * 8, le).unwrap_or(0)
            } else {
                r_u32(data, arr_off + k * 4, le).unwrap_or(0) as u64
            };
            if p_va == 0 || p_va == u64::MAX || p_va == 0xFFFF_FFFF {
                continue;
            }
            if !pt_loads.is_empty() {
                let mut found_seg = false;
                for seg in pt_loads {
                    let seg_end = seg.vaddr.saturating_add(seg.memsz.max(seg.filesz) as u64);
                    if p_va >= seg.vaddr && p_va < seg_end {
                        found_seg = true;
                        if !seg.is_exec {
                            array_ptr_outside_exec = true;
                            let entry = format!("{sec_nm}:{p_va:#x}->non_exec_segment");
                            if is_fini { anomalous_fini_ptrs.push(entry); } else { anomalous_init_ptrs.push(entry); }
                        }
                        break;
                    }
                }
                if !found_seg {
                    array_ptr_outside_exec = true;
                    let entry = format!("{sec_nm}:{p_va:#x}->unmapped_segment");
                    if is_fini { anomalous_fini_ptrs.push(entry); } else { anomalous_init_ptrs.push(entry); }
                }
            }
        }
    };
    for (sec_nm, dt_va, dt_sz) in [
        (".fini_array", fini_array_va, fini_array_sz),
        (".init_array", init_array_va, init_array_sz),
        (".preinit_array", preinit_array_va, preinit_array_sz),
    ] {
        if let Some(&(s_type, _, s_off, s_sz)) = sections.get(sec_nm) {
            if s_type != SHT_NOBITS {
                check_fn_array(sec_nm, s_off, s_sz);
            }
        } else if dt_va > 0 && dt_sz >= ptr_sz {
            if let Some(off) = vaddr_to_offset(dt_va) {
                check_fn_array(sec_nm, off, dt_sz);
            }
        }
    }
    InitFiniAudit {
        array_ptr_outside_exec,
        anomalous_init_ptrs,
        anomalous_fini_ptrs,
    }
}

#[allow(clippy::too_many_arguments)]
fn is_qcom_mbn_firmware_elf(
    data: &[u8],
    wide: bool,
    le: bool,
    parsed_shnum: usize,
    e_type: u16,
    e_machine: u16,
    has_interp: bool,
    e_phoff: usize,
    e_phentsize: usize,
    e_phnum: usize,
) -> bool {
    let mut has_phdr_seg = false;
    let mut has_hash_seg = false;
    if parsed_shnum == 0
        && matches!(data.get(7).copied(), Some(0 | 3))
        && e_type == 2
        && matches!(e_machine, 40 | 183 | 164)
        && !has_interp
    {
        let ph_cnt = e_phnum.min(MAX_PHNUM);
        for i in 0..ph_cnt {
            let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if off.saturating_add(e_phentsize) > data.len() {
                break;
            }
            let p_type = r_u32(data, off, le).unwrap_or(u32::MAX);
            let p_flags = if wide {
                r_u32(data, off + 4, le).unwrap_or(0)
            } else {
                r_u32(data, off + 24, le).unwrap_or(0)
            };
            if p_type == 0 {
                if p_flags == 0x0700_0000 {
                    has_phdr_seg = true;
                } else if matches!(p_flags & 0x0FF0_0000, 0x0220_0000 | 0x0200_0000) {
                    has_hash_seg = true;
                }
            }
        }
    }
    let sample = data.get(..data.len().min(1_048_576)).unwrap_or(data);
    has_phdr_seg
        && has_hash_seg
        && !RODATA_XOR_CRIBS.iter().any(|c| memmem::find(sample, c).is_some())
}

#[allow(clippy::too_many_arguments)]
fn is_com32r_exempt_elf(
    data: &[u8],
    wide: bool,
    le: bool,
    e_type: u16,
    e_machine: u16,
    has_interp: bool,
    dt_needed: &[String],
    pt_loads: &[PtLoad],
    dynstr_slice: &[u8],
    packed: bool,
) -> bool {
    let is_c32_32 = e_machine == EM_386 && !wide;
    let is_c32_64 = e_machine == EM_X86_64 && wide;
    if !(is_c32_32 || is_c32_64) || packed || e_type != 3 || has_interp {
        return false;
    }
    let has_c32 = dt_needed.iter().any(|n| {
        let nl = n.to_ascii_lowercase();
        nl.ends_with(".c32") && !nl.contains('/') && !nl.contains("..")
    });
    let has_rwx_v0 = pt_loads.iter().any(|seg| seg.vaddr == 0 && seg.is_exec && seg.is_writable);
    let sample_dyn = if !dynstr_slice.is_empty() {
        dynstr_slice
    } else {
        data.get(..data.len().min(65536)).unwrap_or(data)
    };
    let has_ctors_abi = has_rwx_v0
        && ((memmem::find(sample_dyn, b"__ctors_start\0").is_some()
            && memmem::find(sample_dyn, b"__dtors_start\0").is_some())
            || memmem::find(sample_dyn, b"__module_signature\0").is_some());
    if !(has_c32 || has_ctors_abi) {
        return false;
    }
    let mut local_exec: Vec<&[u8]> = Vec::new();
    let mut local_vma: Vec<(u64, &[u8])> = Vec::new();
    for seg in pt_loads {
        if seg.is_exec && seg.filesz > 0 && seg.offset < data.len() {
            let end = seg.offset.saturating_add(seg.filesz.min(MAX_EXEC_SCAN_BYTES)).min(data.len());
            if let Some(sl) = data.get(seg.offset..end) {
                local_exec.push(sl);
                local_vma.push((seg.vaddr, sl));
            }
        }
    }
    if !local_exec.is_empty() {
        if is_c32_64 {
            let sc64 = slice_x64_syscalls_ext(&local_vma, data, pt_loads, le, 48, MAX_EXEC_SCAN_BYTES);
            if sc64.iter().any(|&num| matches!(num, 59 | 101 | 41 | 42 | 10 | 311 | 319 | 322)) {
                return false;
            }
        }
        let sc = slice_ia32_syscalls(&local_exec, MAX_SYSCALL_SITES, MAX_EXEC_SCAN_BYTES);
        // `slice_ia32_syscalls` returns mapped x86-64 syscall numbers via `map_ia32_to_x64`:
        // execve(59), ptrace(101), socketcall(41), mprotect(10), process_vm_writev(311), memfd_create(319), execveat(322)
        if sc.iter().any(|&num| matches!(num, 59 | 101 | 41 | 10 | 311 | 319 | 322)) {
            return false;
        }
    }
    let sample = data.get(..data.len().min(1_048_576)).unwrap_or(data);
    !RODATA_XOR_CRIBS.iter().any(|c| memmem::find(sample, c).is_some())
}

#[allow(clippy::too_many_arguments)]
fn eval_rwx_and_wx_signals(
    max_blk_ent: f64,
    exec_entropy: f64,
    max_expansion_ratio: f64,
    has_symtab: bool,
    import_count: usize,
    is_com32r_exempt: &dyn Fn(bool) -> bool,
    signals: &mut Vec<(String, f64, String, String)>,
) {
    let is_packed = max_blk_ent > 7.3 || exec_entropy > 7.0 || max_expansion_ratio >= 4.0;
    if is_com32r_exempt(is_packed) {
        return;
    }
    if is_packed {
        signals.push((
            "elf.rwx_packed_morphology".to_string(),
            9.0,
            "T1027.002".to_string(),
            format!(
                "RWX PT_LOAD segment with packed/high-entropy morphology (max_4k_H={max_blk_ent:.3}, exec_H={exec_entropy:.3}, mem_ratio={max_expansion_ratio:.2})"
            ),
        ));
    } else {
        let sev = if !has_symtab { 7.0 } else { 5.5 };
        signals.push((
            "elf.rwx_segment_wx_violation".to_string(),
            sev,
            "T1027.002".to_string(),
            format!(
                "ELF violates W^X with PF_W|PF_X PT_LOAD segment (stripped={}, imports={import_count})",
                !has_symtab
            ),
        ));
    }
}

fn eval_elf_overlay_and_mei(
    data: &[u8],
    elf_end: usize,
    valid_structure: bool,
    has_parse_warnings: bool,
    signals: &mut Vec<(String, f64, String, String)>,
    recovered_views: &mut Vec<(String, Vec<u8>)>,
) {
    let overlay_len = data.len().saturating_sub(elf_end);
    if valid_structure && overlay_len >= 88 {
        let _ = extract_pyinstaller_mei_views(data, elf_end, recovered_views);
    }
    if !valid_structure || overlay_len < MIN_OVERLAY_BYTES {
        return;
    }
    let ov_end = elf_end.saturating_add(MAX_OVERLAY_SAMPLE_BYTES).min(data.len());
    let ov_sample = data.get(elf_end..ov_end).unwrap_or(&[]);
    let is_benign_trailer = crate::stage0::is_verified_elf_trailer(data, elf_end);
    let (ov_h, ov_chi2) = entropy_and_chi2(ov_sample);
    if !is_benign_trailer && ov_h > 7.5 && ov_chi2 < 650.0 {
        signals.push((
            "elf.high_entropy_overlay".to_string(),
            7.5,
            "T1027".to_string(),
            format!(
                "Trailing high-entropy ELF overlay ({overlay_len} B after elf_end={elf_end:#x}, H={ov_h:.3}, chi2={ov_chi2:.1})"
            ),
        ));
        if has_parse_warnings {
            signals.push((
                "elf.corrupt_sht_with_overlay".to_string(),
                8.5,
                "T1027".to_string(),
                format!(
                    "Corrupt/warning ELF section headers paired with high-entropy overlay ({overlay_len} B, H={ov_h:.3})"
                ),
            ));
        }
    }
}

/// Structurally validate a Go `.gopclntab` section header (anti-spoofing).
fn has_valid_gopclntab(
    data: &[u8],
    sections: &HashMap<String, (u32, u64, usize, usize)>,
) -> bool {
    let Some(&(_, _, off, sz)) = sections.get(".gopclntab") else {
        return false;
    };
    if sz < 16 || off.saturating_add(16) > data.len() {
        return false;
    }
    let Some(hdr) = data.get(off..off.saturating_add(16)) else {
        return false;
    };
    let (Some(m4), Some(p4), Some(p5), Some(min_lc), Some(ptr_sz), Some(tail8)) = (
        hdr.get(0..4).and_then(|s| <[u8; 4]>::try_from(s).ok()),
        hdr.get(4).copied(),
        hdr.get(5).copied(),
        hdr.get(6).copied(),
        hdr.get(7).copied(),
        hdr.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()),
    ) else {
        return false;
    };
    let magic_le = u32::from_le_bytes(m4);
    let magic_be = u32::from_be_bytes(m4);
    let is_le = matches!(magic_le, 0xffff_fff1 | 0xffff_fff0 | 0xffff_fffa | 0xffff_fffb);
    let is_be = matches!(magic_be, 0xffff_fff1 | 0xffff_fff0 | 0xffff_fffa | 0xffff_fffb);
    if (!is_le && !is_be) || p4 != 0 || p5 != 0 || !matches!(min_lc, 1 | 2 | 4) || !matches!(ptr_sz, 4 | 8) {
        return false;
    }
    let nfunc = match (is_le, ptr_sz) {
        (true, 8) => u64::from_le_bytes(tail8),
        (true, _) => u64::from(u32::from_le_bytes([
            tail8.first().copied().unwrap_or(0),
            tail8.get(1).copied().unwrap_or(0),
            tail8.get(2).copied().unwrap_or(0),
            tail8.get(3).copied().unwrap_or(0),
        ])),
        (false, 8) => u64::from_be_bytes(tail8),
        (false, _) => u64::from(u32::from_be_bytes([
            tail8.first().copied().unwrap_or(0),
            tail8.get(1).copied().unwrap_or(0),
            tail8.get(2).copied().unwrap_or(0),
            tail8.get(3).copied().unwrap_or(0),
        ])),
    };
    nfunc >= 1 && (nfunc as usize) <= sz
}

pub(super) fn analyze_elf(path: &Path, data: &[u8]) -> Stage3Result {
    let mut signals: Vec<(String, f64, String, String)> = Vec::new();
    let mut recovered_views: Vec<(String, Vec<u8>)> = Vec::new();
    let mut coverage_gaps: Vec<String> = Vec::new();

    if data.len() < 52 {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }
    let (Some(ei_class), Some(ei_data)) = (at(data, 4), at(data, 5)) else {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    };
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        coverage_gaps.push("elf:malformed_header:invalid_ident".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }
    let wide = ei_class == 2;
    let le = ei_data == 1;
    let hdr_size = if wide { 64 } else { 52 };
    if data.len() < hdr_size {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }

    let e_type = r_u16(data, 16, le).unwrap_or(0);
    let e_machine = r_u16(data, 18, le).unwrap_or(0);
    let (e_phoff_u64, e_shoff_u64, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if wide {
        (
            r_u64(data, 32, le).unwrap_or(0),
            r_u64(data, 40, le).unwrap_or(0),
            r_u16(data, 54, le).unwrap_or(0) as usize,
            r_u16(data, 56, le).unwrap_or(0) as usize,
            r_u16(data, 58, le).unwrap_or(0) as usize,
            r_u16(data, 60, le).unwrap_or(0) as usize,
            r_u16(data, 62, le).unwrap_or(0) as usize,
        )
    } else {
        (
            r_u32(data, 28, le).unwrap_or(0) as u64,
            r_u32(data, 32, le).unwrap_or(0) as u64,
            r_u16(data, 42, le).unwrap_or(0) as usize,
            r_u16(data, 44, le).unwrap_or(0) as usize,
            r_u16(data, 46, le).unwrap_or(0) as usize,
            r_u16(data, 48, le).unwrap_or(0) as usize,
            r_u16(data, 50, le).unwrap_or(0) as usize,
        )
    };
    let e_phoff = usize::try_from(e_phoff_u64).unwrap_or(usize::MAX);
    let e_shoff = usize::try_from(e_shoff_u64).unwrap_or(usize::MAX);
    let exp_phent = if wide { 56 } else { 32 };
    let exp_shent = if wide { 64 } else { 40 };
    let data_len_u64 = data.len() as u64;

    if e_phnum > 0 {
        if e_phnum > MAX_PHNUM {
            coverage_gaps.push("elf:malformed_header:e_phnum_limit".to_string());
        }
        if e_phentsize < exp_phent || e_phentsize > 256 {
            coverage_gaps.push("elf:malformed_header:e_phentsize_invalid".to_string());
        } else {
            let ph_tbl_sz = (e_phnum as u64).checked_mul(e_phentsize as u64);
            let ph_oob = e_phoff_u64 == 0
                || ph_tbl_sz
                    .and_then(|sz| e_phoff_u64.checked_add(sz))
                    .is_none_or(|end| end > data_len_u64);
            if ph_oob {
                coverage_gaps.push("elf:malformed_header:phdr_oob".to_string());
            }
        }
    }
    if e_shnum > 0 {
        if e_shnum > MAX_SHNUM {
            coverage_gaps.push("elf:malformed_header:e_shnum_limit".to_string());
        }
        if e_shentsize < exp_shent || e_shentsize > 256 {
            coverage_gaps.push("elf:malformed_header:e_shentsize_invalid".to_string());
        } else {
            let sh_tbl_sz = (e_shnum as u64).checked_mul(e_shentsize as u64);
            let sh_oob = e_shoff_u64 == 0
                || sh_tbl_sz
                    .and_then(|sz| e_shoff_u64.checked_add(sz))
                    .is_none_or(|end| end > data_len_u64);
            if sh_oob {
                coverage_gaps.push("elf:malformed_header:shdr_oob".to_string());
            }
        }
        if e_shstrndx != 0 && e_shstrndx != 0xFFFF && e_shstrndx >= e_shnum {
            coverage_gaps.push("elf:malformed_header:e_shstrndx_oob".to_string());
        }
    }
    let has_parse_warnings = !coverage_gaps.is_empty();

    // 1. Program Headers
    let mut pt_loads: Vec<PtLoad> = Vec::new();
    let mut dyn_off = 0usize;
    let mut dyn_sz = 0usize;
    let mut has_interp = false;
    let mut interp_str = String::new();
    let mut has_rwx = false;
    let mut has_exec_stack = false;
    let mut has_relro = false;
    let mut max_phdr_end = hdr_size;

    if e_phnum > 0 && e_phentsize >= exp_phent && e_phentsize <= 256 && e_phoff > 0 && e_phoff < data.len() {
        let max_fit = (data.len() - e_phoff) / e_phentsize;
        let ph_count = e_phnum.min(MAX_PHNUM).min(max_fit);
        if ph_count > 0 {
            max_phdr_end = max_phdr_end.max(e_phoff.saturating_add(ph_count * e_phentsize));
        }
        for i in 0..ph_count {
            let off = e_phoff + i * e_phentsize;
            let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if wide {
                (
                    r_u32(data, off, le).unwrap_or(0),
                    r_u32(data, off + 4, le).unwrap_or(0),
                    r_u64(data, off + 8, le).unwrap_or(0) as usize,
                    r_u64(data, off + 16, le).unwrap_or(0),
                    r_u64(data, off + 32, le).unwrap_or(0) as usize,
                    r_u64(data, off + 40, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    r_u32(data, off, le).unwrap_or(0),
                    r_u32(data, off + 24, le).unwrap_or(0),
                    r_u32(data, off + 4, le).unwrap_or(0) as usize,
                    r_u32(data, off + 8, le).unwrap_or(0) as u64,
                    r_u32(data, off + 16, le).unwrap_or(0) as usize,
                    r_u32(data, off + 20, le).unwrap_or(0) as usize,
                )
            };
            if p_filesz > 0 && p_offset <= data.len() && p_offset.saturating_add(p_filesz) <= data.len() {
                max_phdr_end = max_phdr_end.max(p_offset + p_filesz);
            }
            if p_type == PT_LOAD {
                let is_rwx = (p_flags & (PF_W | PF_X)) == (PF_W | PF_X);
                if is_rwx {
                    has_rwx = true;
                }
                pt_loads.push(PtLoad {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    is_exec: (p_flags & PF_X) != 0,
                    is_writable: (p_flags & PF_W) != 0,
                });
            } else if p_type == PT_DYNAMIC {
                dyn_off = p_offset;
                dyn_sz = p_filesz;
            } else if p_type == PT_INTERP {
                has_interp = true;
                if p_offset < data.len() && p_filesz > 0 {
                    interp_str = read_cstr(data, p_offset, p_filesz.min(256));
                }
            } else if p_type == PT_GNU_STACK && (p_flags & PF_X) != 0 {
                has_exec_stack = true;
            } else if p_type == PT_GNU_RELRO {
                has_relro = true;
            }
        }
    }

    let vaddr_to_offset = |va: u64| -> Option<usize> {
        for seg in &pt_loads {
            let end_va = seg.vaddr.saturating_add(seg.filesz as u64);
            if va >= seg.vaddr && va < end_va {
                let off = seg.offset.saturating_add((va - seg.vaddr) as usize);
                if off < data.len() {
                    return Some(off);
                }
            }
        }
        None
    };

    // 2. Section Headers
    let mut sections: HashMap<String, (u32, u64, usize, usize)> = HashMap::new();
    let mut section_entsizes: HashMap<String, usize> = HashMap::new();
    let mut max_shdr_end = hdr_size;
    let mut parsed_shnum = 0usize;
    let mut shstr_slice: &[u8] = &[];

    if e_shnum > 0 && e_shentsize >= exp_shent && e_shentsize <= 256 && e_shoff > 0 && e_shoff < data.len() {
        let max_fit = (data.len() - e_shoff) / e_shentsize;
        let sh_count = e_shnum.min(MAX_SHNUM).min(max_fit);
        if sh_count > 0 {
            max_shdr_end = max_shdr_end.max(e_shoff.saturating_add(sh_count * e_shentsize));
        }
        if e_shstrndx < sh_count {
            let s_off = e_shoff + e_shstrndx * e_shentsize;
            let (str_off_u64, str_sz_u64) = if wide {
                (
                    r_u64(data, s_off + 24, le).unwrap_or(0),
                    r_u64(data, s_off + 32, le).unwrap_or(0),
                )
            } else {
                (
                    r_u32(data, s_off + 16, le).unwrap_or(0) as u64,
                    r_u32(data, s_off + 20, le).unwrap_or(0) as u64,
                )
            };
            let str_off = usize::try_from(str_off_u64).unwrap_or(usize::MAX);
            let str_sz = usize::try_from(str_sz_u64).unwrap_or(usize::MAX);
            if str_sz_u64 > 0
                && str_off_u64
                    .checked_add(str_sz_u64)
                    .is_none_or(|end| end > data_len_u64)
            {
                coverage_gaps.push("elf:malformed_header:shstrtab_oob".to_string());
            }
            if str_off < data.len() && str_sz > 0 {
                let end = str_off.saturating_add(str_sz.min(262144)).min(data.len());
                shstr_slice = data.get(str_off..end).unwrap_or(&[]);
                if !shstr_slice.is_empty() && str_sz <= 262144 && shstr_slice.last() != Some(&0) {
                    coverage_gaps.push("elf:malformed_header:shstrtab_unterminated".to_string());
                }
            }
        }
        for i in 0..sh_count {
            let soff = e_shoff + i * e_shentsize;
            let (sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_entsize) = if wide {
                (
                    r_u32(data, soff, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 4, le).unwrap_or(0),
                    r_u64(data, soff + 8, le).unwrap_or(0),
                    r_u64(data, soff + 24, le).unwrap_or(0) as usize,
                    r_u64(data, soff + 32, le).unwrap_or(0) as usize,
                    r_u64(data, soff + 56, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    r_u32(data, soff, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 4, le).unwrap_or(0),
                    r_u32(data, soff + 8, le).unwrap_or(0) as u64,
                    r_u32(data, soff + 16, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 20, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 36, le).unwrap_or(0) as usize,
                )
            };
            parsed_shnum += 1;
            if sh_type != SHT_NOBITS && sh_size > 0 && sh_offset <= data.len() && sh_offset.saturating_add(sh_size) <= data.len() {
                max_shdr_end = max_shdr_end.max(sh_offset + sh_size);
            }
            if !shstr_slice.is_empty() {
                let name = read_cstr(shstr_slice, sh_name, 128);
                if !name.is_empty()
                    && sections.get(&name).is_none_or(|prev| prev.3 == 0 && sh_size > 0)
                {
                    sections.insert(name.clone(), (sh_type, sh_flags, sh_offset, sh_size));
                    section_entsizes.insert(name, sh_entsize);
                }
            }
        }
    }

    // Handle EM_BPF immediately
    if e_machine == EM_BPF {
        analyze_ebpf(
            data,
            le,
            &sections,
            &mut signals,
            &mut recovered_views,
            &mut coverage_gaps,
        );
        return Stage3Result {
            format: "ebpf".to_string(),
            signals,
            recovered_views,
            syscalls: Vec::new(),
            coverage_gaps,
        };
    }

    let has_symtab = sections.contains_key(".symtab");
    let mut import_count = 0usize;
    let mut export_count = 0usize;
    if let Some(&(_, _, d_off, d_sz)) = sections.get(".dynsym") {
        let min_ent = if wide { 24 } else { 16 };
        let entsz = section_entsizes.get(".dynsym").copied().unwrap_or(min_ent);
        if entsz >= min_ent && d_off < data.len() {
            let n_syms = (d_sz / entsz)
                .min(MAX_DYNSYM_SCAN)
                .min((data.len() - d_off) / entsz);
            let shndx_rel = if wide { 6 } else { 14 };
            for i in 1..n_syms {
                if let Some(shndx) = r_u16(data, d_off + i * entsz + shndx_rel, le) {
                    if shndx == 0 {
                        import_count += 1;
                    } else {
                        export_count += 1;
                    }
                }
            }
        }
    }

    // 3. PT_DYNAMIC parsing (DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_AUDIT, DT_AUXILIARY, INIT/FINI/PREINIT_ARRAY)
    if dyn_sz == 0 {
        if let Some(&(_, _, doff, dsz)) = sections.get(".dynamic") {
            dyn_off = doff;
            dyn_sz = dsz;
        }
    }
    let mut dt_needed: Vec<String> = Vec::new();
    let mut dt_rpaths: Vec<String> = Vec::new();
    let mut dt_audit_libs: Vec<String> = Vec::new();
    let mut dt_auxiliary_libs: Vec<String> = Vec::new();
    let mut _has_soname = false;
    let mut dynstr_slice: &[u8] = &[];
    let mut init_array_entries = 0usize;
    let mut init_array_va = 0u64;
    let mut init_array_sz = 0usize;
    let mut fini_array_va = 0u64;
    let mut fini_array_sz = 0usize;
    let mut preinit_array_va = 0u64;
    let mut preinit_array_sz = 0usize;
    if let Some(&(ia_type, _, _, ia_sz)) = sections.get(".init_array") {
        if ia_type != SHT_NOBITS {
            let ptr_sz = if wide { 8 } else { 4 };
            init_array_entries = ia_sz / ptr_sz;
        }
    }

    if dyn_sz > 0 && dyn_off > 0 && dyn_off < data.len() {
        let dent = if wide { 16 } else { 8 };
        let max_ents = (dyn_sz / dent)
            .min(MAX_DYN_ENTRIES)
            .min((data.len() - dyn_off) / dent);
        let mut strtab_va = 0u64;
        let mut strtab_sz = 0usize;
        let mut needed_offs: Vec<usize> = Vec::new();
        let mut rpath_offs: Vec<usize> = Vec::new();
        let mut audit_offs: Vec<usize> = Vec::new();
        let mut aux_offs: Vec<usize> = Vec::new();
        for i in 0..max_ents {
            let off = dyn_off + i * dent;
            let (tag, val) = if wide {
                (
                    r_u64(data, off, le).unwrap_or(0) as i64,
                    r_u64(data, off + 8, le).unwrap_or(0),
                )
            } else {
                (
                    r_u32(data, off, le).unwrap_or(0) as i32 as i64,
                    r_u32(data, off + 4, le).unwrap_or(0) as u64,
                )
            };
            if tag == DT_NULL {
                break;
            }
            if tag == DT_STRTAB {
                strtab_va = val;
            } else if tag == DT_STRSZ {
                strtab_sz = val as usize;
            } else if tag == DT_SONAME {
                _has_soname = true;
            } else if tag == DT_RPATH || tag == DT_RUNPATH {
                rpath_offs.push(val as usize);
            } else if tag == DT_AUDIT || tag == DT_DEPAUDIT {
                audit_offs.push(val as usize);
            } else if tag == DT_AUXILIARY {
                aux_offs.push(val as usize);
            } else if tag == DT_INIT_ARRAY {
                init_array_va = val;
            } else if tag == DT_INIT_ARRAYSZ {
                let ptr_sz = if wide { 8 } else { 4 };
                init_array_sz = val as usize;
                init_array_entries = init_array_entries.max((val as usize) / ptr_sz);
            } else if tag == DT_FINI_ARRAY {
                fini_array_va = val;
            } else if tag == DT_FINI_ARRAYSZ {
                fini_array_sz = val as usize;
            } else if tag == DT_PREINIT_ARRAY {
                preinit_array_va = val;
            } else if tag == DT_PREINIT_ARRAYSZ {
                preinit_array_sz = val as usize;
            } else if tag == DT_NEEDED {
                needed_offs.push(val as usize);
            }
        }
        let mut strtab_off = if strtab_va > 0 {
            vaddr_to_offset(strtab_va)
        } else {
            None
        };
        if strtab_off.is_none() {
            if let Some(&(_, _, ds_off, ds_sz)) = sections.get(".dynstr") {
                if ds_off < data.len() {
                    strtab_off = Some(ds_off);
                    if strtab_sz == 0 {
                        strtab_sz = ds_sz;
                    }
                }
            }
        }
        if let Some(so) = strtab_off {
            if so < data.len() {
                let cap = if strtab_sz > 0 { strtab_sz } else { 65536 }
                    .min(262144)
                    .min(data.len() - so);
                dynstr_slice = data.get(so..so + cap).unwrap_or(&[]);
                for no in needed_offs.into_iter().take(128) {
                    let s = read_cstr(dynstr_slice, no, 256);
                    if !s.is_empty() {
                        dt_needed.push(s);
                    }
                }
                for ro in rpath_offs.into_iter().take(32) {
                    let s = read_cstr(dynstr_slice, ro, 512);
                    if !s.is_empty() {
                        dt_rpaths.push(s);
                    }
                }
                for ao in audit_offs.into_iter().take(16) {
                    let s = read_cstr(dynstr_slice, ao, 512);
                    if !s.is_empty() {
                        dt_audit_libs.push(s);
                    }
                }
                for xo in aux_offs.into_iter().take(16) {
                    let s = read_cstr(dynstr_slice, xo, 512);
                    if !s.is_empty() {
                        dt_auxiliary_libs.push(s);
                    }
                }
            }
        }
    }

    // Check .init_array / .fini_array / .preinit_array pointers against executable PT_LOAD bounds
    // Skip SHT_NOBITS sections (detached GNU .debug ELFs have zero-backed metadata headers).
    let InitFiniAudit {
        array_ptr_outside_exec,
        anomalous_init_ptrs,
        anomalous_fini_ptrs,
    } = audit_init_fini_arrays(
        data, wide, le, &pt_loads, &sections, &vaddr_to_offset,
        init_array_va, init_array_sz, fini_array_va, fini_array_sz,
        preinit_array_va, preinit_array_sz,
    );
    if !anomalous_init_ptrs.is_empty() {
        signals.push((
            "elf.anomalous_init_array".to_string(),
            8.0,
            "T1574.006".to_string(),
            format!("Anomalous ELF constructor pointer(s) in init_array: {anomalous_init_ptrs:?}"),
        ));
    }
    if !anomalous_fini_ptrs.is_empty() {
        signals.push((
            "elf.anomalous_fini_array".to_string(),
            8.0,
            "T1574.006".to_string(),
            format!("Anomalous ELF destructor pointer(s) in fini_array: {anomalous_fini_ptrs:?}"),
        ));
    }

    let is_linux_host_em = matches!(e_machine, 3 | 8 | 20 | 21 | 22 | 40 | 62 | 183 | 243 | 258);
    let is_qcom_mbn_firmware = is_qcom_mbn_firmware_elf(
        data, wide, le, parsed_shnum, e_type, e_machine, has_interp, e_phoff, e_phentsize, e_phnum,
    );
    let is_com32r_exempt = |packed: bool| -> bool {
        is_com32r_exempt_elf(
            data, wide, le, e_type, e_machine, has_interp, &dt_needed, &pt_loads, dynstr_slice, packed,
        )
    };

    // Wave 3: PT_GNU_STACK RWX + DT_AUDIT/DT_AUXILIARY + out-of-exec .fini/.init/.preinit_array Fusion
    let has_dt_audit = !dt_audit_libs.is_empty();
    let has_dt_aux = !dt_auxiliary_libs.is_empty();
    let has_susp_audit_path = dt_audit_libs
        .iter()
        .chain(dt_auxiliary_libs.iter())
        .any(|p| is_suspicious_rpath_entry(p));
    let dyn_anomaly_cnt = (has_dt_audit as usize)
        + (has_dt_aux as usize)
        + (array_ptr_outside_exec as usize)
        + (has_exec_stack as usize);
    if dyn_anomaly_cnt >= 2 || (has_dt_audit && has_susp_audit_path) {
        let sev = if dyn_anomaly_cnt >= 3 || has_susp_audit_path {
            9.0
        } else {
            8.5
        };
        signals.push((
            "elf.dynamic_linker_hijack_and_execstack".to_string(),
            sev,
            "T1574.006".to_string(),
            format!(
                "ELF dynamic-linker/memory anomalies (count={dyn_anomaly_cnt}): audit={dt_audit_libs:?}, aux={dt_auxiliary_libs:?}, array_ptr_non_exec={array_ptr_outside_exec}, exec_stack={has_exec_stack}"
            ),
        ));
    } else if has_exec_stack && is_linux_host_em && !is_com32r_exempt(false) {
        let sev = if !has_symtab { 8.0 } else { 6.5 };
        signals.push((
            "elf.exec_stack_rwx".to_string(),
            sev,
            "T1027.002".to_string(),
            format!(
                "ELF requests executable stack via PT_GNU_STACK (PF_X) (stripped={})",
                !has_symtab
            ),
        ));
    }

    let mut bad_rpaths = Vec::new();
    for rp in &dt_rpaths {
        for part in rp.split(':') {
            if is_suspicious_rpath_entry(part) {
                bad_rpaths.push(part.to_string());
            }
        }
    }
    if !bad_rpaths.is_empty() {
        let has_dl = memmem::find(dynstr_slice, b"dlsym").is_some()
            || memmem::find(dynstr_slice, b"dlopen").is_some();
        let sev = if has_dl { 8.0 } else { 7.0 };
        signals.push((
            "elf.suspicious_rpath".to_string(),
            sev,
            "T1574.006".to_string(),
            format!("Suspicious ELF RPATH/RUNPATH={bad_rpaths:?} (dynamic_dl={has_dl})"),
        ));
    }

    // Wave 2 #6: Anomalous PT_INTERP (+ .init_array constructor correlation!)
    let anomalous_interp = has_interp && is_anomalous_pt_interp(&interp_str);
    if anomalous_interp {
        let writable_or_hidden = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "./", "../"]
            .iter()
            .any(|p| interp_str.starts_with(p))
            || interp_str.contains("/.");
        let sev = if writable_or_hidden && init_array_entries >= 2 {
            8.5
        } else if writable_or_hidden {
            8.0
        } else {
            7.0
        };
        signals.push((
            "elf.anomalous_pt_interp".to_string(),
            sev,
            "T1574.006".to_string(),
            format!(
                "Anomalous ELF PT_INTERP='{interp_str}' (init_array_entries={init_array_entries})"
            ),
        ));
    }

    // 4. Extension-vs-Magic Masquerade
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    if MASQ_DOC_EXTS.contains(&ext.as_str()) {
        signals.push((
            "elf.masqueraded_document_ext".to_string(),
            6.5,
            "T1036.007".to_string(),
            format!("ELF executable masquerading with document/image extension '{ext}'"),
        ));
    }

    // 5. Custom / Hidden Sections (.note.vendor, etc.) -> recovered_views
    for (sec_name, &(sh_type, _, sh_off, sh_sz)) in &sections {
        if sh_type == SHT_NOBITS || sh_sz < 16 || sh_off >= data.len() || !is_nonstandard_section(sec_name) {
            continue;
        }
        let end = sh_off.saturating_add(sh_sz.min(MAX_CUSTOM_SEC_BYTES)).min(data.len());
        let Some(sec_bytes) = data.get(sh_off..end) else {
            continue;
        };
        let raw_runs = extract_ascii_runs(sec_bytes, 8, 128);
        if !raw_runs.is_empty() {
            recovered_views.push((format!("elf_section:{sec_name}"), raw_runs.join(&b'\n')));
        }
        // Check for embedded Base64 blobs in custom sections
        if let Some(dec) = find_b64_payload_in_section(sec_bytes) {
            recovered_views.push((format!("elf_section_b64:{sec_name}"), dec.clone()));
            let low_dec: Vec<u8> = dec.iter().map(|b| b.to_ascii_lowercase()).collect();
            let ioc_toks: &[&[u8]] = &[
                b"import ", b"http://", b"https://", b".ssh/", b".aws/", b"urllib", b"curl ",
                b"/bin/sh", b"eval(", b"exec(", b"socket",
            ];
            if ioc_toks.iter().any(|&t| memmem::find(&low_dec, t).is_some()) {
                signals.push((
                    "elf.hidden_section_encoded_payload".to_string(),
                    7.5,
                    "T1027.009".to_string(),
                    format!(
                        "Base64-encoded script/IOC payload hidden in custom ELF section '{sec_name}' ({} B)",
                        dec.len()
                    ),
                ));
            }
        }
    }

    // 6. Trailing High-Entropy Overlay & PyInstaller MEI CArchive Extraction
    let elf_end = max_phdr_end.max(max_shdr_end);
    let valid_structure = !pt_loads.is_empty() || parsed_shnum > 0;
    eval_elf_overlay_and_mei(
        data, elf_end, valid_structure, has_parse_warnings, &mut signals, &mut recovered_views,
    );

    // 7. Multi-Scale Morphological Entropy & Packer Detection (incl. Localized 4 KiB Dilution!)
    let mut exec_chunks: Vec<&[u8]> = Vec::new();
    let mut exec_vma_chunks: Vec<(u64, &[u8])> = Vec::new();
    let mut all_load_chunks: Vec<&[u8]> = Vec::new();
    let mut max_expansion_ratio = 1.0f64;
    let mut exec_budget = MAX_EXEC_SCAN_BYTES;

    for seg in &pt_loads {
        if seg.filesz > 0 && seg.memsz > seg.filesz {
            let r = (seg.memsz as f64) / (seg.filesz as f64);
            if r > max_expansion_ratio {
                max_expansion_ratio = r;
            }
        }
        if seg.filesz > 0 && seg.offset < data.len() {
            let end = seg.offset.saturating_add(seg.filesz).min(data.len());
            if end > seg.offset {
                if let Some(chunk) = data.get(seg.offset..end) {
                    all_load_chunks.push(
                        chunk
                            .get(..chunk.len().min(MAX_ENTROPY_SCAN_BYTES))
                            .unwrap_or(chunk),
                    );
                    if seg.is_exec && exec_budget > 0 {
                        let take = chunk.len().min(exec_budget);
                        let exec_sl = chunk.get(..take).unwrap_or(chunk);
                        exec_chunks.push(exec_sl);
                        exec_vma_chunks.push((seg.vaddr, exec_sl));
                        exec_budget -= take;
                    }
                }
            }
        }
    }
    if exec_chunks.is_empty() {
        if let Some(&(_, _, t_off, t_sz)) = sections.get(".text") {
            if t_off < data.len() && t_sz > 0 {
                let end = t_off.saturating_add(t_sz.min(MAX_EXEC_SCAN_BYTES)).min(data.len());
                if let Some(t_sl) = data.get(t_off..end) {
                    exec_chunks.push(t_sl);
                    exec_vma_chunks.push((t_off as u64, t_sl));
                }
            }
        }
    }

    let mut exec_sample = Vec::new();
    for &c in &exec_chunks {
        let rem = MAX_ENTROPY_SCAN_BYTES.saturating_sub(exec_sample.len());
        if rem == 0 {
            break;
        }
        exec_sample.extend_from_slice(c.get(..c.len().min(rem)).unwrap_or(c));
    }
    let (exec_entropy, exec_chi2) = entropy_and_chi2(&exec_sample);

    let mut max_blk_ent = 0.0f64;
    let mut high_ent_4k_blocks = 0usize;
    let run_localized_entropy =
        (e_shnum == 0 && (e_type == 2 || e_type == 3)) || has_rwx || (!has_symtab && import_count <= 8);
    if run_localized_entropy {
        for &c in &exec_chunks {
            let (cnt, mh) = localized_high_entropy_blocks(c, 7.65, 400.0);
            high_ent_4k_blocks += cnt;
            if mh > max_blk_ent {
                max_blk_ent = mh;
            }
        }
        if has_rwx && max_blk_ent == 0.0 {
            for &c in &all_load_chunks {
                let h = max_window_entropy(c, 4096, 2048);
                if h > max_blk_ent {
                    max_blk_ent = h;
                }
            }
        }
    }

    if e_shnum == 0
        && (e_type == 2 || e_type == 3)
        && exec_sample.len() >= 4096
        && exec_entropy > 7.4
        && exec_chi2 < 650.0
    {
        signals.push((
            "elf.wiped_packer_morphology".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Wiped section headers (e_shnum=0) with high-entropy executable PT_LOAD (H={exec_entropy:.3}, chi2={exec_chi2:.1})"
            ),
        ));
    } else if high_ent_4k_blocks >= 2
        && max_blk_ent > 7.65
        && (e_shnum == 0 || has_rwx || (import_count <= 8 && (max_blk_ent - exec_entropy) >= 1.0))
    {
        signals.push((
            "elf.entropy_diluted_packed".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Localized 4 KiB high-entropy packed blocks detected despite dilution (blocks={high_ent_4k_blocks}, max_4k_H={max_blk_ent:.3}, exec_H={exec_entropy:.3}, e_shnum={e_shnum}, imports={import_count})"
            ),
        ));
    }

    if has_rwx && is_linux_host_em && !is_qcom_mbn_firmware {
        eval_rwx_and_wx_signals(
            max_blk_ent, exec_entropy, max_expansion_ratio,
            has_symtab, import_count, &is_com32r_exempt, &mut signals,
        );
    }

    let head_128k = data.get(..data.len().min(131072)).unwrap_or(data);
    if memmem::find(head_128k, b"UPX!").is_some()
        || (memmem::find(head_128k, b"UPX0").is_some() && memmem::find(head_128k, b"UPX1").is_some())
    {
        signals.push((
            "elf.upx_packed".to_string(),
            5.5,
            "T1027.002".to_string(),
            "ELF binary contains UPX packer markers".to_string(),
        ));
    }

    // 8. Multi-Arch Static Raw-Syscall Instruction Slicer (x86-64 + Trampoline/Table + IA32 compat + ARM64!)
    // Never throttle raw-syscall/XOR scans or suppress memfd_create+execve on spoofable DT_SONAME, import_count, or fake .gopclntab.
    let has_verified_rt_marker = has_valid_gopclntab(data, &sections);
    let mut syscalls: HashSet<u32> = HashSet::new();
    let mut ia32_cross_abi = false;
    if !exec_chunks.is_empty() {
        if e_machine == EM_X86_64 && wide && le {
            let back_win = if has_verified_rt_marker { 24 } else { SYSCALL_BACK_WINDOW };
            let x64_max_bytes = if has_verified_rt_marker && !has_rwx && parsed_shnum >= 10 {
                512 * 1024
            } else {
                MAX_EXEC_SCAN_BYTES
            };
            syscalls.extend(slice_x64_syscalls_ext(
                &exec_vma_chunks,
                data,
                &pt_loads,
                le,
                back_win,
                x64_max_bytes,
            ));
            // Wave 2 #2: Cross-ABI IA32 `int 0x80` inside 64-bit EM_X86_64 ELF!
            let ia32_sites = if has_verified_rt_marker { 64 } else { MAX_SYSCALL_SITES };
            let ia32_bytes = if has_verified_rt_marker { 256 * 1024 } else { MAX_EXEC_SCAN_BYTES };
            let compat = slice_ia32_syscalls(&exec_chunks, ia32_sites, ia32_bytes);
            if has_high_risk_syscall_cluster(&compat) {
                ia32_cross_abi = true;
            }
            syscalls.extend(compat);
        } else if e_machine == EM_386 && !wide && le {
            syscalls.extend(slice_ia32_syscalls(&exec_chunks, MAX_SYSCALL_SITES, MAX_EXEC_SCAN_BYTES));
        } else if e_machine == EM_AARCH64 && wide {
            // Wave 2 #3: AArch64 `svc #0` slicer!
            syscalls.extend(slice_arm64_syscalls(&exec_chunks, le));
        } else if e_machine == EM_RISCV && le {
            // RISC-V64 (`EM_RISCV = 243`) `ecall` / `a7` slicer!
            syscalls.extend(slice_riscv_syscalls(&exec_chunks));
        }
    }

    if syscalls.contains(&319) && syscalls.contains(&322) {
        signals.push((
            "elf.raw_syscall_fileless".to_string(),
            9.0,
            "T1620".to_string(),
            format!(
                "Inline raw syscalls memfd_create + execveat recovered without symbols (cross_abi_ia32={ia32_cross_abi})"
            ),
        ));
    }
    if syscalls.contains(&101) && syscalls.contains(&311) {
        signals.push((
            "elf.raw_syscall_injection".to_string(),
            9.0,
            "T1055".to_string(),
            "Inline raw syscalls ptrace + process_vm_writev recovered without symbols".to_string(),
        ));
    }
    if syscalls.contains(&321) && (syscalls.contains(&175) || syscalls.contains(&313)) {
        signals.push((
            "elf.raw_syscall_kernel_implant".to_string(),
            9.0,
            "T1014".to_string(),
            "Inline raw syscalls bpf + init_module/finit_module recovered".to_string(),
        ));
    }
    if syscalls.contains(&41)
        && syscalls.contains(&42)
        && (syscalls.contains(&33) || syscalls.contains(&292))
        && syscalls.contains(&59)
    {
        signals.push((
            "elf.raw_syscall_net_shell".to_string(),
            9.0,
            "T1059.004".to_string(),
            "Inline raw reverse-shell syscall cluster socket+connect+dup2+execve".to_string(),
        ));
    }
    if syscalls.contains(&425) && syscalls.contains(&323) {
        signals.push((
            "elf.raw_syscall_evasion_primitives".to_string(),
            9.0,
            "T1055".to_string(),
            "Inline raw stealth syscalls io_uring_setup + userfaultfd recovered".to_string(),
        ));
    }
    if syscalls.contains(&272) && syscalls.contains(&308) && syscalls.contains(&165) {
        signals.push((
            "elf.raw_syscall_container_escape".to_string(),
            9.0,
            "T1611".to_string(),
            "Inline raw namespace escape syscalls unshare+setns+mount".to_string(),
        ));
    }

    // 9. Fast O(n) Single-Byte, Rolling (+1/-1/step), and Multi-Byte (2..=8B) XOR .rodata/.data Recovery
    // + Wave 3 Algorithmic RC4-KSA / Crypto-Stub + Import-Starved High-Entropy .rodata Unknown-Threat Detector!
    let is_legit_shared_lib = e_type == 3
        && !anomalous_interp
        && anomalous_init_ptrs.is_empty()
        && anomalous_fini_ptrs.is_empty()
        && parsed_shnum >= 10
        && export_count >= 50
        && !has_rwx
        && bad_rpaths.is_empty();
    let is_legit_dynamic_runtime = (has_interp
        && !anomalous_interp
        && anomalous_init_ptrs.is_empty()
        && anomalous_fini_ptrs.is_empty()
        && parsed_shnum >= 10
        && import_count > 20
        && !has_rwx
        && bad_rpaths.is_empty())
        || is_legit_shared_lib;

    let mut starved_unknown_hi_ent_blob = false;
    let xor_targets: &[&str] = &[".rodata", ".data"];
    let xor_cap = if is_legit_dynamic_runtime && has_verified_rt_marker {
        32768
    } else {
        MAX_RODATA_XOR_BYTES
    };
    for &sec_target in xor_targets {
        if let Some(&(_, _, s_off, s_sz)) = sections.get(sec_target) {
            if s_off < data.len() && s_sz >= 16 {
                let end = s_off.saturating_add(s_sz.min(xor_cap)).min(data.len());
                let sec_slice = data.get(s_off..end).unwrap_or(&[]);
                if !has_symtab && import_count <= 12 && export_count < 50 && sec_slice.len() >= 4096 && !starved_unknown_hi_ent_blob {
                    let (blk_cnt, _) = localized_high_entropy_blocks(sec_slice, 7.70, 380.0);
                    if blk_cnt >= 1 {
                        starved_unknown_hi_ent_blob = true;
                    }
                }
                if let Some(rec) = recover_xor_rodata_all(sec_slice) {
                    match rec {
                        RodataXorRecovery::SingleByte { key, hits, text } => {
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_xor_0x{key:02x}", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_iocs".to_string(),
                                8.0,
                                "T1027".to_string(),
                                format!("Recovered single-byte XOR (0x{key:02x}) IOC strings in {sec_target}: {hits:?}"),
                            ));
                        }
                        RodataXorRecovery::Rolling {
                            seed,
                            step,
                            hits,
                            text,
                        } => {
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_rolling_xor", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_rolling_iocs".to_string(),
                                8.5,
                                "T1027".to_string(),
                                format!(
                                    "Recovered rolling XOR (seed=0x{seed:02x}, step={step}) IOC strings in {sec_target}: {hits:?}"
                                ),
                            ));
                        }
                        RodataXorRecovery::MultiByte { key, hits, text } => {
                            let kh: String = key.iter().map(|b| format!("{b:02x}")).collect();
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_multixor_0x{kh}", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_multibyte_iocs".to_string(),
                                8.5,
                                "T1027".to_string(),
                                format!(
                                    "Recovered {}-byte repeating XOR (0x{kh}) IOC strings in {sec_target}: {hits:?}",
                                    key.len()
                                ),
                            ));
                        }
                    }
                    break;
                }
            }
        }
    }

    // Wave 3 #18: Zero-IOC Algorithmic RC4-KSA / 256-Byte Permutation Loop + Import-Starvation Detector
    if starved_unknown_hi_ent_blob && !exec_chunks.is_empty() && has_rc4_ksa_morphology(&exec_chunks) {
        signals.push((
            "elf.crypto_sbox_starved_unknown".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Stripped import-starved ELF (imports={import_count}) pairs 256-byte RC4 KSA/PRGA permutation loop in .text with non-standard high-entropy .rodata/.data blob"
            ),
        ));
    }

    // 10. Zero-Copy Multi-Runtime Detection (Go, Rust, Nim, Zig, Node.js SEA / pkg)
    let mut rt_slices: Vec<&[u8]> = Vec::with_capacity(4);
    for rsec in [".gopclntab", ".go.buildinfo", ".rodata", ".data"] {
        if let Some(&(_, _, s_off, s_sz)) = sections.get(rsec) {
            if s_off < data.len() && s_sz > 0 {
                let end = s_off.saturating_add(s_sz.min(512 * 1024)).min(data.len());
                if let Some(sl) = data.get(s_off..end) {
                    rt_slices.push(sl);
                }
            }
        }
    }
    if rt_slices.is_empty() {
        rt_slices.push(data.get(..data.len().min(512 * 1024)).unwrap_or(data));
    }

    let mut is_go = has_verified_rt_marker;
    let mut is_rust = false;
    let mut is_nim_zig = false;
    let mut is_node_sea = sections.contains_key("NODE_SEA_BLOB");
    for &sl in &rt_slices {
        for mat in rt_detect_ac().find_iter(sl) {
            let pid = mat.pattern().as_usize();
            if pid <= 5 {
                is_go = true;
            } else if pid <= 9 {
                is_rust = true;
            } else if pid <= 19 {
                is_nim_zig = true;
            } else {
                is_node_sea = true;
            }
        }
    }

    if is_node_sea {
        let mut js_runs: Vec<Vec<u8>> = Vec::new();
        for &sl in &rt_slices {
            js_runs.extend(extract_ascii_runs(sl, 8, 256));
        }
        if !js_runs.is_empty() {
            recovered_views.push(("nodejs_sea_snapshot".to_string(), js_runs.join(&b'\n')));
        }
    }

    if is_go || is_rust || is_nim_zig {
        let total_rt: usize = rt_slices.iter().map(|s| s.len()).sum();
        let mut rt_low = Vec::with_capacity(total_rt.min(512 * 1024));
        for &sl in &rt_slices {
            let rem = (512 * 1024usize).saturating_sub(rt_low.len());
            if rem == 0 {
                break;
            }
            if !rt_low.is_empty() {
                rt_low.push(0);
            }
            for &b in sl.get(..sl.len().min(rem)).unwrap_or(sl) {
                rt_low.push(b.to_ascii_lowercase());
            }
        }
        let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
        let imds_hits: Vec<&str> = IMDS_MARKERS_LOWER
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();

        if is_go {
            let go_exec: Vec<&str> = [b"syscall.rawsyscall".as_slice(), b"syscall.syscall6", b"os/exec"]
                .iter()
                .filter(|&&m| memmem::find(&rt_low, m).is_some())
                .map(|&m| std::str::from_utf8(m).unwrap_or(""))
                .collect();
            let go_net: Vec<&str> = [b"net/http".as_slice(), b"(*client).do", b"http.post", b"net.dial"]
                .iter()
                .filter(|&&m| memmem::find(&rt_low, m).is_some())
                .map(|&m| std::str::from_utf8(m).unwrap_or(""))
                .collect();
            let has_url = memmem::find(&rt_low, b"http://").is_some()
                || memmem::find(&rt_low, b"https://").is_some();
            // Wave 1 + Wave 2 #5: detect both exec+net+cred AND exec-less net/http + private cred + URL/multi-cred!
            let exec_less_stealer = !go_net.is_empty()
                && !cred_hits.is_empty()
                && (cred_hits.len() + imds_hits.len() >= 2 || (has_url && import_count <= 20));
            if ((!cred_hits.is_empty() || !imds_hits.is_empty())
                && (go_exec.contains(&"syscall.rawsyscall")
                    || (!go_exec.is_empty() && !go_net.is_empty())))
                || exec_less_stealer
            {
                signals.push((
                    "elf.go_implant_capabilities".to_string(),
                    7.5,
                    "T1059".to_string(),
                    format!(
                        "Go binary combines exec={go_exec:?}, net={go_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }

        if is_rust {
            let rs_exec: Vec<&str> = [
                b"command::spawn".as_slice(),
                b"command::new",
                b"std::process::command",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            let rs_net: Vec<&str> = [
                b"ureq::".as_slice(),
                b"reqwest::",
                b"hyper::",
                b"tcpstream::connect",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            if (!cred_hits.is_empty() || !imds_hits.is_empty())
                && ((!rs_exec.is_empty() && !rs_net.is_empty())
                    || (cred_hits.len() + imds_hits.len() >= 2
                        && (!rs_exec.is_empty() || !rs_net.is_empty())))
            {
                signals.push((
                    "elf.rust_implant_capabilities".to_string(),
                    7.5,
                    "T1059".to_string(),
                    format!(
                        "Rust binary combines exec={rs_exec:?}, net={rs_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }
        if is_nim_zig {
            let nz_exec: Vec<&str> = [
                b"execcmdex".as_slice(),
                b"startprocess",
                b"stdlib_osproc",
                b"std.os.linux.syscall",
                b"std.process.child",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            let nz_net: Vec<&str> = [
                b"newhttpclient".as_slice(),
                b"postcontent",
                b"stdlib_httpclient",
                b"std.http.client",
                b"http://",
                b"https://",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            if (!cred_hits.is_empty() || !imds_hits.is_empty())
                && ((!nz_exec.is_empty() && !nz_net.is_empty())
                    || (cred_hits.len() + imds_hits.len() >= 2
                        && (!nz_exec.is_empty() || !nz_net.is_empty())))
            {
                signals.push((
                    "elf.nim_zig_implant_capabilities".to_string(),
                    8.0,
                    "T1059".to_string(),
                    format!(
                        "Nim/Zig binary combines exec={nz_exec:?}, net={nz_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }
    }

    // 11. Calibrated In-Memory Execution & Linker Interposition Checks
    // Never suppress memfd_create + execve on spoofable DT_SONAME, ASCII markers, or empty .gopclntab.
    if syscalls.contains(&319)
        && syscalls.contains(&59)
        && !syscalls.contains(&322)
        && !has_verified_rt_marker
    {
        signals.push((
            "elf.raw_syscall_fileless".to_string(),
            9.0,
            "T1620".to_string(),
            format!(
                "Inline raw syscalls memfd_create + execve recovered without symbols (cross_abi_ia32={ia32_cross_abi})"
            ),
        ));
    }
    if syscalls.contains(&319)
        && syscalls.contains(&41)
        && syscalls.contains(&42)
        && !syscalls.contains(&322)
        && !has_symtab
        && !has_interp
        && !has_verified_rt_marker
    {
        signals.push((
            "elf.raw_syscall_fileless_net".to_string(),
            8.5,
            "T1620".to_string(),
            "Stripped static ELF combines inline raw syscalls memfd_create + socket + connect".to_string(),
        ));
    }

    let has_build_id = sections.contains_key(".note.gnu.build-id");
    let has_dlsym = !dynstr_slice.is_empty()
        && (memmem::find(dynstr_slice, b"\0dlsym\0").is_some()
            || dynstr_slice.starts_with(b"dlsym\0"));
    if has_dlsym && (!is_legit_shared_lib || has_exec_stack || !has_relro) {
        let mut rodata_hook_hits: Vec<&str> = Vec::new();
        let hook_targets: &[(&[u8], &str)] = &[
            (b"getdents64\0", "getdents64"),
            (b"getdents\0", "getdents"),
            (b"readdir64\0", "readdir64"),
            (b"readdir\0", "readdir"),
            (b"openat64\0", "openat64"),
            (b"openat\0", "openat"),
            (b"pam_authenticate\0", "pam_authenticate"),
            (b"pam_sm_authenticate\0", "pam_sm_authenticate"),
        ];
        if let Some(&(_, _, ro_off, ro_sz)) = sections.get(".rodata") {
            if ro_off < data.len() && ro_sz > 0 {
                let end = ro_off.saturating_add(ro_sz.min(262144)).min(data.len());
                let ro_sl = data.get(ro_off..end).unwrap_or(&[]);
                for &(needle, label) in hook_targets {
                    if let Some(pos) = memmem::find(ro_sl, needle) {
                        if pos == 0 || ro_sl.get(pos - 1) == Some(&0) {
                            rodata_hook_hits.push(label);
                        }
                    }
                }
            }
        }
        let has_rtld_next_pattern = exec_chunks.iter().any(|c| {
            let cap = c.get(..c.len().min(65536)).unwrap_or(c);
            memmem::find(cap, b"\x48\xc7\xc7\xff\xff\xff\xff").is_some()
                || memmem::find(cap, b"\x48\x83\xcf\xff").is_some()
        }) || memmem::find(dynstr_slice, b"RTLD_NEXT").is_some();

        if rodata_hook_hits.len() >= 2
            && (has_rtld_next_pattern || has_exec_stack || !has_relro || !has_build_id)
        {
            signals.push((
                "elf.rtld_next_interposition".to_string(),
                8.5,
                "T1574.006".to_string(),
                format!(
                    "ELF shared object combines dlsym interposition with hooked targets {rodata_hook_hits:?} (rtld_next={has_rtld_next_pattern}, exec_stack={has_exec_stack}, relro={has_relro}, build_id={has_build_id})"
                ),
            ));
        }
    }

    let has_inmem_dyn_import = dynsym_has_inmem_import(data, &sections, &section_entsizes, dynstr_slice, wide, le);
    let is_hardened_so_rodata_safe = is_hardened_shared_lib_rodata_safe(
        e_type, parsed_shnum, has_relro, has_build_id, has_rwx, has_exec_stack,
        anomalous_interp, &anomalous_init_ptrs, &anomalous_fini_ptrs, &bad_rpaths,
        dt_needed.len(), import_count, export_count, has_inmem_dyn_import, &syscalls,
    );
    if !is_legit_dynamic_runtime && !is_hardened_so_rodata_safe {
        maybe_push_inmem_loader_signal(data, &mut signals);
    }

    let mut sc_vec: Vec<u32> = syscalls.into_iter().collect();
    sc_vec.sort_unstable();

    Stage3Result {
        format: "elf".to_string(),
        signals,
        recovered_views,
        syscalls: sc_vec,
        coverage_gaps,
    }
}

fn dynsym_has_inmem_import(
    data: &[u8],
    sections: &HashMap<String, (u32, u64, usize, usize)>,
    section_entsizes: &HashMap<String, usize>,
    dynstr_slice: &[u8],
    wide: bool,
    le: bool,
) -> bool {
    if dynstr_slice.is_empty() {
        return false;
    }
    let Some(&(_, _, d_off, d_sz)) = sections.get(".dynsym") else {
        return false;
    };
    let min_ent = if wide { 24 } else { 16 };
    let entsz = section_entsizes.get(".dynsym").copied().unwrap_or(min_ent);
    if entsz < min_ent || d_off >= data.len() {
        return false;
    }
    let n_syms = (d_sz / entsz)
        .min(MAX_DYNSYM_SCAN)
        .min((data.len() - d_off) / entsz);
    let shndx_rel = if wide { 6 } else { 14 };
    (1..n_syms).any(|i| {
        let base = d_off + i * entsz;
        if r_u16(data, base + shndx_rel, le) != Some(0) {
            return false;
        }
        let Some(st_name) = r_u32(data, base, le) else {
            return false;
        };
        let sym = read_cstr(dynstr_slice, st_name as usize, 64);
        matches!(sym.as_str(), "memfd_create" | "execveat" | "fexecve")
    })
}

#[allow(clippy::too_many_arguments)]
fn is_hardened_shared_lib_rodata_safe(
    e_type: u16,
    parsed_shnum: usize,
    has_relro: bool,
    has_build_id: bool,
    has_rwx: bool,
    has_exec_stack: bool,
    anomalous_interp: bool,
    anomalous_init_ptrs: &[String],
    anomalous_fini_ptrs: &[String],
    bad_rpaths: &[String],
    dt_needed_count: usize,
    import_count: usize,
    export_count: usize,
    has_inmem_dyn_import: bool,
    syscalls: &HashSet<u32>,
) -> bool {
    let has_inmem_raw_sc = [319u32, 322, 356, 358, 279, 281]
        .iter()
        .any(|id| syscalls.contains(id));
    e_type == 3
        && parsed_shnum >= 10
        && has_relro
        && has_build_id
        && !has_rwx
        && !has_exec_stack
        && !anomalous_interp
        && anomalous_init_ptrs.is_empty()
        && anomalous_fini_ptrs.is_empty()
        && bad_rpaths.is_empty()
        && dt_needed_count >= 1
        && import_count >= 15
        && export_count >= 15
        && !has_inmem_dyn_import
        && !has_inmem_raw_sc
}

fn maybe_push_inmem_loader_signal(
    data: &[u8],
    signals: &mut Vec<(String, f64, String, String)>,
) {
    let body = data.get(..data.len().min(512 * 1024)).unwrap_or(data);
    let body_low: Vec<u8> = body.iter().map(|b| b.to_ascii_lowercase()).collect();
    if memmem::find(&body_low, b"memfd_create").is_some()
        && (memmem::find(&body_low, b"execveat").is_some()
            || memmem::find(&body_low, b"fexecve").is_some()
            || memmem::find(&body_low, b"/proc/self/fd/").is_some())
    {
        signals.push((
            "elf.in_memory_exec_loader".to_string(),
            8.0,
            "T1620".to_string(),
            "Non-standard/starved ELF contains memfd_create + execveat/fexecve//proc/self/fd/ indicators"
                .to_string(),
        ));
    }
}

pub(super) fn find_b64_payload_in_section(sec: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0usize;
    let n = sec.len();
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    while i < n {
        if at(sec, i).is_some_and(is_b64) {
            let start = i;
            while i < n && at(sec, i).is_some_and(is_b64) && (i - start) < 131072 {
                i += 1;
            }
            let cand = sec.get(start..i).unwrap_or(&[]);
            if cand.len() >= 32 && cand.len() % 4 != 1 {
                if let Some(dec) = decode_b64_strict(cand) {
                    if dec.len() >= 16 {
                        let ok = dec
                            .iter()
                            .filter(|&&b| matches!(b, 9 | 10 | 13) || (32..=126).contains(&b))
                            .count();
                        if (ok as f64 / dec.len() as f64) >= 0.85 {
                            return Some(dec);
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

pub(super) fn decode_b64_strict(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = [0u8; 4];
    let mut idx = 0usize;
    let mut pad = 0usize;
    for &b in input {
        if b == b'=' {
            pad += 1;
            if let Some(slot) = buf.get_mut(idx) {
                *slot = 0;
            }
            idx += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            if let Some(slot) = buf.get_mut(idx) {
                *slot = v;
            }
            idx += 1;
        }
        if idx == 4 {
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if pad < 2 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
            }
            if pad < 1 {
                out.push((buf[2] << 6) | buf[3]);
            }
            idx = 0;
            pad = 0;
        }
    }
    if idx >= 2 {
        out.push((buf[0] << 2) | (buf[1] >> 4));
        if idx >= 3 {
            out.push((buf[1] << 4) | (buf[2] >> 2));
        }
    }
    Some(out)
}


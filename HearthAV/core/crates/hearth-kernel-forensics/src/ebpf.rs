//! Persistent & embedded eBPF (`EM_BPF`, `e_machine == 247`) static rootkit analyzer
//! and user-space ELF `.rodata`/`.data` libbpf skeleton carver (raw, gzip/zlib/xz/zstd
//! compressed, and single-byte XOR obfuscated).

use crate::codecs::{
    decompress_single_blob, decompress_zlib_bounded, parse_zstd_frame_boundary, MAGIC_XZ, MAGIC_ZSTD,
};
use crate::elf::{
    estimate_embedded_elf_size, is_em_bpf_header, parse_elf_structure, read_cstr_bounded,
    ELF_MAGIC, EM_BPF, SHF_EXECINSTR, SHT_NOBITS, SHT_PROGBITS,
};
use crate::types::{
    sha256_hex, ForensicReport, ReportBuilder, Severity, Verdict, MAX_CARVE_DECOMP_BYTES,
    MAX_LKM_DECOMPRESSED_BYTES, MAX_RATIO,
};
use memchr::memmem;
use regex::bytes::Regex as BytesRegex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub fn bpf_helper_name(id: i32) -> String {
    match id {
        1 => "bpf_map_lookup_elem".to_string(),
        2 => "bpf_map_update_elem".to_string(),
        3 => "bpf_map_delete_elem".to_string(),
        4 => "bpf_probe_read".to_string(),
        5 => "bpf_ktime_get_ns".to_string(),
        6 => "bpf_trace_printk".to_string(),
        7 => "bpf_get_prandom_u32".to_string(),
        8 => "bpf_get_smp_processor_id".to_string(),
        9 => "bpf_skb_store_bytes".to_string(),
        10 => "bpf_l3_csum_replace".to_string(),
        11 => "bpf_l4_csum_replace".to_string(),
        12 => "bpf_tail_call".to_string(),
        13 => "bpf_clone_redirect".to_string(),
        14 => "bpf_get_current_pid_tgid".to_string(),
        15 => "bpf_get_current_uid_gid".to_string(),
        16 => "bpf_get_current_comm".to_string(),
        17 => "bpf_get_cgroup_classid".to_string(),
        18 => "bpf_skb_vlan_push".to_string(),
        19 => "bpf_skb_vlan_pop".to_string(),
        20 => "bpf_skb_get_tunnel_key".to_string(),
        21 => "bpf_skb_set_tunnel_key".to_string(),
        22 => "bpf_perf_event_read".to_string(),
        23 => "bpf_redirect".to_string(),
        25 => "bpf_perf_event_output".to_string(),
        26 => "bpf_skb_load_bytes".to_string(),
        35 => "bpf_get_current_task".to_string(),
        36 => "bpf_probe_write_user".to_string(),
        44 => "bpf_xdp_adjust_head".to_string(),
        45 => "bpf_probe_read_str".to_string(),
        58 => "bpf_override_return".to_string(),
        65 => "bpf_xdp_adjust_tail".to_string(),
        109 => "bpf_send_signal".to_string(),
        112 => "bpf_probe_read_user".to_string(),
        113 => "bpf_probe_read_kernel".to_string(),
        114 => "bpf_probe_read_user_str".to_string(),
        115 => "bpf_probe_read_kernel_str".to_string(),
        117 => "bpf_send_signal_thread".to_string(),
        130 => "bpf_ringbuf_output".to_string(),
        131 => "bpf_ringbuf_reserve".to_string(),
        132 => "bpf_ringbuf_submit".to_string(),
        133 => "bpf_ringbuf_discard".to_string(),
        148 => "bpf_copy_from_user".to_string(),
        195 => "bpf_copy_from_user_task".to_string(),
        other => format!("bpf_helper_{other}"),
    }
}

#[inline]
fn is_high_risk_helper(id: i32) -> bool {
    matches!(id, 36 | 58 | 109 | 117 | 148)
}

#[inline]
fn is_critical_tamper_helper(id: i32) -> bool {
    matches!(id, 36 | 58)
}

#[inline]
fn is_net_tamper_helper(id: i32) -> bool {
    matches!(id, 9 | 17 | 44 | 65)
}

const BPF_HIGH_RISK_SEC_PREFIXES: &[&str] = &[
    "fentry/",
    "fentry.s/",
    "fexit/",
    "fexit.s/",
    "fmod_ret/",
    "fmod_ret.s/",
    "kprobe/",
    "kretprobe/",
    "uprobe/",
    "uretprobe/",
    "ksyscall/",
    "kretsyscall/",
    "lsm/",
    "lsm.s/",
    "tracepoint/syscalls/",
];

const BPF_NETWORK_SEC_PREFIXES: &[&str] = &[
    "xdp",
    "tc",
    "tcx/",
    "classifier",
    "action",
    "cgroup/",
    "cgroup_skb/",
    "sockops",
    "sk_msg",
    "sk_skb",
    "sk_lookup",
    "socket",
];

const BPF_OBS_SEC_PREFIXES: &[&str] = &[
    "tracepoint/",
    "raw_tp/",
    "raw_tracepoint/",
    "perf_event",
    "iter/",
];

const BPF_NON_CODE_SECS: &[&str] = &[
    "license",
    ".maps",
    "maps",
    ".btf",
    ".btf.ext",
    ".comment",
    ".eh_frame",
    ".symtab",
    ".strtab",
    ".shstrtab",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BpfSectionClass {
    HighRiskAttach,
    NetworkFilter,
    Observability,
}

fn classify_bpf_section(sec_name: &str) -> Option<BpfSectionClass> {
    let low = sec_name.to_ascii_lowercase();
    for p in BPF_HIGH_RISK_SEC_PREFIXES {
        if low.starts_with(p) {
            return Some(BpfSectionClass::HighRiskAttach);
        }
    }
    if matches!(
        low.as_str(),
        "fentry" | "fexit" | "fmod_ret" | "kprobe" | "kretprobe" | "lsm"
    ) {
        return Some(BpfSectionClass::HighRiskAttach);
    }
    if low.starts_with("raw_tp/sys_") || low.starts_with("raw_tracepoint/sys_") {
        return Some(BpfSectionClass::HighRiskAttach);
    }
    for p in BPF_NETWORK_SEC_PREFIXES {
        if low == *p
            || (p.ends_with('/') && low.starts_with(p))
            || low.starts_with(&format!("{p}/"))
            || low.starts_with(&format!("{p}."))
        {
            return Some(BpfSectionClass::NetworkFilter);
        }
    }
    for p in BPF_OBS_SEC_PREFIXES {
        if low.starts_with(p) {
            return Some(BpfSectionClass::Observability);
        }
    }
    None
}

fn looks_like_known_prog_prefix(low: &str) -> bool {
    BPF_HIGH_RISK_SEC_PREFIXES.iter().any(|p| low.starts_with(p))
        || BPF_NETWORK_SEC_PREFIXES.iter().any(|p| low.starts_with(p))
        || BPF_OBS_SEC_PREFIXES.iter().any(|p| low.starts_with(p))
        || low.starts_with("seccomp")
        || low.starts_with("struct_ops")
}

fn is_spoofed_bpf_extension(name: &str) -> bool {
    if name.is_empty() || name.starts_with('<') {
        return false;
    }
    let norm = name.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        return false;
    }
    let low = base.to_ascii_lowercase();
    if let Some(dot) = low.rfind('.') {
        let ext = low.get(dot..).unwrap_or("");
        if matches!(ext, ".o" | ".bpf" | ".ebpf" | ".elf" | ".ko") {
            return false;
        }
        return !ext.is_empty();
    }
    const SUSP_DIRS: &[&str] = &[
        "/var/cache/",
        "var/cache/",
        "/usr/share/",
        "usr/share/",
        "/tmp/",
        "tmp/",
        "/var/tmp/",
        "var/tmp/",
        "/dev/shm/",
    ];
    SUSP_DIRS
        .iter()
        .any(|s| norm.contains(s) || norm.starts_with(s))
}

#[derive(Debug, Clone)]
struct BpfHelperCall {
    section: String,
    offset: usize,
    helper_id: i32,
    helper_name: String,
}

impl BpfHelperCall {
    fn to_json(&self) -> Value {
        json!({
            "section": self.section,
            "offset": self.offset,
            "helper_id": self.helper_id,
            "helper_name": self.helper_name,
        })
    }
}

/// Decode EVERY 8-byte eBPF instruction in a section (including dead/unreachable branches)
/// to extract all `BPF_CALL` (`opcode == 0x85`, `src_reg == 0`) helper invocations.
fn decode_bpf_calls(sec_name: &str, sec_bytes: &[u8], is_le: bool) -> Vec<BpfHelperCall> {
    let mut calls = Vec::new();
    let n = sec_bytes.len();
    let mut off = 0usize;
    while off.saturating_add(8) <= n {
        let Some(&opcode) = sec_bytes.get(off) else {
            break;
        };
        let Some(&regs) = sec_bytes.get(off + 1) else {
            break;
        };
        let src_reg = if is_le { (regs >> 4) & 0x0F } else { regs & 0x0F };

        // Skip 16-byte wide LD_IMM64 (0x18) instruction
        if opcode == 0x18
            && off.saturating_add(16) <= n
            && sec_bytes.get(off + 8).copied() == Some(0x00)
        {
            off += 16;
            continue;
        }

        if opcode == 0x85 && src_reg == 0 {
            if let Some(imm_slice) = sec_bytes.get(off + 4..off + 8) {
                if let Ok(arr) = <[u8; 4]>::try_from(imm_slice) {
                    let helper_id = if is_le {
                        i32::from_le_bytes(arr)
                    } else {
                        i32::from_be_bytes(arr)
                    };
                    calls.push(BpfHelperCall {
                        section: sec_name.to_string(),
                        offset: off,
                        helper_id,
                        helper_name: bpf_helper_name(helper_id),
                    });
                }
            }
        }
        off += 8;
    }
    calls
}

fn hidden_target_regex() -> Option<&'static BytesRegex> {
    static RE: OnceLock<Option<BytesRegex>> = OnceLock::new();
    RE.get_or_init(|| {
        BytesRegex::new(
            r"(?:fmod_ret(?:\.s)?|fentry(?:\.s)?|fexit(?:\.s)?|kprobe|kretprobe|lsm(?:\.s)?|raw_tp/sys_|raw_tracepoint/sys_|tracepoint/syscalls)[/A-Za-z0-9_.\-]{1,64}",
        )
        .ok()
    })
    .as_ref()
}

/// Static analyzer for standalone or embedded `EM_BPF` (`e_machine == 247`) objects.
pub fn analyze_ebpf_bytes(
    data: &[u8],
    display_name: &str,
    embedded: bool,
    check_extension: bool,
) -> ForensicReport {
    let mut rep = ReportBuilder::new(display_name, "ebpf");
    rep.metadata
        .insert("sha256".to_string(), Value::String(sha256_hex(data)));
    rep.metadata.insert("size".to_string(), json!(data.len()));
    rep.metadata.insert("embedded".to_string(), json!(embedded));

    let elf = match parse_elf_structure(data) {
        Ok(e) => e,
        Err(exc) => {
            rep.add_gap(
                "RESILIENCE_ELF_MALFORMED_HEADER",
                format!("Malformed or truncated eBPF ELF header: {exc}"),
                json!({ "error": exc.to_string(), "size": data.len() }),
                &[],
                None,
            );
            return rep.build();
        }
    };

    if elf.e_machine != EM_BPF {
        rep.metadata.insert("is_ebpf".to_string(), json!(false));
        rep.metadata
            .insert("e_machine".to_string(), json!(elf.e_machine));
        return rep.build();
    }

    rep.metadata.insert("is_ebpf".to_string(), json!(true));

    let mut license_str = String::new();
    let mut has_maps = false;
    let mut has_btf = false;
    let mut high_risk_sections: BTreeSet<String> = BTreeSet::new();
    let mut network_sections: BTreeSet<String> = BTreeSet::new();
    let mut observability_sections: BTreeSet<String> = BTreeSet::new();
    let mut custom_hidden_sections: BTreeSet<String> = BTreeSet::new();
    let mut hidden_attach_targets: BTreeSet<String> = BTreeSet::new();
    let mut all_helper_calls: Vec<BpfHelperCall> = Vec::new();
    let mut high_risk_helpers_found: Vec<BpfHelperCall> = Vec::new();
    let mut net_tamper_helpers_found: Vec<BpfHelperCall> = Vec::new();

    for sec in &elf.sections {
        if sec.name.is_empty() || sec.sh_type == SHT_NOBITS {
            continue;
        }
        let sec_data = data
            .get(sec.offset..sec.offset.saturating_add(sec.size))
            .unwrap_or(&[]);
        let low_s = sec.name.to_ascii_lowercase();

        if sec.name == "license" {
            license_str = read_cstr_bounded(sec_data, 0, 256);
            continue;
        }
        if sec.name == ".maps" || sec.name == "maps" {
            has_maps = true;
            continue;
        }
        if sec.name == ".BTF" || sec.name == ".BTF.ext" {
            has_btf = true;
            continue;
        }
        if low_s.starts_with(".rodata") || low_s.starts_with(".data") {
            let scan_slice = sec_data.get(..sec_data.len().min(256 * 1024)).unwrap_or(&[]);
            if let Some(re) = hidden_target_regex() {
                for m in re.find_iter(scan_slice) {
                    hidden_attach_targets.insert(String::from_utf8_lossy(m.as_bytes()).into_owned());
                }
            }
            continue;
        }

        let sec_class = classify_bpf_section(&sec.name);
        match sec_class {
            Some(BpfSectionClass::HighRiskAttach) => {
                high_risk_sections.insert(sec.name.clone());
            }
            Some(BpfSectionClass::NetworkFilter) => {
                network_sections.insert(sec.name.clone());
            }
            Some(BpfSectionClass::Observability) => {
                observability_sections.insert(sec.name.clone());
            }
            None => {}
        }

        let is_exec = (sec.flags & SHF_EXECINSTR) != 0;
        let looks_like_prog = sec_class.is_some() || looks_like_known_prog_prefix(&low_s);
        let is_custom_prog_candidate = sec.sh_type == SHT_PROGBITS
            && !looks_like_prog
            && !BPF_NON_CODE_SECS.contains(&low_s.as_str())
            && !low_s.starts_with(".rel")
            && !low_s.starts_with(".rela")
            && !low_s.starts_with(".note")
            && !low_s.starts_with(".debug")
            && !low_s.starts_with(".llvm")
            && !low_s.starts_with(".bss")
            && sec_data.len() >= 8
            && sec_data.len().is_multiple_of(8);

        if (is_exec || looks_like_prog || is_custom_prog_candidate) && sec_data.len() >= 8 {
            let calls = decode_bpf_calls(&sec.name, sec_data, elf.is_le);
            let mut sec_has_high = false;
            for c in calls {
                if is_high_risk_helper(c.helper_id) {
                    high_risk_helpers_found.push(c.clone());
                    sec_has_high = true;
                } else if is_net_tamper_helper(c.helper_id) {
                    net_tamper_helpers_found.push(c.clone());
                }
                all_helper_calls.push(c);
            }
            if is_custom_prog_candidate && sec_has_high {
                custom_hidden_sections.insert(sec.name.clone());
            }
        }
    }

    let hr_secs_vec: Vec<String> = high_risk_sections.iter().cloned().collect();
    let net_secs_vec: Vec<String> = network_sections.iter().cloned().collect();
    let obs_secs_vec: Vec<String> = observability_sections.iter().cloned().collect();
    let cust_secs_vec: Vec<String> = custom_hidden_sections.iter().cloned().collect();
    let hidden_tgts_vec: Vec<String> = hidden_attach_targets.iter().cloned().collect();

    rep.metadata.insert(
        "ebpf".to_string(),
        json!({
            "license": license_str,
            "has_maps": has_maps,
            "has_btf": has_btf,
            "high_risk_sections": hr_secs_vec,
            "network_sections": net_secs_vec,
            "observability_sections": obs_secs_vec,
            "custom_hidden_sections": cust_secs_vec,
            "hidden_attach_targets": hidden_tgts_vec,
            "helper_calls": all_helper_calls.iter().map(BpfHelperCall::to_json).collect::<Vec<_>>(),
        }),
    );

    if check_extension && !embedded && is_spoofed_bpf_extension(display_name) {
        let tgt = rep.target.clone();
        rep.add_finding(
            "EBPF_EXTENSION_SPOOFED",
            Severity::High,
            "ebpf",
            format!("EM_BPF object uses disguised/non-standard filename extension: {tgt}"),
            json!({ "path": tgt, "e_machine": EM_BPF }),
            &["BPF_DISGUISED_EXTENSION", "BPF_OBJECT_DETECTED"],
            None,
        );
    }

    if !hr_secs_vec.is_empty() {
        rep.add_finding(
            "BPF_HIGH_RISK_ATTACH_SECTION",
            Severity::High,
            "ebpf",
            format!(
                "EM_BPF object defines high-risk kernel hook attach section(s): {}",
                hr_secs_vec.join(", ")
            ),
            json!({ "sections": hr_secs_vec, "license": license_str }),
            &["BPF_OBJECT_DETECTED"],
            None,
        );
    }

    if !cust_secs_vec.is_empty() {
        rep.add_finding(
            "BPF_CUSTOM_SECTION_HIDDEN_HOOK",
            Severity::Critical,
            "ebpf",
            format!(
                "EM_BPF object hides active-tampering bytecode in non-standard section(s): {}",
                cust_secs_vec.join(", ")
            ),
            json!({
                "sections": cust_secs_vec,
                "hidden_attach_targets": hidden_tgts_vec,
                "license": license_str,
            }),
            &["BPF_HIGH_RISK_ATTACH_SECTION", "BPF_OBJECT_DETECTED"],
            None,
        );
    }

    if !net_secs_vec.is_empty() {
        let sev = if net_tamper_helpers_found.is_empty() {
            Severity::Medium
        } else {
            Severity::High
        };
        rep.add_finding(
            "BPF_NETWORK_FILTER_SECTION",
            sev,
            "ebpf",
            format!(
                "EM_BPF object defines network/cgroup packet-filtering section(s): {}",
                net_secs_vec.join(", ")
            ),
            json!({
                "sections": net_secs_vec,
                "net_tamper_helpers": net_tamper_helpers_found.iter().map(BpfHelperCall::to_json).collect::<Vec<_>>(),
            }),
            &["BPF_OBJECT_DETECTED"],
            None,
        );
    }

    if !high_risk_helpers_found.is_empty() {
        let has_critical = high_risk_helpers_found
            .iter()
            .any(|h| is_critical_tamper_helper(h.helper_id));
        let helper_ids: Vec<i32> = high_risk_helpers_found
            .iter()
            .map(|h| h.helper_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let helper_names: Vec<String> = high_risk_helpers_found
            .iter()
            .map(|h| h.helper_name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        rep.add_finding(
            "BPF_WRITE_USER_OR_OVERRIDE_HELPER",
            if has_critical {
                Severity::Critical
            } else {
                Severity::High
            },
            "ebpf",
            format!(
                "EM_BPF bytecode invokes active-tampering helper(s): {} (IDs {:?})",
                helper_names.join(", "),
                helper_ids
            ),
            json!({
                "helper_ids": helper_ids,
                "helper_names": helper_names,
                "invocations": high_risk_helpers_found.iter().map(BpfHelperCall::to_json).collect::<Vec<_>>(),
            }),
            &[
                "EBPF_TAMPERING_HELPER",
                "BPF_HIGH_RISK_HELPER_CALL",
                "BPF_OBJECT_DETECTED",
            ],
            None,
        );
    }

    if !net_tamper_helpers_found.is_empty() && !net_secs_vec.is_empty() {
        let helper_ids: Vec<i32> = net_tamper_helpers_found
            .iter()
            .map(|h| h.helper_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let helper_names: Vec<String> = net_tamper_helpers_found
            .iter()
            .map(|h| h.helper_name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        rep.add_finding(
            "EBPF_COVERT_PACKET_TAMPER_HELPER",
            Severity::High,
            "ebpf",
            format!(
                "EM_BPF network filter invokes packet-modifying/covert helper(s): {}",
                helper_names.join(", ")
            ),
            json!({
                "sections": net_secs_vec,
                "helper_ids": helper_ids,
                "invocations": net_tamper_helpers_found.iter().map(BpfHelperCall::to_json).collect::<Vec<_>>(),
            }),
            &["BPF_OBJECT_DETECTED"],
            None,
        );
    }

    rep.stats
        .insert("section_count".to_string(), json!(elf.sections.len()));
    rep.stats.insert(
        "helper_call_count".to_string(),
        json!(all_helper_calls.len()),
    );
    rep.build()
}

/// Inspect a user-space ELF (`ET_EXEC` / `ET_DYN`) for embedded `EM_BPF` objects in
/// `.rodata` / `.data` / non-exec PROGBITS sections (raw `\x7fELF`, gzip/zlib/xz/zstd
/// compressed, and single-byte XOR obfuscated).
pub fn carve_embedded_ebpf_bytes(data: &[u8], display_name: &str) -> ForensicReport {
    let mut rep = ReportBuilder::new(display_name, "user_elf_ebpf_carve");
    rep.metadata
        .insert("sha256".to_string(), Value::String(sha256_hex(data)));

    let elf = match parse_elf_structure(data) {
        Ok(e) => e,
        Err(exc) => {
            rep.add_gap(
                "RESILIENCE_ELF_MALFORMED_HEADER",
                format!("Malformed ELF while carving embedded eBPF: {exc}"),
                json!({ "error": exc.to_string() }),
                &[],
                None,
            );
            return rep.build();
        }
    };

    if elf.e_machine == EM_BPF {
        return analyze_ebpf_bytes(data, display_name, false, true);
    }

    let mut regions: Vec<(String, usize, usize)> = Vec::new();
    for sec in &elf.sections {
        if sec.sh_type == SHT_PROGBITS && sec.size >= 64 {
            let is_data = sec.name.starts_with(".rodata")
                || sec.name.starts_with(".data")
                || (sec.flags & SHF_EXECINSTR) == 0;
            if is_data {
                let rname = if sec.name.is_empty() {
                    format!("sec_{}", sec.index)
                } else {
                    sec.name.clone()
                };
                regions.push((rname, sec.offset, sec.size));
            }
        }
    }
    if regions.is_empty() {
        for (idx, ph) in elf.program_headers.iter().enumerate() {
            if ph.p_type == 1
                && ph.filesz >= 64
                && ph.offset.saturating_add(ph.filesz) <= data.len()
            {
                let start_o = if ph.offset == 0 {
                    64
                } else {
                    ph.offset
                };
                let end_o = ph.offset.saturating_add(ph.filesz);
                if end_o > start_o && end_o - start_o >= 64 {
                    regions.push((format!("PT_LOAD_{idx}"), start_o, end_o - start_o));
                }
            }
        }
    }

    let mut carved_meta: Vec<Value> = Vec::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();

    for (reg_name, reg_off, reg_sz) in regions {
        let Some(reg_end) = reg_off.checked_add(reg_sz) else {
            continue;
        };
        if reg_end > data.len() {
            continue;
        }
        let capped_sz = reg_sz.min(MAX_LKM_DECOMPRESSED_BYTES);
        let Some(blob) = data.get(reg_off..reg_off + capped_sz) else {
            continue;
        };

        // Pass A: Raw embedded \x7fELF with e_machine == EM_BPF
        let mut pos = 0usize;
        while let Some(rel) = blob.get(pos..).and_then(|s| memmem::find(s, ELF_MAGIC)) {
            let hit = pos + rel;
            let abs_off = reg_off + hit;
            if abs_off > 0 && is_em_bpf_header(blob, hit) {
                let est_sz = estimate_embedded_elf_size(blob, hit);
                if est_sz >= 64 {
                    if let Some(carved) = blob.get(hit..hit.saturating_add(est_sz)) {
                        let chash = sha256_hex(carved);
                        if seen_hashes.insert(chash.clone()) {
                            let sub_name = format!("{display_name}@{reg_name}+0x{hit:x}");
                            let sub = analyze_ebpf_bytes(carved, &sub_name, true, false);
                            carved_meta.push(json!({
                                "section": reg_name,
                                "offset": abs_off,
                                "size": est_sz,
                                "compression": Value::Null,
                                "sha256": chash,
                            }));
                            let sev = if sub.verdict == Verdict::CriticalCompromise {
                                Severity::Critical
                            } else {
                                Severity::High
                            };
                            rep.add_finding(
                                "EBPF_EMBEDDED_SKELETON_DETECTED",
                                sev,
                                "ebpf",
                                format!("Embedded libbpf EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}"),
                                json!({
                                    "section": reg_name,
                                    "offset": abs_off,
                                    "size": est_sz,
                                    "compression": Value::Null,
                                    "embedded_sha256": chash,
                                    "embedded_verdict": sub.verdict,
                                    "embedded_sections": sub.metadata.get("ebpf").cloned().unwrap_or(Value::Null),
                                }),
                                &["BPF_EMBEDDED_IN_USER_ELF", "BPF_OBJECT_DETECTED"],
                                None,
                            );
                            let mut extra = Map::new();
                            extra.insert("embedded_offset".to_string(), json!(abs_off));
                            rep.merge_subreport(&sub, &format!("{reg_name}+0x{hit:x}"), Some(&extra));
                        }
                        pos = hit.saturating_add(est_sz.max(4));
                        continue;
                    }
                }
            }
            pos = hit.saturating_add(4);
        }

        // Pass B: Compressed embedded EM_BPF (gzip, zlib incl. 0x785e, xz, zstd)
        let comp_candidates: &[(&str, &[u8])] = &[
            ("gzip", b"\x1f\x8b\x08"),
            ("zlib", b"\x78\x9c"),
            ("zlib", b"\x78\x5e"),
            ("zlib", b"\x78\xda"),
            ("zlib", b"\x78\x01"),
            ("xz", MAGIC_XZ),
            ("zstd", MAGIC_ZSTD),
        ];
        for &(comp_name, magic) in comp_candidates {
            let mut cpos = 0usize;
            let mut attempts = 0usize;
            while attempts < 24 {
                let Some(rel) = blob.get(cpos..).and_then(|s| memmem::find(s, magic)) else {
                    break;
                };
                let hit = cpos + rel;
                attempts += 1;
                let abs_off = reg_off + hit; cpos = hit.saturating_add(magic.len());

                let win_len = blob.len().saturating_sub(hit).min(1024 * 1024);
                let Some(win) = blob.get(hit..hit + win_len) else {
                    continue;
                };

                let decomp_opt: Option<Vec<u8>> = match comp_name {
                    "zlib" => decompress_zlib_bounded(win, MAX_CARVE_DECOMP_BYTES, MAX_RATIO)
                        .ok()
                        .filter(|v| v.starts_with(ELF_MAGIC)),
                    "gzip" | "xz" => decompress_single_blob(win, MAX_CARVE_DECOMP_BYTES, MAX_RATIO)
                        .ok()
                        .map(|(v, _)| v)
                        .filter(|v| v.starts_with(ELF_MAGIC)),
                    "zstd" => parse_zstd_frame_boundary(blob, hit)
                        .ok()
                        .and_then(|(fend, decl_fcs, rle_exp)| {
                            let ok_fcs = decl_fcs.is_none_or(|f| f <= MAX_CARVE_DECOMP_BYTES as u64);
                            if ok_fcs && rle_exp <= MAX_CARVE_DECOMP_BYTES {
                                blob.get(hit..fend)
                                    .and_then(|frame| {
                                        decompress_single_blob(frame, MAX_CARVE_DECOMP_BYTES, MAX_RATIO).ok()
                                    })
                                    .map(|(v, _)| v)
                                    .filter(|v| v.starts_with(ELF_MAGIC))
                            } else {
                                None
                            }
                        }),
                    _ => None,
                };

                if let Some(decompressed) = decomp_opt {
                    if is_em_bpf_header(&decompressed, 0) {
                        let chash = sha256_hex(&decompressed);
                        if seen_hashes.insert(chash.clone()) {
                            let sub_name = format!("{display_name}@{reg_name}+0x{hit:x}({comp_name})");
                            let sub = analyze_ebpf_bytes(&decompressed, &sub_name, true, false);
                            carved_meta.push(json!({
                                "section": reg_name,
                                "offset": abs_off,
                                "size": decompressed.len(),
                                "compression": comp_name,
                                "sha256": chash,
                            }));
                            let sev = if sub.verdict == Verdict::CriticalCompromise {
                                Severity::Critical
                            } else {
                                Severity::High
                            };
                            rep.add_finding(
                                "EBPF_EMBEDDED_SKELETON_DETECTED",
                                sev,
                                "ebpf",
                                format!(
                                    "Compressed ({comp_name}) embedded EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}"
                                ),
                                json!({
                                    "section": reg_name,
                                    "offset": abs_off,
                                    "decompressed_size": decompressed.len(),
                                    "compression": comp_name,
                                    "embedded_sha256": chash,
                                    "embedded_verdict": sub.verdict,
                                }),
                                &["BPF_EMBEDDED_IN_USER_ELF", "BPF_OBJECT_DETECTED"],
                                None,
                            );
                            let mut extra = Map::new();
                            extra.insert("embedded_offset".to_string(), json!(abs_off));
                            extra.insert("compression".to_string(), Value::String(comp_name.to_string()));
                            rep.merge_subreport(
                                &sub,
                                &format!("{reg_name}+0x{hit:x}({comp_name})"),
                                Some(&extra),
                            );
                        }
                    }
                }
            }
            if attempts >= 24 && blob.get(cpos..).and_then(|s| memmem::find(s, magic)).is_some() { rep.add_gap("RESILIENCE_EBPF_CARVE_CAP", format!("Embedded {comp_name} carve cap (24) reached in {reg_name}"), json!({ "section": reg_name, "compression": comp_name }), &[], None); }
        }

        // Pass C: Single-byte XOR obfuscated embedded EM_BPF in .rodata / .data (BYP4-03A)
        if blob.len() >= 64 && blob.len() <= 4 * 1024 * 1024 {
            for xor_k in 1u8..=255u8 {
                let needle = [
                    0x7F ^ xor_k,
                    0x45 ^ xor_k,
                    0x4C ^ xor_k,
                    0x46 ^ xor_k,
                    0x02 ^ xor_k,
                    0x01 ^ xor_k,
                    0x01 ^ xor_k,
                ];
                let mut xpos = 0usize;
                while let Some(rel) = blob.get(xpos..).and_then(|s| memmem::find(s, &needle)) {
                    let hit = xpos + rel;
                    xpos = hit.saturating_add(4);
                    if hit.saturating_add(64) > blob.len() {
                        break;
                    }
                    let b16 = blob.get(hit + 16).copied().unwrap_or(0) ^ xor_k;
                    let b17 = blob.get(hit + 17).copied().unwrap_or(0) ^ xor_k;
                    let b18 = blob.get(hit + 18).copied().unwrap_or(0) ^ xor_k;
                    let b19 = blob.get(hit + 19).copied().unwrap_or(0) ^ xor_k;
                    if b16 != 0x01 || b17 != 0x00 || b18 != 0xF7 || b19 != 0x00 {
                        continue;
                    }
                    let win_len = blob.len().saturating_sub(hit).min(MAX_CARVE_DECOMP_BYTES);
                    let Some(enc_win) = blob.get(hit..hit + win_len) else {
                        continue;
                    };
                    let decoded: Vec<u8> = enc_win.iter().map(|&b| b ^ xor_k).collect();
                    let est_sz = estimate_embedded_elf_size(&decoded, 0);
                    if est_sz < 64 {
                        continue;
                    }
                    let Some(carved) = decoded.get(..est_sz) else {
                        continue;
                    };
                    if parse_elf_structure(carved).is_err() {
                        continue;
                    }
                    let chash = sha256_hex(carved);
                    if seen_hashes.insert(chash.clone()) {
                        let abs_off = reg_off + hit;
                        let sub_name = format!("{display_name}@{reg_name}+0x{hit:x}(xor:0x{xor_k:02x})");
                        let sub = analyze_ebpf_bytes(carved, &sub_name, true, false);
                        carved_meta.push(json!({
                            "section": reg_name,
                            "offset": abs_off,
                            "size": est_sz,
                            "compression": Value::Null,
                            "obfuscation": format!("xor_1b:0x{xor_k:02x}"),
                            "sha256": chash,
                        }));
                        let sev = if sub.verdict == Verdict::CriticalCompromise {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        rep.add_finding(
                            "EBPF_OBFUSCATED_EMBEDDED_SKELETON",
                            sev,
                            "ebpf",
                            format!(
                                "Single-byte XOR (0x{xor_k:02x}) obfuscated EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}"
                            ),
                            json!({
                                "section": reg_name,
                                "offset": abs_off,
                                "size": est_sz,
                                "obfuscation": "xor_1b",
                                "xor_key": xor_k,
                                "embedded_sha256": chash,
                                "embedded_verdict": sub.verdict,
                            }),
                            &[
                                "EBPF_EMBEDDED_SKELETON_DETECTED",
                                "BPF_EMBEDDED_IN_USER_ELF",
                                "BPF_OBFUSCATED_EMBEDDED_ELF",
                                "BPF_OBJECT_DETECTED",
                            ],
                            None,
                        );
                        let mut extra = Map::new();
                        extra.insert("embedded_offset".to_string(), json!(abs_off));
                        extra.insert("xor_key".to_string(), json!(xor_k));
                        rep.merge_subreport(
                            &sub,
                            &format!("{reg_name}+0x{hit:x}(xor:0x{xor_k:02x})"),
                            Some(&extra),
                        );
                        xpos = hit.saturating_add(est_sz);
                    }
                }
            }
        }
    }

    rep.metadata
        .insert("carved_ebpf_count".to_string(), json!(carved_meta.len()));
    rep.metadata
        .insert("carved_ebpf".to_string(), Value::Array(carved_meta));
    rep.build()
}

pub fn read_file_bounded(path: &Path, max_bytes: usize) -> std::io::Result<(Vec<u8>, u64, bool)> {
    let mut f = File::open(path)?;
    let total_size = f.metadata()?.len();
    let truncated = total_size > max_bytes as u64;
    let to_read = (total_size.min(max_bytes as u64)) as usize;
    let mut buf = Vec::with_capacity(to_read.min(4 * 1024 * 1024));
    let mut limited = f.by_ref().take(to_read as u64);
    limited.read_to_end(&mut buf)?;
    Ok((buf, total_size, truncated))
}

pub fn analyze_ebpf_file(path: &Path, embedded: bool, check_extension: bool) -> ForensicReport {
    let display = path.to_string_lossy().into_owned();
    match read_file_bounded(path, MAX_LKM_DECOMPRESSED_BYTES) {
        Ok((data, _, _)) => analyze_ebpf_bytes(&data, &display, embedded, check_extension),
        Err(e) => {
            let mut rep = ReportBuilder::new(&display, "ebpf");
            rep.add_gap(
                "RESILIENCE_IO_READ_ERROR",
                format!("Failed reading eBPF file: {e}"),
                json!({ "error": e.to_string() }),
                &[],
                None,
            );
            rep.build()
        }
    }
}

pub fn carve_embedded_ebpf_file(path: &Path) -> ForensicReport {
    let display = path.to_string_lossy().into_owned();
    match read_file_bounded(path, MAX_LKM_DECOMPRESSED_BYTES) {
        Ok((data, _, _)) => carve_embedded_ebpf_bytes(&data, &display),
        Err(e) => {
            let mut rep = ReportBuilder::new(&display, "user_elf_ebpf_carve");
            rep.add_gap(
                "RESILIENCE_IO_READ_ERROR",
                format!("Failed reading ELF file for eBPF carving: {e}"),
                json!({ "error": e.to_string() }),
                &[],
                None,
            );
            rep.build()
        }
    }
}

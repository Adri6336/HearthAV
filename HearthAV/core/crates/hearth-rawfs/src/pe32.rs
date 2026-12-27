//! Bounds-checked UEFI PE32/PE32+ (`.efi`) deep analyzer and iterative bounded ASN.1 DER
//! Authenticode verifier.

use crate::reader::{
    count_nonzero, is_all_zero, read_u16_le, read_u32_le, read_u8, sha256_hex, shannon_entropy,
};
use crate::types::{
    hex_encode, round4, sanitize_bytes_name, sanitize_text_preview, CarvedSource, ScanContext,
    Severity, MAX_ASN1_DEPTH, MAX_ASN1_NODES,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// DER OID for `SpcIndirectDataContent` (`1.3.6.1.4.1.311.2.1.4`).
const OID_SPC_INDIRECT_DATA: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];

/// DER OIDs for supported Authenticode digest algorithms.
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Minimal pure-safe-Rust FIPS 180-4 SHA-1 implementation for legacy Authenticode digests.
struct Sha1State {
    h: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha1State {
    const fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16usize {
            let off = i.saturating_mul(4);
            let word = block
                .get(off..off.saturating_add(4))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0, u32::from_be_bytes);
            if let Some(slot) = w.get_mut(i) {
                *slot = word;
            }
        }
        for i in 16..80usize {
            let w3 = w.get(i.saturating_sub(3)).copied().unwrap_or(0);
            let w8 = w.get(i.saturating_sub(8)).copied().unwrap_or(0);
            let w14 = w.get(i.saturating_sub(14)).copied().unwrap_or(0);
            let w16 = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
            }
        }

        let mut a = self.h.first().copied().unwrap_or(0);
        let mut b = self.h.get(1).copied().unwrap_or(0);
        let mut c = self.h.get(2).copied().unwrap_or(0);
        let mut d = self.h.get(3).copied().unwrap_or(0);
        let mut e = self.h.get(4).copied().unwrap_or(0);

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A82_7999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6_u32)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        if let Some(s) = self.h.get_mut(0) {
            *s = s.wrapping_add(a);
        }
        if let Some(s) = self.h.get_mut(1) {
            *s = s.wrapping_add(b);
        }
        if let Some(s) = self.h.get_mut(2) {
            *s = s.wrapping_add(c);
        }
        if let Some(s) = self.h.get_mut(3) {
            *s = s.wrapping_add(d);
        }
        if let Some(s) = self.h.get_mut(4) {
            *s = s.wrapping_add(e);
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        for &byte in data {
            if let Some(slot) = self.buf.get_mut(self.buf_len) {
                *slot = byte;
            }
            self.buf_len = self.buf_len.saturating_add(1);
            if self.buf_len == 64 {
                let blk = self.buf;
                self.process_block(&blk);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        let total_bits = self.total_bits;
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0x00]);
        }
        let len_bytes = total_bits.to_be_bytes();
        self.update(&len_bytes);
        let mut out = Vec::with_capacity(20);
        for word in self.h {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out
    }
}

struct Asn1Node {
    idx: usize,
    parent: Option<usize>,
    tag: u8,
    val_start: usize,
    val_end: usize,
    children: Vec<usize>,
}

/// Iterative, strictly bounds-checked ASN.1 DER parser.
fn parse_asn1_der_bounded(
    buf: &[u8],
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<Asn1Node>, String> {
    let n = buf.len();
    if n < 2 {
        return Err("asn1_truncated_header".to_string());
    }

    let mut nodes: Vec<Asn1Node> = Vec::new();
    let mut stack: Vec<(usize, usize, usize, Option<usize>)> = vec![(0, n, 0, None)];

    while let Some((pos, end, depth, parent_idx)) = stack.pop() {
        if depth > max_depth {
            return Err(format!("asn1_depth_exceeded:{depth}"));
        }

        let mut cur = pos;
        let mut children_to_push: Vec<(usize, usize, usize, Option<usize>)> = Vec::new();

        while cur < end {
            if nodes.len() >= max_nodes {
                return Err("asn1_node_budget_exceeded".to_string());
            }
            let Some(tag) = read_u8(buf, cur) else {
                return Err("asn1_oob_offset".to_string());
            };
            cur = cur.saturating_add(1);

            // High-tag-number form
            if (tag & 0x1F) == 0x1F {
                let mut tag_bytes = 0usize;
                let mut terminated = false;
                while cur < end {
                    let Some(tb) = read_u8(buf, cur) else {
                        return Err("asn1_truncated_high_tag".to_string());
                    };
                    cur = cur.saturating_add(1);
                    tag_bytes = tag_bytes.saturating_add(1);
                    if tag_bytes > 4 {
                        return Err("asn1_invalid_high_tag".to_string());
                    }
                    if (tb & 0x80) == 0 {
                        terminated = true;
                        break;
                    }
                }
                if !terminated {
                    return Err("asn1_truncated_high_tag".to_string());
                }
            }

            if cur >= end {
                return Err("asn1_missing_length".to_string());
            }
            let Some(first_len) = read_u8(buf, cur) else {
                return Err("asn1_missing_length".to_string());
            };
            cur = cur.saturating_add(1);

            let length: usize = if first_len == 0x80 {
                return Err("asn1_indefinite_length_disallowed".to_string());
            } else if first_len < 0x80 {
                usize::from(first_len)
            } else {
                let num_len_bytes = usize::from(first_len & 0x7F);
                if num_len_bytes == 0 || num_len_bytes > 4 {
                    return Err(format!("asn1_invalid_length_octets:{num_len_bytes}"));
                }
                let Some(len_end) = cur.checked_add(num_len_bytes) else {
                    return Err("asn1_truncated_length_octets".to_string());
                };
                if len_end > end {
                    return Err("asn1_truncated_length_octets".to_string());
                }
                let Some(len_slice) = buf.get(cur..len_end) else {
                    return Err("asn1_truncated_length_octets".to_string());
                };
                let mut acc = 0usize;
                for &lb in len_slice {
                    acc = (acc << 8) | usize::from(lb);
                }
                cur = len_end;
                acc
            };

            let val_start = cur;
            let Some(val_end) = val_start.checked_add(length) else {
                return Err(format!("asn1_length_oob:{length}"));
            };
            if val_end > end || val_end > n {
                return Err(format!("asn1_length_oob:{length}"));
            }

            let node_idx = nodes.len();
            let is_constructed = (tag & 0x20) != 0;
            nodes.push(Asn1Node {
                idx: node_idx,
                parent: parent_idx,
                tag,
                val_start,
                val_end,
                children: Vec::new(),
            });
            if let Some(pidx) = parent_idx {
                if let Some(pnode) = nodes.get_mut(pidx) {
                    pnode.children.push(node_idx);
                }
            }

            if is_constructed && length > 0 {
                children_to_push.push((val_start, val_end, depth.saturating_add(1), Some(node_idx)));
            }

            cur = val_end;

            // At top-level (depth == 0), allow trailing zero alignment padding after root SEQUENCE
            if depth == 0 {
                let rem = buf.get(cur..end).unwrap_or_default();
                if rem.is_empty() || is_all_zero(rem) {
                    break;
                }
                return Err("asn1_trailing_nonzero_garbage".to_string());
            }
        }

        for item in children_to_push.into_iter().rev() {
            stack.push(item);
        }
    }

    match nodes.first() {
        Some(root) if root.tag == 0x30 => Ok(nodes),
        _ => Err("asn1_root_not_sequence".to_string()),
    }
}

fn extract_authenticode_digest(buf: &[u8], nodes: &[Asn1Node]) -> Option<(HashAlg, Vec<u8>)> {
    for node in nodes {
        if node.tag != 0x06 {
            continue;
        }
        let oid_bytes = buf.get(node.val_start..node.val_end)?;
        if oid_bytes != OID_SPC_INDIRECT_DATA {
            continue;
        }
        let parent_idx = node.parent?;
        let parent = nodes.get(parent_idx)?;
        for &sib_idx in &parent.children {
            if sib_idx == node.idx {
                continue;
            }
            let Some(sib) = nodes.get(sib_idx) else {
                continue;
            };
            if sib.tag != 0xA0 {
                continue;
            }
            let Some(&spc_idx) = sib.children.first() else {
                continue;
            };
            let Some(spc_seq) = nodes.get(spc_idx) else {
                continue;
            };
            if spc_seq.tag != 0x30 {
                continue;
            }
            let Some(&digest_info_idx) = spc_seq.children.get(1) else {
                continue;
            };
            let Some(digest_info) = nodes.get(digest_info_idx) else {
                continue;
            };
            if digest_info.tag != 0x30 {
                continue;
            }
            let (Some(&alg_idx), Some(&oct_idx)) =
                (digest_info.children.first(), digest_info.children.get(1))
            else {
                continue;
            };
            let (Some(alg_seq), Some(oct_node)) = (nodes.get(alg_idx), nodes.get(oct_idx)) else {
                continue;
            };
            if alg_seq.tag != 0x30 || oct_node.tag != 0x04 {
                continue;
            }
            let Some(&alg_oid_idx) = alg_seq.children.first() else {
                continue;
            };
            let Some(alg_oid_node) = nodes.get(alg_oid_idx) else {
                continue;
            };
            if alg_oid_node.tag != 0x06 {
                continue;
            }
            let alg_oid = buf.get(alg_oid_node.val_start..alg_oid_node.val_end)?;
            let alg = if alg_oid == OID_SHA1 {
                HashAlg::Sha1
            } else if alg_oid == OID_SHA256 {
                HashAlg::Sha256
            } else if alg_oid == OID_SHA384 {
                HashAlg::Sha384
            } else if alg_oid == OID_SHA512 {
                HashAlg::Sha512
            } else {
                continue;
            };
            let digest_bytes = buf.get(oct_node.val_start..oct_node.val_end)?;
            if digest_bytes.len() == alg.digest_len() {
                return Some((alg, digest_bytes.to_vec()));
            }
        }
    }
    None
}

struct PeSection {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

#[allow(clippy::too_many_arguments)]
fn compute_pe_authenticode_hash(
    data: &[u8],
    alg: HashAlg,
    checksum_off: usize,
    cert_dd_off: usize,
    size_of_headers: usize,
    sections: &[PeSection],
    sec_off: usize,
    sec_size: usize,
) -> Vec<u8> {
    enum Hasher {
        Sha1(Sha1State),
        Sha256(Sha256),
        Sha384(Sha384),
        Sha512(Sha512),
    }

    impl Hasher {
        fn update(&mut self, bytes: &[u8]) {
            match self {
                Self::Sha1(h) => h.update(bytes),
                Self::Sha256(h) => h.update(bytes),
                Self::Sha384(h) => h.update(bytes),
                Self::Sha512(h) => h.update(bytes),
            }
        }

        fn finalize(self) -> Vec<u8> {
            match self {
                Self::Sha1(h) => h.finalize(),
                Self::Sha256(h) => h.finalize().to_vec(),
                Self::Sha384(h) => h.finalize().to_vec(),
                Self::Sha512(h) => h.finalize().to_vec(),
            }
        }
    }

    let mut hasher = match alg {
        HashAlg::Sha1 => Hasher::Sha1(Sha1State::new()),
        HashAlg::Sha256 => Hasher::Sha256(Sha256::new()),
        HashAlg::Sha384 => Hasher::Sha384(Sha384::new()),
        HashAlg::Sha512 => Hasher::Sha512(Sha512::new()),
    };

    let n = data.len();
    let hdr_end = size_of_headers.min(n);

    // 1. [0 .. checksum_off)
    if let Some(s) = data.get(0..checksum_off) {
        hasher.update(s);
    }
    // 2. [checksum_off + 4 .. cert_dd_off)
    let after_csum = checksum_off.saturating_add(4);
    if after_csum <= cert_dd_off {
        if let Some(s) = data.get(after_csum..cert_dd_off) {
            hasher.update(s);
        }
    }
    // 3. [cert_dd_off + 8 .. SizeOfHeaders)
    let after_dd = cert_dd_off.saturating_add(8);
    if after_dd <= hdr_end {
        if let Some(s) = data.get(after_dd..hdr_end) {
            hasher.update(s);
        }
    }

    let mut sum_hashed = hdr_end;

    // 4. Hash raw sections sorted by PointerToRawData ascending
    let mut sorted_secs: Vec<&PeSection> = sections.iter().filter(|s| s.raw_size > 0).collect();
    sorted_secs.sort_by_key(|s| s.raw_ptr);
    for s in sorted_secs {
        let ptr = usize::try_from(s.raw_ptr).unwrap_or(usize::MAX);
        let sz = usize::try_from(s.raw_size).unwrap_or(0);
        if ptr < n {
            let end = ptr.saturating_add(sz).min(n);
            if let Some(slice) = data.get(ptr..end) {
                hasher.update(slice);
                sum_hashed = sum_hashed.saturating_add(slice.len());
            }
        }
    }

    // 5. Hash remaining bytes outside certificate table
    if sec_size > 0 && sec_off > 0 && sec_off.saturating_add(sec_size) <= n {
        if sum_hashed < sec_off {
            if let Some(slice) = data.get(sum_hashed..sec_off) {
                hasher.update(slice);
            }
        }
        let cert_end = sec_off.saturating_add(sec_size);
        if cert_end < n {
            if let Some(slice) = data.get(cert_end..n) {
                hasher.update(slice);
            }
        }
    } else if sum_hashed < n {
        if let Some(slice) = data.get(sum_hashed..n) {
            hasher.update(slice);
        }
    }

    hasher.finalize()
}

fn is_data_section_name(sec_low: &str) -> bool {
    matches!(
        sec_low,
        ".data" | ".rdata" | ".bss" | ".reloc" | ".rsrc" | ".sdata" | ".idata" | ".edata"
    )
}

/// Deep bounds-checked UEFI PE32/PE32+ (`.efi`) structural & Authenticode analyzer.
pub fn analyze_pe32_efi(ctx: &mut ScanContext, data: &[u8], file_path: &str) {
    ctx.stats.efi_binaries_inspected = ctx.stats.efi_binaries_inspected.saturating_add(1);
    let n = data.len();

    if n < 64 || data.get(0..2) != Some(b"MZ") {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ev.insert("reason".to_string(), Value::from("missing_mz_or_truncated"));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Truncated or invalid DOS header in UEFI binary {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    let e_lfanew_u32 = read_u32_le(data, 60).unwrap_or(0);
    let e_lfanew = usize::try_from(e_lfanew_u32).unwrap_or(usize::MAX);
    if e_lfanew < 64 || n.checked_sub(24).is_none_or(|lim| e_lfanew > lim) {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ev.insert("e_lfanew".to_string(), Value::from(e_lfanew_u32));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Out-of-bounds e_lfanew (0x{e_lfanew_u32:x}) in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    if data.get(e_lfanew..e_lfanew.saturating_add(4)) != Some(b"PE\x00\x00") {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("e_lfanew".to_string(), Value::from(e_lfanew_u32));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Invalid PE signature at e_lfanew=0x{e_lfanew_u32:x} in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    let coff_off = e_lfanew.saturating_add(4);
    let machine = read_u16_le(data, coff_off).unwrap_or(0);
    let num_sections = read_u16_le(data, coff_off.saturating_add(2)).unwrap_or(0);
    let sym_ptr = read_u32_le(data, coff_off.saturating_add(8)).unwrap_or(0);
    let num_syms = read_u32_le(data, coff_off.saturating_add(12)).unwrap_or(0);
    let opt_hdr_size = read_u16_le(data, coff_off.saturating_add(16)).unwrap_or(0);
    let opt_off = e_lfanew.saturating_add(24);

    if num_sections == 0 || num_sections > 128 {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("num_sections".to_string(), Value::from(num_sections));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Invalid NumberOfSections ({num_sections}) in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    let sec_table_off = opt_off.saturating_add(usize::from(opt_hdr_size));
    let sec_table_end = sec_table_off.saturating_add(usize::from(num_sections).saturating_mul(40));
    if opt_hdr_size < 96 || sec_table_off > n || sec_table_end > n {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("opt_hdr_size".to_string(), Value::from(opt_hdr_size));
        ev.insert("num_sections".to_string(), Value::from(num_sections));
        ev.insert("sec_table_end".to_string(), Value::from(sec_table_end as u64));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Section table or optional header exceeds file bounds in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    let opt_magic = read_u16_le(data, opt_off).unwrap_or(0);
    let (dd_off, num_rva_sizes) = if opt_magic == 0x020B {
        if opt_hdr_size < 112 {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("opt_hdr_size".to_string(), Value::from(opt_hdr_size));
            ctx.add_gap(
                "MALFORMED_PE_HEADER",
                format!("Truncated PE32+ optional header in {file_path}"),
                ev,
                &["RESILIENCE_PE_MALFORMED_HEADER"],
                None,
            );
            return;
        }
        (
            opt_off.saturating_add(112),
            read_u32_le(data, opt_off.saturating_add(108)).unwrap_or(0),
        )
    } else if opt_magic == 0x010B {
        (
            opt_off.saturating_add(96),
            read_u32_le(data, opt_off.saturating_add(92)).unwrap_or(0),
        )
    } else {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("opt_magic".to_string(), Value::from(opt_magic));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("Unsupported PE OptionalHeader magic 0x{opt_magic:x} in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    };

    let entry_point_rva = read_u32_le(data, opt_off.saturating_add(16)).unwrap_or(0);
    let size_of_headers_u32 = read_u32_le(data, opt_off.saturating_add(60)).unwrap_or(0);
    let size_of_headers = usize::try_from(size_of_headers_u32).unwrap_or(usize::MAX);
    let checksum_off = opt_off.saturating_add(64);
    let subsystem = read_u16_le(data, opt_off.saturating_add(68)).unwrap_or(0);

    if size_of_headers > n {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("size_of_headers".to_string(), Value::from(size_of_headers_u32));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ctx.add_gap(
            "MALFORMED_PE_HEADER",
            format!("SizeOfHeaders ({size_of_headers_u32}) exceeds file size ({n}) in {file_path}"),
            ev,
            &["RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
        return;
    }

    // Parse IMAGE_DIRECTORY_ENTRY_SECURITY (index 4)
    let mut sec_dir_off = 0usize;
    let mut sec_dir_size = 0usize;
    let cert_dd_off = dd_off.saturating_add(32);
    if num_rva_sizes > 4 && cert_dd_off.saturating_add(8) <= sec_table_off {
        sec_dir_off = usize::try_from(read_u32_le(data, cert_dd_off).unwrap_or(0)).unwrap_or(usize::MAX);
        sec_dir_size =
            usize::try_from(read_u32_le(data, cert_dd_off.saturating_add(4)).unwrap_or(0))
                .unwrap_or(usize::MAX);
    }

    // Parse Section Table
    let mut sections: Vec<PeSection> = Vec::with_capacity(usize::from(num_sections));
    let mut max_raw_end = size_of_headers;
    let mut oob_section = false;

    for idx in 0..usize::from(num_sections) {
        let off = sec_table_off.saturating_add(idx.saturating_mul(40));
        let raw_name_slice = data.get(off..off.saturating_add(8)).unwrap_or_default();
        let trimmed_len = raw_name_slice
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |p| p.saturating_add(1));
        let sec_name = sanitize_bytes_name(raw_name_slice.get(..trimmed_len).unwrap_or_default()).text;

        let vsize = read_u32_le(data, off.saturating_add(8)).unwrap_or(0);
        let vaddr = read_u32_le(data, off.saturating_add(12)).unwrap_or(0);
        let raw_size = read_u32_le(data, off.saturating_add(16)).unwrap_or(0);
        let raw_ptr = read_u32_le(data, off.saturating_add(20)).unwrap_or(0);
        let s_chars = read_u32_le(data, off.saturating_add(36)).unwrap_or(0);

        if raw_size > 0 {
            let rp_u64 = u64::from(raw_ptr);
            let rs_u64 = u64::from(raw_size);
            let end_u64 = rp_u64.saturating_add(rs_u64);
            if rp_u64 > (n as u64) || end_u64 > (n as u64) {
                oob_section = true;
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("section".to_string(), Value::from(sec_name.clone()));
                ev.insert("raw_ptr".to_string(), Value::from(raw_ptr));
                ev.insert("raw_size".to_string(), Value::from(raw_size));
                ev.insert("file_size".to_string(), Value::from(n as u64));
                ctx.add_gap(
                    "MALFORMED_PE_HEADER",
                    format!("Section '{sec_name}' raw bounds exceed file size in {file_path}"),
                    ev,
                    &["RESILIENCE_PE_MALFORMED_HEADER"],
                    None,
                );
            } else if let Ok(end_usize) = usize::try_from(end_u64) {
                if end_usize > max_raw_end {
                    max_raw_end = end_usize;
                }
            }
        }

        let is_write = (s_chars & 0x8000_0000) != 0;
        let is_exec = (s_chars & 0x2000_0000) != 0;
        let is_code = (s_chars & 0x0000_0020) != 0;
        let sec_low = sec_name.to_ascii_lowercase();

        if is_write && is_exec {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("section".to_string(), Value::from(sec_name.clone()));
            ev.insert("characteristics".to_string(), Value::from(format!("0x{s_chars:08x}")));
            ev.insert("machine".to_string(), Value::from(format!("0x{machine:04x}")));
            ev.insert("subsystem".to_string(), Value::from(subsystem));
            ctx.add_finding(
                "EFI_SECTION_WX_PERMISSIONS",
                Severity::High,
                "pe32",
                format!("UEFI binary {file_path} has writable+executable (W+X) section '{sec_name}'"),
                ev,
                &["EFI_SECTION_WX"],
                None,
            );
        } else if is_exec && (!is_code || is_data_section_name(&sec_low)) {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("section".to_string(), Value::from(sec_name.clone()));
            ev.insert("characteristics".to_string(), Value::from(format!("0x{s_chars:08x}")));
            ev.insert("has_cnt_code".to_string(), Value::from(is_code));
            ev.insert("machine".to_string(), Value::from(format!("0x{machine:04x}")));
            ev.insert("subsystem".to_string(), Value::from(subsystem));
            ctx.add_finding(
                "EFI_EXEC_NON_CODE_SECTION",
                Severity::High,
                "pe32",
                format!(
                    "UEFI binary {file_path} has executable non-code section '{sec_name}' (MEM_EXECUTE without IMAGE_SCN_CNT_CODE or data section name)"
                ),
                ev,
                &[],
                None,
            );
        }

        sections.push(PeSection {
            name: sec_name,
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
            characteristics: s_chars,
        });
    }

    // Account cleanly for valid COFF Symbol Table + String Table (GNU-EFI / systemd-boot)
    if sym_ptr != 0 && num_syms > 0 {
        let sym_ptr_u64 = u64::from(sym_ptr);
        if let Some(symtab_len) = u64::from(num_syms).checked_mul(18) {
            if let Some(symtab_end) = sym_ptr_u64.checked_add(symtab_len) {
                if sym_ptr_u64 >= (max_raw_end as u64)
                    && symtab_end.saturating_add(4) <= (n as u64)
                {
                    if let Ok(st_end_usize) = usize::try_from(symtab_end) {
                        let strtab_sz = read_u32_le(data, st_end_usize).unwrap_or(0);
                        if strtab_sz >= 4 {
                            if let Some(total_end) = symtab_end.checked_add(u64::from(strtab_sz)) {
                                if total_end <= (n as u64) {
                                    if let Ok(te_usize) = usize::try_from(total_end) {
                                        if te_usize > max_raw_end {
                                            max_raw_end = te_usize;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Check AddressOfEntryPoint falls inside an executable non-writable code section (D1-04)
    if !oob_section && entry_point_rva != 0 {
        let ep_section = sections.iter().find(|s| {
            let span = u64::from(s.vsize.max(s.raw_size));
            let va = u64::from(s.vaddr);
            let ep = u64::from(entry_point_rva);
            ep >= va && ep < va.saturating_add(span)
        });
        match ep_section {
            None => {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("entrypoint_rva".to_string(), Value::from(format!("0x{entry_point_rva:x}")));
                ctx.add_finding(
                    "EFI_ENTRYPOINT_NON_CODE_SECTION",
                    Severity::High,
                    "pe32",
                    format!("UEFI binary {file_path} entrypoint 0x{entry_point_rva:x} lies outside all sections"),
                    ev,
                    &["EFI_BAD_ENTRYPOINT"],
                    None,
                );
            }
            Some(ep_sec) => {
                let sc = ep_sec.characteristics;
                let is_exec = (sc & 0x2000_0000) != 0;
                let is_code = (sc & 0x0000_0020) != 0;
                let is_write = (sc & 0x8000_0000) != 0;
                let ep_low = ep_sec.name.to_ascii_lowercase();
                if !is_exec || !is_code || is_write || is_data_section_name(&ep_low) {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("entrypoint_rva".to_string(), Value::from(format!("0x{entry_point_rva:x}")));
                    ev.insert("section".to_string(), Value::from(ep_sec.name.clone()));
                    ev.insert("characteristics".to_string(), Value::from(format!("0x{sc:08x}")));
                    ctx.add_finding(
                        "EFI_ENTRYPOINT_NON_CODE_SECTION",
                        Severity::High,
                        "pe32",
                        format!(
                            "UEFI binary {file_path} entrypoint 0x{entry_point_rva:x} targets non-code/writable section '{}'",
                            ep_sec.name
                        ),
                        ev,
                        &["EFI_BAD_ENTRYPOINT"],
                        None,
                    );
                }
            }
        }
    }

    // Check Authenticode IMAGE_DIRECTORY_ENTRY_SECURITY (ALWAYS run even if oob_section for D6-07!)
    let mut valid_cert_region = false;
    let mut cert_region_bounds_ok = false;

    if sec_dir_off == 0 || sec_dir_size == 0 {
        if !oob_section {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("machine".to_string(), Value::from(format!("0x{machine:04x}")));
            ev.insert("subsystem".to_string(), Value::from(subsystem));
            ev.insert("sha256".to_string(), Value::from(sha256_hex(data)));
            ctx.add_finding(
                "EFI_SIGNATURE_MISSING",
                Severity::High,
                "pe32",
                format!("UEFI binary {file_path} is unsigned (missing IMAGE_DIRECTORY_ENTRY_SECURITY)"),
                ev,
                &["EFI_MISSING_AUTHENTICODE"],
                None,
            );
        }
    } else if sec_dir_size < 8
        || sec_dir_off < size_of_headers
        || sec_dir_off.checked_add(sec_dir_size).is_none_or(|e| e > n)
    {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("sec_dir_off".to_string(), Value::from(sec_dir_off as u64));
        ev.insert("sec_dir_size".to_string(), Value::from(sec_dir_size as u64));
        ev.insert("file_size".to_string(), Value::from(n as u64));
        ctx.add_gap(
            "RESILIENCE_ASN1_MALFORMED_CERT",
            format!("Malformed/OOB WIN_CERTIFICATE region in {file_path}"),
            ev,
            &["MALFORMED_PE_HEADER", "RESILIENCE_PE_MALFORMED_HEADER"],
            None,
        );
    } else {
        cert_region_bounds_ok = true;
        let cert_end = sec_dir_off.saturating_add(sec_dir_size);
        let mut cur_cert = sec_dir_off;
        let mut cert_idx = 0usize;
        let mut all_certs_valid = true;

        while cur_cert < cert_end && cert_idx < 16 {
            let rem = cert_end.saturating_sub(cur_cert);
            if rem < 8 {
                let tail_pad = data.get(cur_cert..cert_end).unwrap_or_default();
                if cert_idx > 0 && is_all_zero(tail_pad) {
                    break;
                }
                if cert_idx > 0 {
                    let sha = sha256_hex(tail_pad);
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("stuffing_offset".to_string(), Value::from(cur_cert as u64));
                    ev.insert("stuffing_length".to_string(), Value::from(rem as u64));
                    ev.insert("overlay_offset".to_string(), Value::from(cur_cert as u64));
                    ev.insert("overlay_length".to_string(), Value::from(rem as u64));
                    ev.insert("nonzero_bytes".to_string(), Value::from(count_nonzero(tail_pad) as u64));
                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                    ctx.add_finding(
                        "EFI_CERT_TABLE_STUFFING",
                        Severity::Critical,
                        "pe32",
                        format!("Non-zero trailing slack ({rem}B) inside Authenticode cert table in {file_path}"),
                        ev,
                        &["EFI_OVERLAY_DATA_PRESENT", "EFI_TRAILING_OVERLAY"],
                        None,
                    );
                    ctx.add_carved_payload(
                        CarvedSource::PeCertTableStuffing,
                        format!("pe_cert_stuffing:{file_path}"),
                        None,
                        Some(cur_cert as u64),
                        None,
                        sha,
                        tail_pad,
                    );
                } else {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("sec_dir_off".to_string(), Value::from(sec_dir_off as u64));
                    ev.insert("sec_dir_size".to_string(), Value::from(sec_dir_size as u64));
                    ctx.add_gap(
                        "RESILIENCE_ASN1_MALFORMED_CERT",
                        format!("Truncated WIN_CERTIFICATE header in {file_path}"),
                        ev,
                        &["MALFORMED_PE_HEADER"],
                        None,
                    );
                    all_certs_valid = false;
                }
                break;
            }

            let dw_length = usize::try_from(read_u32_le(data, cur_cert).unwrap_or(0)).unwrap_or(usize::MAX);
            let w_revision = read_u16_le(data, cur_cert.saturating_add(4)).unwrap_or(0);
            let w_cert_type = read_u16_le(data, cur_cert.saturating_add(6)).unwrap_or(0);

            if dw_length < 8
                || dw_length > rem
                || w_cert_type != 0x0002
                || !matches!(w_revision, 0x0100 | 0x0200)
            {
                if cert_idx > 0 {
                    let stuffed = data.get(cur_cert..cert_end).unwrap_or_default();
                    let nz_stuff = count_nonzero(stuffed);
                    if nz_stuff > 0 || stuffed.len() > 8 {
                        let sha = sha256_hex(stuffed);
                        let mut ev = Map::new();
                        ev.insert("path".to_string(), Value::from(file_path));
                        ev.insert("stuffing_offset".to_string(), Value::from(cur_cert as u64));
                        ev.insert("stuffing_length".to_string(), Value::from(stuffed.len() as u64));
                        ev.insert("overlay_offset".to_string(), Value::from(cur_cert as u64));
                        ev.insert("overlay_length".to_string(), Value::from(stuffed.len() as u64));
                        ev.insert("sec_dir_off".to_string(), Value::from(sec_dir_off as u64));
                        ev.insert("sec_dir_size".to_string(), Value::from(sec_dir_size as u64));
                        ev.insert("nonzero_bytes".to_string(), Value::from(nz_stuff as u64));
                        ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(stuffed))));
                        ev.insert("sha256".to_string(), Value::from(sha.clone()));
                        ev.insert("preview".to_string(), Value::from(sanitize_text_preview(stuffed, 64)));
                        ctx.add_finding(
                            "EFI_CERT_TABLE_STUFFING",
                            Severity::Critical,
                            "pe32",
                            format!(
                                "Authenticode certificate table stuffing ({} bytes) hidden beyond WIN_CERTIFICATE.dwLength in {file_path}",
                                stuffed.len()
                            ),
                            ev,
                            &["EFI_OVERLAY_DATA_PRESENT", "EFI_TRAILING_OVERLAY"],
                            None,
                        );
                        ctx.add_carved_payload(
                            CarvedSource::PeCertTableStuffing,
                            format!("pe_cert_stuffing:{file_path}"),
                            None,
                            Some(cur_cert as u64),
                            None,
                            sha,
                            stuffed,
                        );
                    }
                    break;
                }
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("dwLength".to_string(), Value::from(dw_length as u64));
                ev.insert("wRevision".to_string(), Value::from(format!("0x{w_revision:04x}")));
                ev.insert("wCertificateType".to_string(), Value::from(format!("0x{w_cert_type:04x}")));
                ev.insert("sec_dir_size".to_string(), Value::from(sec_dir_size as u64));
                ctx.add_gap(
                    "RESILIENCE_ASN1_MALFORMED_CERT",
                    format!("Invalid WIN_CERTIFICATE header in {file_path}"),
                    ev,
                    &["MALFORMED_PE_HEADER"],
                    None,
                );
                all_certs_valid = false;
                break;
            }

            let cert_der = data
                .get(cur_cert.saturating_add(8)..cur_cert.saturating_add(dw_length))
                .unwrap_or_default();
            match parse_asn1_der_bounded(cert_der, MAX_ASN1_DEPTH, MAX_ASN1_NODES) {
                Err(asn1_err) => {
                    if cert_idx > 0 {
                        let stuffed = data.get(cur_cert..cert_end).unwrap_or_default();
                        let sha = sha256_hex(stuffed);
                        let mut ev = Map::new();
                        ev.insert("path".to_string(), Value::from(file_path));
                        ev.insert("stuffing_offset".to_string(), Value::from(cur_cert as u64));
                        ev.insert("stuffing_length".to_string(), Value::from(stuffed.len() as u64));
                        ev.insert("overlay_offset".to_string(), Value::from(cur_cert as u64));
                        ev.insert("overlay_length".to_string(), Value::from(stuffed.len() as u64));
                        ev.insert("asn1_error".to_string(), Value::from(asn1_err.clone()));
                        ev.insert("nonzero_bytes".to_string(), Value::from(count_nonzero(stuffed) as u64));
                        ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(stuffed))));
                        ev.insert("sha256".to_string(), Value::from(sha.clone()));
                        ctx.add_finding(
                            "EFI_CERT_TABLE_STUFFING",
                            Severity::Critical,
                            "pe32",
                            format!(
                                "Invalid secondary cert / stuffed payload ({}B) in {file_path}: {asn1_err}",
                                stuffed.len()
                            ),
                            ev,
                            &["EFI_OVERLAY_DATA_PRESENT", "EFI_TRAILING_OVERLAY"],
                            None,
                        );
                        ctx.add_carved_payload(
                            CarvedSource::PeCertTableStuffing,
                            format!("pe_cert_stuffing:{file_path}"),
                            None,
                            Some(cur_cert as u64),
                            None,
                            sha,
                            stuffed,
                        );
                        break;
                    }
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("asn1_error".to_string(), Value::from(asn1_err.clone()));
                    ev.insert("cert_len".to_string(), Value::from(cert_der.len() as u64));
                    ctx.add_gap(
                        "RESILIENCE_ASN1_MALFORMED_CERT",
                        format!("Malformed ASN.1 DER Authenticode payload in {file_path}: {asn1_err}"),
                        ev,
                        &["MALFORMED_PE_HEADER"],
                        None,
                    );
                    all_certs_valid = false;
                    break;
                }
                Ok(nodes) => {
                    if cert_idx == 0 && !oob_section {
                        if let Some((alg, embedded_digest)) = extract_authenticode_digest(cert_der, &nodes) {
                            let computed_digest = compute_pe_authenticode_hash(
                                data,
                                alg,
                                checksum_off,
                                cert_dd_off,
                                size_of_headers,
                                &sections,
                                sec_dir_off,
                                sec_dir_size,
                            );
                            let digest_matched = computed_digest == embedded_digest;
                            if !digest_matched {
                                let mut ev = Map::new();
                                ev.insert("path".to_string(), Value::from(file_path));
                                ev.insert("algorithm".to_string(), Value::from(alg.name()));
                                ev.insert("embedded_digest".to_string(), Value::from(hex_encode(&embedded_digest)));
                                ev.insert("computed_digest".to_string(), Value::from(hex_encode(&computed_digest)));
                                ctx.add_finding(
                                    "EFI_SIGNATURE_DIGEST_MISMATCH",
                                    Severity::Critical,
                                    "pe32",
                                    format!("Authenticode {} PE digest mismatch in {file_path}", alg.name()),
                                    ev,
                                    &[],
                                    None,
                                );
                            }
                            let mut chain_ev = Map::new();
                            chain_ev.insert("path".to_string(), Value::from(file_path));
                            chain_ev.insert("algorithm".to_string(), Value::from(alg.name()));
                            chain_ev.insert("digest_matched".to_string(), Value::from(digest_matched));
                            chain_ev.insert("crypto_verified".to_string(), Value::from(false));
                            ctx.add_finding(
                                "EFI_SIGNATURE_UNVERIFIED_CHAIN",
                                Severity::Medium,
                                "pe32",
                                format!(
                                    "Authenticode PKCS#7 certificate chain in {file_path} was not cryptographically verified against trusted UEFI db/PK ({} digest {})",
                                    alg.name(),
                                    if digest_matched { "matched" } else { "mismatched" }
                                ),
                                chain_ev,
                                &["EFI_SIGNATURE_NOT_CRYPTO_VERIFIED"],
                                None,
                            );
                        } else {
                            let mut ev = Map::new();
                            ev.insert("path".to_string(), Value::from(file_path));
                            ev.insert("cert_len".to_string(), Value::from(cert_der.len() as u64));
                            ev.insert("sha256".to_string(), Value::from(sha256_hex(cert_der)));
                            ev.insert("crypto_verified".to_string(), Value::from(false));
                            ctx.add_finding(
                                "EFI_SIGNATURE_DIGEST_MISSING",
                                Severity::High,
                                "pe32",
                                format!(
                                    "Authenticode DER container in {file_path} lacks a valid SpcIndirectDataContent PE digest; signature cannot be verified"
                                ),
                                ev,
                                &["EFI_SIGNATURE_UNVERIFIED_CHAIN"],
                                None,
                            );
                        }
                    }
                }
            }

            let aligned_step = dw_length.saturating_add(7) & !7;
            let pad_start = cur_cert.saturating_add(dw_length);
            let pad_end = cur_cert.saturating_add(aligned_step).min(cert_end);
            if pad_end > pad_start {
                let pad_bytes = data.get(pad_start..pad_end).unwrap_or_default();
                if !is_all_zero(pad_bytes) {
                    let sha = sha256_hex(pad_bytes);
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("stuffing_offset".to_string(), Value::from(pad_start as u64));
                    ev.insert("stuffing_length".to_string(), Value::from(pad_bytes.len() as u64));
                    ev.insert("overlay_offset".to_string(), Value::from(pad_start as u64));
                    ev.insert("overlay_length".to_string(), Value::from(pad_bytes.len() as u64));
                    ev.insert("nonzero_bytes".to_string(), Value::from(count_nonzero(pad_bytes) as u64));
                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                    ctx.add_finding(
                        "EFI_CERT_TABLE_STUFFING",
                        Severity::High,
                        "pe32",
                        format!("Non-zero alignment padding inside WIN_CERTIFICATE in {file_path}"),
                        ev,
                        &["EFI_OVERLAY_DATA_PRESENT", "EFI_TRAILING_OVERLAY"],
                        None,
                    );
                    ctx.add_carved_payload(
                        CarvedSource::PeCertTableStuffing,
                        format!("pe_cert_pad:{file_path}"),
                        None,
                        Some(pad_start as u64),
                        None,
                        sha,
                        pad_bytes,
                    );
                }
            }

            if aligned_step == 0 {
                break;
            }
            cur_cert = cur_cert.saturating_add(aligned_step);
            cert_idx = cert_idx.saturating_add(1);
        }

        valid_cert_region = all_certs_valid && cert_idx > 0;
    }

    if oob_section {
        return;
    }

    // Check Trailing Overlays (accounting cleanly for Authenticode cert table at EOF)
    if valid_cert_region || cert_region_bounds_ok {
        if sec_dir_off > max_raw_end {
            let gap_bytes = data.get(max_raw_end..sec_dir_off).unwrap_or_default();
            let nz_gap = count_nonzero(gap_bytes);
            if nz_gap > 0 || gap_bytes.len() > 64 {
                let sha = sha256_hex(gap_bytes);
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("overlay_offset".to_string(), Value::from(max_raw_end as u64));
                ev.insert("overlay_length".to_string(), Value::from(gap_bytes.len() as u64));
                ev.insert("nonzero_bytes".to_string(), Value::from(nz_gap as u64));
                ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(gap_bytes))));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ctx.add_finding(
                    "EFI_OVERLAY_DATA_PRESENT",
                    Severity::High,
                    "pe32",
                    format!("Hidden pre-certificate overlay ({} bytes) in {file_path}", gap_bytes.len()),
                    ev,
                    &["EFI_TRAILING_OVERLAY"],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::PeOverlay,
                    format!("pe_pre_cert_overlay:{file_path}"),
                    None,
                    Some(max_raw_end as u64),
                    None,
                    sha,
                    gap_bytes,
                );
            }
        }
        let cert_end = sec_dir_off.saturating_add(sec_dir_size);
        let effective_end = max_raw_end.max(cert_end);
        if n > effective_end {
            let tail = data.get(effective_end..n).unwrap_or_default();
            let nz_tail = count_nonzero(tail);
            if nz_tail > 0 || tail.len() > 8 {
                let sha = sha256_hex(tail);
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("overlay_offset".to_string(), Value::from(effective_end as u64));
                ev.insert("overlay_length".to_string(), Value::from(tail.len() as u64));
                ev.insert("nonzero_bytes".to_string(), Value::from(nz_tail as u64));
                ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(tail))));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ctx.add_finding(
                    "EFI_OVERLAY_DATA_PRESENT",
                    Severity::High,
                    "pe32",
                    format!(
                        "Trailing overlay ({} bytes) past Authenticode cert table in {file_path}",
                        tail.len()
                    ),
                    ev,
                    &["EFI_TRAILING_OVERLAY"],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::PeOverlay,
                    format!("pe_post_cert_overlay:{file_path}"),
                    None,
                    Some(effective_end as u64),
                    None,
                    sha,
                    tail,
                );
            }
        }
    } else if sec_dir_off == 0 && sec_dir_size == 0 && n > max_raw_end {
        let tail = data.get(max_raw_end..n).unwrap_or_default();
        let nz_tail = count_nonzero(tail);
        if nz_tail > 0 || tail.len() > 64 {
            let sha = sha256_hex(tail);
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("overlay_offset".to_string(), Value::from(max_raw_end as u64));
            ev.insert("overlay_length".to_string(), Value::from(tail.len() as u64));
            ev.insert("nonzero_bytes".to_string(), Value::from(nz_tail as u64));
            ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(tail))));
            ev.insert("sha256".to_string(), Value::from(sha.clone()));
            ctx.add_finding(
                "EFI_OVERLAY_DATA_PRESENT",
                Severity::High,
                "pe32",
                format!("Trailing overlay ({} bytes) past last PE section in {file_path}", tail.len()),
                ev,
                &["EFI_TRAILING_OVERLAY"],
                None,
            );
            ctx.add_carved_payload(
                CarvedSource::PeOverlay,
                format!("pe_overlay:{file_path}"),
                None,
                Some(max_raw_end as u64),
                None,
                sha,
                tail,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        if let Some(s) = buf.get_mut(off..off.saturating_add(2)) {
            s.copy_from_slice(&v.to_le_bytes());
        }
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        if let Some(s) = buf.get_mut(off..off.saturating_add(4)) {
            s.copy_from_slice(&v.to_le_bytes());
        }
    }

    #[test]
    fn test_pe32_authenticode_der_stub_emits_digest_missing() {
        // Minimal valid PE32+ EFI image with a valid ASN.1 DER stub: SEQUENCE { NULL } (30 02 05 00).
        let cert_der = [0x30u8, 0x02, 0x05, 0x00];
        let win_cert_len = 8u32 + cert_der.len() as u32;
        let sec_dir_off = 0x200usize;
        let mut pe = vec![0u8; sec_dir_off + 16];

        // DOS header + e_lfanew = 0x80
        if let Some(s) = pe.get_mut(0..2) {
            s.copy_from_slice(b"MZ");
        }
        put_u32(&mut pe, 0x3C, 0x80);

        // PE signature + COFF header (AMD64, 1 section, OptionalHeader size 0xF0)
        if let Some(s) = pe.get_mut(0x80..0x84) {
            s.copy_from_slice(b"PE\0\0");
        }
        put_u16(&mut pe, 0x84, 0x8664); // IMAGE_FILE_MACHINE_AMD64
        put_u16(&mut pe, 0x86, 1); // NumberOfSections
        put_u16(&mut pe, 0x94, 0xF0); // SizeOfOptionalHeader

        // OptionalHeader PE32+ at 0x98
        put_u16(&mut pe, 0x98, 0x020B); // PE32+ magic
        put_u32(&mut pe, 0x98 + 16, 0x1000); // AddressOfEntryPoint
        put_u32(&mut pe, 0x98 + 56, 0x2000); // SizeOfImage
        put_u32(&mut pe, 0x98 + 60, 0x200); // SizeOfHeaders
        put_u16(&mut pe, 0x98 + 68, 10); // IMAGE_SUBSYSTEM_EFI_APPLICATION
        put_u32(&mut pe, 0x98 + 108, 16); // NumberOfRvaAndSizes
        // DataDirectory[4] (SECURITY) at OptionalHeader + 112 + 4*8 = 0x98 + 144
        put_u32(&mut pe, 0x98 + 144, sec_dir_off as u32);
        put_u32(&mut pe, 0x98 + 148, 16); // aligned WIN_CERTIFICATE region size

        // WIN_CERTIFICATE header at sec_dir_off
        put_u32(&mut pe, sec_dir_off, win_cert_len);
        put_u16(&mut pe, sec_dir_off + 4, 0x0200); // WIN_CERT_REVISION_2_0
        put_u16(&mut pe, sec_dir_off + 6, 0x0002); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        if let Some(s) = pe.get_mut(sec_dir_off + 8..sec_dir_off + 8 + cert_der.len()) {
            s.copy_from_slice(&cert_der);
        }

        let mut ctx = ScanContext::new("stub_sig.efi", pe.len() as u64);
        analyze_pe32_efi(&mut ctx, &pe, "/EFI/BOOT/STUB_SIG.EFI");

        let codes: Vec<&str> = ctx.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes.contains(&"EFI_SIGNATURE_DIGEST_MISSING"),
            "expected EFI_SIGNATURE_DIGEST_MISSING for SEQUENCE {{ NULL }} stub, got {codes:?}"
        );
    }
}

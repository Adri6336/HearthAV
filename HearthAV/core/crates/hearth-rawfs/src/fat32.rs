//! Cycle-proof pure-Rust FAT32 forensic parser and read-only ESP file extractor.

use crate::bootcfg::{dispatch_boot_artifact, extract_initrd_references};
use crate::reader::{
    contains_subslice, count_nonzero, decode_flags_list, inspect_bootcode, is_all_zero,
    mem_diff_count, read_u16_le, read_u32_le, read_u8, sha256_hex, shannon_entropy, PartitionSlice,
    VisitedBitSet, RAWSCAN_FLAG_ELF_MAGIC, RAWSCAN_FLAG_HLT_SLED,
};
use crate::types::{
    hex_encode, is_random_seed_path, round4, sanitize_bytes_name, sanitize_text_preview,
    strip_leading_zeros, CarvedSource, EspFileEntry, ScanContext, Severity, MAX_DIR_DEPTH,
    MAX_ENTRIES_PER_VOL, MAX_FAT_CHAIN_CLUSTERS, MAX_FILE_READ_BYTES, MAX_PATH_LENGTH,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};

/// Standard `mkfs.fat` / `dosfstools` VBR stub prefix at offset `0x5A`.
const MKFS_FAT_VBR_PREFIX: &[u8] = &[
    0x0e, 0x1f, 0xbe, 0x77, 0x7c, 0xac, 0x22, 0xc0, 0x74, 0x0b, 0x56, 0xb4, 0x0e, 0xbb, 0x07,
    0x00, 0xcd, 0x10, 0x5e, 0xeb, 0xf0, 0x32, 0xe4, 0xcd, 0x16, 0xcd, 0x19, 0xeb, 0xfe,
];

const FAT_PAGE_SIZE: u64 = 65_536;

/// Validated FAT32 BPB geometry and read-only volume accessor.
///
/// Exported publicly so Phase 3B `hearthboot-guardian` can enumerate and read
/// arbitrary ESP-hosted files (e.g. `/EFI/ubuntu/initrd.img`) directly in memory.
pub struct Fat32Volume<'a> {
    pslice: PartitionSlice<'a>,
    label: String,
    vbr: Vec<u8>,
    pub byts_per_sec: u64,
    pub sec_per_clus: u64,
    pub rsvd_sec_cnt: u64,
    pub num_fats: u64,
    pub fat_sz: u64,
    pub tot_sec: u64,
    pub root_clus: u32,
    pub vol_id: u32,
    pub cluster_size: u64,
    pub max_valid_cluster: u32,
    pub fat_bytes: u64,
    pub fat1_off: u64,
    pub data_off: u64,
    fat_cache: HashMap<u64, Vec<u8>>,
}

/// Error detail when opening a FAT32 volume fails.
#[derive(Debug, Clone)]
pub enum Fat32OpenError {
    Truncated {
        summary: String,
        evidence: Map<String, Value>,
    },
    CorruptBpb {
        summary: String,
        evidence: Map<String, Value>,
    },
}

impl<'a> Fat32Volume<'a> {
    /// Open and validate a FAT32 partition slice (overflow & div-by-zero safe).
    pub fn open(pslice: PartitionSlice<'a>, partition_label: &str) -> Result<Self, Fat32OpenError> {
        let vbr = pslice.pread(0, 512);
        if vbr.len() < 512 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(partition_label));
            ev.insert("size".to_string(), Value::from(pslice.size()));
            return Err(Fat32OpenError::Truncated {
                summary: format!("FAT32 partition {partition_label} truncated (< 512 bytes)"),
                evidence: ev,
            });
        }

        let byts_per_sec = u64::from(read_u16_le(&vbr, 11).unwrap_or(0));
        let sec_per_clus = u64::from(read_u8(&vbr, 13).unwrap_or(0));
        let rsvd_sec_cnt = u64::from(read_u16_le(&vbr, 14).unwrap_or(0));
        let num_fats = u64::from(read_u8(&vbr, 16).unwrap_or(0));
        let tot_sec_16 = u64::from(read_u16_le(&vbr, 19).unwrap_or(0));
        let fat_sz_16 = u64::from(read_u16_le(&vbr, 22).unwrap_or(0));
        let tot_sec_32 = u64::from(read_u32_le(&vbr, 32).unwrap_or(0));
        let fat_sz_32 = u64::from(read_u32_le(&vbr, 36).unwrap_or(0));
        let root_clus = read_u32_le(&vbr, 44).unwrap_or(0);
        let vol_id = read_u32_le(&vbr, 67).unwrap_or(0);

        let tot_sec = if tot_sec_32 != 0 { tot_sec_32 } else { tot_sec_16 };
        let fat_sz = if fat_sz_32 != 0 { fat_sz_32 } else { fat_sz_16 };

        let bpb_invalid = !matches!(byts_per_sec, 512 | 1024 | 2048 | 4096)
            || sec_per_clus == 0
            || (sec_per_clus & (sec_per_clus - 1)) != 0
            || sec_per_clus > 128
            || rsvd_sec_cnt == 0
            || !matches!(num_fats, 1 | 2)
            || fat_sz == 0
            || tot_sec == 0;

        if bpb_invalid {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(partition_label));
            ev.insert("BytsPerSec".to_string(), Value::from(byts_per_sec));
            ev.insert("SecPerClus".to_string(), Value::from(sec_per_clus));
            ev.insert("RsvdSecCnt".to_string(), Value::from(rsvd_sec_cnt));
            ev.insert("NumFATs".to_string(), Value::from(num_fats));
            ev.insert("FATSz32".to_string(), Value::from(fat_sz));
            ev.insert("TotSec".to_string(), Value::from(tot_sec));
            return Err(Fat32OpenError::CorruptBpb {
                summary: format!("Invalid/corrupt FAT32 BPB geometry on {partition_label}"),
                evidence: ev,
            });
        }

        let Some(cluster_size) = byts_per_sec.checked_mul(sec_per_clus) else {
            return Err(Self::corrupt_bpb_err(partition_label, "cluster_size overflow"));
        };
        let Some(fats_total_secs) = num_fats.checked_mul(fat_sz) else {
            return Err(Self::corrupt_bpb_err(partition_label, "num_fats*fat_sz overflow"));
        };
        let Some(data_start_sec) = rsvd_sec_cnt.checked_add(fats_total_secs) else {
            return Err(Self::corrupt_bpb_err(partition_label, "data_start_sec overflow"));
        };

        if data_start_sec >= tot_sec {
            let mut ev = Map::new();
            ev.insert("data_start_sec".to_string(), Value::from(data_start_sec));
            ev.insert("tot_sec".to_string(), Value::from(tot_sec));
            return Err(Fat32OpenError::CorruptBpb {
                summary: format!("FAT32 data region starts beyond total sectors on {partition_label}"),
                evidence: ev,
            });
        }

        let data_sectors = tot_sec.saturating_sub(data_start_sec);
        let total_clusters = data_sectors / sec_per_clus;
        let max_valid_cluster_u64 = total_clusters.saturating_add(2);
        let max_valid_cluster = u32::try_from(max_valid_cluster_u64.min(0x0FFF_FFF0)).unwrap_or(0x0FFF_FFF0);

        let Some(fat_bytes) = fat_sz.checked_mul(byts_per_sec) else {
            return Err(Self::corrupt_bpb_err(partition_label, "fat_bytes overflow"));
        };
        let Some(fat1_off) = rsvd_sec_cnt.checked_mul(byts_per_sec) else {
            return Err(Self::corrupt_bpb_err(partition_label, "fat1_off overflow"));
        };
        let Some(data_off) = data_start_sec.checked_mul(byts_per_sec) else {
            return Err(Self::corrupt_bpb_err(partition_label, "data_off overflow"));
        };

        if fat1_off.checked_add(fat_bytes).is_none_or(|e| e > pslice.size())
            || data_off >= pslice.size()
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(partition_label));
            ev.insert("size".to_string(), Value::from(pslice.size()));
            ev.insert("data_off".to_string(), Value::from(data_off));
            return Err(Fat32OpenError::Truncated {
                summary: format!("FAT32 tables or data area truncated on {partition_label}"),
                evidence: ev,
            });
        }

        if root_clus < 2 || root_clus >= max_valid_cluster {
            let mut ev = Map::new();
            ev.insert("root_clus".to_string(), Value::from(root_clus));
            ev.insert("max_valid_cluster".to_string(), Value::from(max_valid_cluster));
            return Err(Fat32OpenError::CorruptBpb {
                summary: format!("FAT32 RootClus ({root_clus}) out of valid cluster range"),
                evidence: ev,
            });
        }

        Ok(Self {
            pslice,
            label: partition_label.to_string(),
            vbr,
            byts_per_sec,
            sec_per_clus,
            rsvd_sec_cnt,
            num_fats,
            fat_sz,
            tot_sec,
            root_clus,
            vol_id,
            cluster_size,
            max_valid_cluster,
            fat_bytes,
            fat1_off,
            data_off,
            fat_cache: HashMap::new(),
        })
    }

    fn corrupt_bpb_err(partition_label: &str, reason: &str) -> Fat32OpenError {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::from(partition_label));
        ev.insert("reason".to_string(), Value::from(reason));
        Fat32OpenError::CorruptBpb {
            summary: format!("Invalid/corrupt FAT32 BPB geometry ({reason}) on {partition_label}"),
            evidence: ev,
        }
    }

    fn read_fat_entry(&mut self, clus: u32) -> u32 {
        let byte_off = u64::from(clus).saturating_mul(4);
        if byte_off.saturating_add(4) > self.fat_bytes {
            return 0x0FFF_FFFF;
        }
        let page_idx = byte_off / FAT_PAGE_SIZE;
        if !self.fat_cache.contains_key(&page_idx) {
            if self.fat_cache.len() > 128 {
                self.fat_cache.clear();
            }
            let page_start = page_idx.saturating_mul(FAT_PAGE_SIZE);
            let avail = self.fat_bytes.saturating_sub(page_start);
            let read_len = usize::try_from(FAT_PAGE_SIZE.min(avail)).unwrap_or(0);
            let abs_off = self.fat1_off.saturating_add(page_start);
            let page = self.pslice.pread(abs_off, read_len);
            self.fat_cache.insert(page_idx, page);
        }
        let Some(page) = self.fat_cache.get(&page_idx) else {
            return 0x0FFF_FFFF;
        };
        let rel = usize::try_from(byte_off.saturating_sub(page_idx.saturating_mul(FAT_PAGE_SIZE)))
            .unwrap_or(usize::MAX);
        read_u32_le(page, rel).map_or(0x0FFF_FFFF, |v| v & 0x0FFF_FFFF)
    }

    fn cluster_offset(&self, clus: u32) -> Option<u64> {
        let rel_clus = u64::from(clus).checked_sub(2)?;
        let delta = rel_clus.checked_mul(self.cluster_size)?;
        self.data_off.checked_add(delta)
    }

    fn read_chain_bytes(&self, chain: &[u32], byte_limit: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(byte_limit.min(1024 * 1024));
        let mut rem = byte_limit;
        let clus_sz = usize::try_from(self.cluster_size).unwrap_or(0);
        for &clus in chain {
            if rem == 0 {
                break;
            }
            let Some(off) = self.cluster_offset(clus) else {
                break;
            };
            let take = clus_sz.min(rem);
            let raw = self.pslice.pread(off, take);
            if raw.is_empty() {
                break;
            }
            rem = rem.saturating_sub(raw.len());
            out.extend_from_slice(&raw);
        }
        out
    }

    /// Cycle-proof cluster chain walker without recording findings (for public extraction APIs).
    fn walk_chain_quiet(&mut self, start_clus: u32, max_clusters: usize) -> Vec<u32> {
        if start_clus < 2 || start_clus >= self.max_valid_cluster {
            return Vec::new();
        }
        let mut chain = Vec::new();
        let mut visited = VisitedBitSet::with_capacity_bits(u64::from(self.max_valid_cluster));
        let mut cur = start_clus;
        while cur >= 2 && cur < self.max_valid_cluster {
            if !visited.insert(u64::from(cur)) {
                break;
            }
            chain.push(cur);
            if chain.len() >= max_clusters {
                break;
            }
            let nxt = self.read_fat_entry(cur);
            if nxt >= 0x0FFF_FFF8 || nxt == 0x0FFF_FFF7 || nxt < 2 || nxt >= self.max_valid_cluster {
                break;
            }
            cur = nxt;
        }
        chain
    }

    /// Enumerate all live files and directories in the FAT32 volume (cycle-proof, read-only).
    pub fn list_files(&mut self) -> Vec<EspFileEntry> {
        let mut entries = Vec::new();
        let mut visited_dirs = VisitedBitSet::with_capacity_bits(u64::from(self.max_valid_cluster));
        let mut queue: VecDeque<(u32, String, usize)> = VecDeque::new();
        queue.push_back((self.root_clus, String::new(), 0));
        let mut total_seen = 0usize;
        let clus_sz = usize::try_from(self.cluster_size).unwrap_or(0);

        while let Some((dir_clus, dir_path, depth)) = queue.pop_front() {
            if depth > MAX_DIR_DEPTH || !visited_dirs.insert(u64::from(dir_clus)) {
                continue;
            }
            let dir_chain = self.walk_chain_quiet(dir_clus, 4096);
            let mut pending_lfn: Vec<(u8, [u8; 26])> = Vec::new();
            let mut pending_csum: Option<u8> = None;
            let mut hit_eod = false;

            for clus in dir_chain {
                if hit_eod {
                    break;
                }
                let Some(off_base) = self.cluster_offset(clus) else {
                    continue;
                };
                let cbuf = self.pslice.pread(off_base, clus_sz);
                let mut off = 0usize;
                while off.saturating_add(32) <= cbuf.len() {
                    total_seen = total_seen.saturating_add(1);
                    if total_seen > MAX_ENTRIES_PER_VOL {
                        return entries;
                    }
                    let Some(ent) = cbuf.get(off..off.saturating_add(32)) else {
                        break;
                    };
                    off = off.saturating_add(32);
                    let first_byte = read_u8(ent, 0).unwrap_or(0);
                    let attr = read_u8(ent, 11).unwrap_or(0);
                    if first_byte == 0x00 {
                        hit_eod = true;
                        break;
                    }
                    if first_byte == 0xE5 {
                        pending_lfn.clear();
                        pending_csum = None;
                        continue;
                    }
                    if attr == 0x0F {
                        let seq_ord = first_byte & 0x1F;
                        let is_last = (first_byte & 0x40) != 0;
                        let csum = read_u8(ent, 13).unwrap_or(0);
                        if is_last || pending_csum.is_some_and(|c| c != csum) {
                            pending_lfn.clear();
                        }
                        pending_csum = Some(csum);
                        pending_lfn.push((seq_ord, decode_lfn_entry_chars(ent)));
                        continue;
                    }
                    if (attr & 0x08) != 0 {
                        pending_lfn.clear();
                        pending_csum = None;
                        continue;
                    }
                    let raw_short = ent.get(0..11).unwrap_or_default();
                    let short_name = decode_fat_short_name(raw_short);
                    let mut raw_name = short_name.as_bytes().to_vec();
                    if !pending_lfn.is_empty() {
                        if pending_csum == Some(fat83_checksum(raw_short)) {
                            let lfn_bytes = decode_lfn_sequence(&pending_lfn);
                            if !lfn_bytes.is_empty() {
                                raw_name = lfn_bytes;
                            }
                        }
                        pending_lfn.clear();
                        pending_csum = None;
                    }
                    if short_name == "." || short_name == ".." {
                        continue;
                    }
                    let safe_name = sanitize_bytes_name(&raw_name).text;
                    let full_path = if dir_path.is_empty() {
                        format!("/{safe_name}")
                    } else {
                        format!("{dir_path}/{safe_name}")
                    };
                    if full_path.len() > MAX_PATH_LENGTH {
                        continue;
                    }
                    let fst_hi = u32::from(read_u16_le(ent, 20).unwrap_or(0));
                    let fst_lo = u32::from(read_u16_le(ent, 26).unwrap_or(0));
                    let first_clus = (fst_hi << 16) | fst_lo;
                    let file_size = read_u32_le(ent, 28).unwrap_or(0);
                    let is_dir = (attr & 0x10) != 0;

                    entries.push(EspFileEntry {
                        path: full_path.clone(),
                        first_cluster: first_clus,
                        size: file_size,
                        is_dir,
                    });
                    if is_dir && first_clus >= 2 && first_clus < self.max_valid_cluster {
                        queue.push_back((first_clus, full_path, depth.saturating_add(1)));
                    }
                }
            }
        }

        entries
    }

    /// Read an arbitrary ESP file by case-insensitive path directly in memory.
    pub fn read_file_bytes(&mut self, target_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let want = normalize_esp_path(target_path);
        let files = self.list_files();
        let entry = files
            .into_iter()
            .find(|e| !e.is_dir && normalize_esp_path(&e.path) == want)?;
        if entry.first_cluster < 2 || entry.first_cluster >= self.max_valid_cluster {
            return Some(Vec::new());
        }
        let read_sz = usize::try_from(entry.size).unwrap_or(max_bytes).min(max_bytes);
        if read_sz == 0 {
            return Some(Vec::new());
        }
        let clus_sz = usize::try_from(self.cluster_size).unwrap_or(4096).max(1);
        let needed_clus = read_sz.saturating_add(clus_sz - 1) / clus_sz;
        let chain = self.walk_chain_quiet(
            entry.first_cluster,
            needed_clus.min(MAX_FAT_CHAIN_CLUSTERS),
        );
        Some(self.read_chain_bytes(&chain, read_sz))
    }

    /// Discover and read ESP-hosted initrd / initramfs blobs (for Phase 3B `SEAM-02` support).
    pub fn find_esp_initrds(&mut self, max_bytes_per_file: usize) -> Vec<(String, Vec<u8>)> {
        let files = self.list_files();
        let mut by_norm: HashMap<String, EspFileEntry> = HashMap::new();
        let mut want_paths: HashSet<String> = HashSet::new();

        for f in &files {
            if !f.is_dir {
                by_norm.insert(normalize_esp_path(&f.path), f.clone());
            }
        }

        // 1. Parse grub.cfg & systemd-boot entries on ESP for referenced initrd paths
        for f in &files {
            if f.is_dir || f.size == 0 {
                continue;
            }
            let lp = normalize_esp_path(&f.path);
            let base = lp.rsplit('/').next().unwrap_or("");
            let is_cfg = base == "grub.cfg"
                || (lp.contains("/loader/entries/") && base.ends_with(".conf"));
            if is_cfg {
                let chain = self.walk_chain_quiet(f.first_cluster, 512);
                let sz = usize::try_from(f.size).unwrap_or(0).min(2 * 1024 * 1024);
                let data = self.read_chain_bytes(&chain, sz);
                for ref_path in extract_initrd_references(&data) {
                    let norm_ref = normalize_esp_path(&ref_path);
                    if by_norm.contains_key(&norm_ref) {
                        want_paths.insert(norm_ref);
                    }
                }
            }
            // 2. Auto-discover any initrd*/initramfs* file placed directly on the ESP
            if lp.starts_with("/efi/")
                && (base.starts_with("initrd") || base.starts_with("initramfs"))
                && f.size >= 64
            {
                want_paths.insert(lp);
            }
        }

        let mut sorted: Vec<String> = want_paths.into_iter().collect();
        sorted.sort();
        let mut out = Vec::new();
        let clus_sz = usize::try_from(self.cluster_size).unwrap_or(4096).max(1);
        for norm_p in sorted {
            if let Some(entry) = by_norm.get(&norm_p) {
                let sz = usize::try_from(entry.size)
                    .unwrap_or(max_bytes_per_file)
                    .min(max_bytes_per_file);
                if sz == 0 || entry.first_cluster < 2 {
                    continue;
                }
                let needed = sz.saturating_add(clus_sz - 1) / clus_sz;
                let chain = self.walk_chain_quiet(
                    entry.first_cluster,
                    needed.min(MAX_FAT_CHAIN_CLUSTERS),
                );
                let blob = self.read_chain_bytes(&chain, sz);
                if !blob.is_empty() {
                    out.push((entry.path.clone(), blob));
                }
            }
        }
        out
    }

    /// Perform full cycle-proof forensic audit of this FAT32 partition.
    pub fn scan(&mut self, ctx: &mut ScanContext) {
        ctx.register_fs_uuid("fat32", &format!("{:08x}", self.vol_id), &self.label);
        inspect_fat32_vbr_bootcode(ctx, &self.vbr, &self.label);

        // 1. FAT1 vs FAT2 Consistency Check
        if self.num_fats >= 2 {
            if let Some(fat2_sec) = self.rsvd_sec_cnt.checked_add(self.fat_sz) {
                if let Some(fat2_off) = fat2_sec.checked_mul(self.byts_per_sec) {
                    if fat2_off.checked_add(self.fat_bytes).is_some_and(|e| e <= self.pslice.size())
                    {
                        let chunk_sz: u64 = 1024 * 1024;
                        let mut diff_total = 0u64;
                        let mut first_diff_abs: Option<u64> = None;
                        let mut pos = 0u64;
                        while pos < self.fat_bytes {
                            let c = usize::try_from(chunk_sz.min(self.fat_bytes.saturating_sub(pos)))
                                .unwrap_or(0);
                            if c == 0 {
                                break;
                            }
                            let b1 = self.pslice.pread(self.fat1_off.saturating_add(pos), c);
                            let b2 = self.pslice.pread(fat2_off.saturating_add(pos), c);
                            let (d, fd) = mem_diff_count(&b1, &b2);
                            if d > 0 {
                                diff_total = diff_total.saturating_add(d as u64);
                                if first_diff_abs.is_none() {
                                    if let Some(rel_fd) = fd {
                                        first_diff_abs = Some(pos.saturating_add(rel_fd as u64));
                                    }
                                }
                            }
                            pos = pos.saturating_add(c as u64);
                        }
                        if diff_total > 0 {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("diff_bytes".to_string(), Value::from(diff_total));
                            ev.insert(
                                "first_diff_offset".to_string(),
                                first_diff_abs.map_or(Value::Null, Value::from),
                            );
                            ev.insert(
                                "first_diff_cluster".to_string(),
                                first_diff_abs.map_or(Value::Null, |off| Value::from(off / 4)),
                            );
                            ctx.add_finding(
                                "FAT32_FAT_TABLE_MISMATCH",
                                Severity::High,
                                "fat32",
                                format!(
                                    "FAT1 vs FAT2 divergence ({diff_total} differing bytes) on {}",
                                    self.label
                                ),
                                ev,
                                &["FAT_TABLE_DIVERGENCE"],
                                None,
                            );
                        }
                    }
                }
            }
        }

        // 2. Iterative Directory Tree Walk with visited-cluster bitset & crosslink detection
        let mut cluster_owners: HashMap<u32, String> = HashMap::new();
        let mut visited_dir_clusters =
            VisitedBitSet::with_capacity_bits(u64::from(self.max_valid_cluster));
        let mut queue: VecDeque<(u32, String, usize)> = VecDeque::new();
        queue.push_back((self.root_clus, String::new(), 0));
        let mut total_entries = 0usize;
        let clus_sz = usize::try_from(self.cluster_size).unwrap_or(0);

        while let Some((dir_clus, dir_path, depth)) = queue.pop_front() {
            if visited_dir_clusters.contains(u64::from(dir_clus)) {
                continue;
            }
            if depth > MAX_DIR_DEPTH {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("path".to_string(), Value::from(dir_path.clone()));
                ev.insert("depth".to_string(), Value::from(depth as u64));
                ctx.add_gap(
                    "RESILIENCE_DIR_DEPTH_EXCEEDED",
                    format!("FAT32 directory recursion depth > {MAX_DIR_DEPTH} at {dir_path}"),
                    ev,
                    &[],
                    None,
                );
                continue;
            }
            visited_dir_clusters.insert(u64::from(dir_clus));
            ctx.stats.dirs_inspected = ctx.stats.dirs_inspected.saturating_add(1);

            let dir_display = if dir_path.is_empty() { "/" } else { &dir_path };
            let (dir_chain, _) = self.walk_cluster_chain(
                ctx,
                &mut cluster_owners,
                dir_clus,
                dir_display,
                4096,
                true,
            );

            let mut pending_lfn: Vec<(u8, [u8; 26])> = Vec::new();
            let mut pending_lfn_csum: Option<u8> = None;
            let mut pending_lfn_clus = dir_clus;
            let mut hit_eod = false;

            for clus in dir_chain {
                let Some(clus_off) = self.cluster_offset(clus) else {
                    continue;
                };
                let cbuf = self.pslice.pread(clus_off, clus_sz);
                if cbuf.len() < 32 {
                    continue;
                }

                if hit_eod {
                    let nz = count_nonzero(&cbuf);
                    if nz > 0 {
                        let sha = sha256_hex(&cbuf);
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("directory".to_string(), Value::from(dir_display));
                        ev.insert("cluster".to_string(), Value::from(clus));
                        ev.insert("offset_in_cluster".to_string(), Value::from(0u64));
                        ev.insert("nonzero_bytes".to_string(), Value::from(nz as u64));
                        ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(&cbuf))));
                        ev.insert("preview".to_string(), Value::from(sanitize_text_preview(&cbuf, 64)));
                        ctx.add_finding(
                            "FAT32_POST_EOD_DIR_SLACK",
                            Severity::High,
                            "fat32",
                            format!(
                                "Non-zero post-EOD directory cluster slack in {dir_display} (cluster {clus})"
                            ),
                            ev,
                            &[],
                            None,
                        );
                        ctx.add_carved_payload(
                            CarvedSource::Fat32PostEodSlack,
                            format!("fat32_post_eod:{dir_display}:clus_{clus}"),
                            Some(&self.label),
                            Some(self.pslice.base_offset().saturating_add(clus_off)),
                            None,
                            sha,
                            &cbuf,
                        );
                    }
                    continue;
                }

                let mut off = 0usize;
                while off.saturating_add(32) <= cbuf.len() {
                    total_entries = total_entries.saturating_add(1);
                    if total_entries > MAX_ENTRIES_PER_VOL {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ctx.add_gap(
                            "RESILIENCE_ENTRY_CAP_EXCEEDED",
                            format!("FAT32 entry cap ({MAX_ENTRIES_PER_VOL}) reached on {}", self.label),
                            ev,
                            &[],
                            None,
                        );
                        return;
                    }

                    let Some(ent) = cbuf.get(off..off.saturating_add(32)) else {
                        break;
                    };
                    let entry_off = off;
                    off = off.saturating_add(32);

                    let first_byte = read_u8(ent, 0).unwrap_or(0);
                    let attr = read_u8(ent, 11).unwrap_or(0);

                    // End-of-directory sentinel (0x00)
                    if first_byte == 0x00 {
                        flush_orphan_lfn(
                            ctx,
                            &self.label,
                            dir_display,
                            pending_lfn_clus,
                            &mut pending_lfn,
                            &mut pending_lfn_csum,
                            "interrupted_by_eod",
                        );
                        hit_eod = true;
                        let rem_slack = cbuf.get(entry_off.saturating_add(32)..).unwrap_or_default();
                        if !rem_slack.is_empty() {
                            let nz = count_nonzero(rem_slack);
                            if nz > 0 {
                                let sha = sha256_hex(rem_slack);
                                let mut ev = Map::new();
                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                ev.insert("directory".to_string(), Value::from(dir_display));
                                ev.insert("cluster".to_string(), Value::from(clus));
                                ev.insert(
                                    "offset_in_cluster".to_string(),
                                    Value::from(entry_off.saturating_add(32) as u64),
                                );
                                ev.insert("nonzero_bytes".to_string(), Value::from(nz as u64));
                                ev.insert(
                                    "entropy".to_string(),
                                    Value::from(round4(shannon_entropy(rem_slack))),
                                );
                                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                                ev.insert(
                                    "preview".to_string(),
                                    Value::from(sanitize_text_preview(strip_leading_zeros(rem_slack), 64)),
                                );
                                ctx.add_finding(
                                    "FAT32_POST_EOD_DIR_SLACK",
                                    Severity::High,
                                    "fat32",
                                    format!("Non-zero data hidden past FAT32 EOD sentinel in {dir_display}"),
                                    ev,
                                    &[],
                                    None,
                                );
                                ctx.add_carved_payload(
                                    CarvedSource::Fat32PostEodSlack,
                                    format!("fat32_post_eod:{dir_display}:clus_{clus}"),
                                    Some(&self.label),
                                    Some(
                                        self.pslice
                                            .base_offset()
                                            .saturating_add(clus_off)
                                            .saturating_add(entry_off.saturating_add(32) as u64),
                                    ),
                                    None,
                                    sha,
                                    rem_slack,
                                );
                            }
                        }
                        break;
                    }

                    // Deleted entry (0xE5)
                    if first_byte == 0xE5 {
                        flush_orphan_lfn(
                            ctx,
                            &self.label,
                            dir_display,
                            pending_lfn_clus,
                            &mut pending_lfn,
                            &mut pending_lfn_csum,
                            "interrupted_by_deleted_entry",
                        );
                        if attr == 0x0F || (attr & 0x08) != 0 {
                            continue;
                        }
                        let fst_hi = u32::from(read_u16_le(ent, 20).unwrap_or(0));
                        let fst_lo = u32::from(read_u16_le(ent, 26).unwrap_or(0));
                        let del_clus = (fst_hi << 16) | fst_lo;
                        let del_size = read_u32_le(ent, 28).unwrap_or(0);
                        let mut raw_del_11 = [b'?'; 11];
                        if let (Some(dst), Some(src)) = (raw_del_11.get_mut(1..11), ent.get(1..11)) {
                            dst.copy_from_slice(src);
                        }
                        let del_name = decode_fat_short_name(&raw_del_11);
                        if del_clus >= 2 && del_clus < self.max_valid_cluster {
                            let read_cap = (usize::try_from(del_size).unwrap_or(0))
                                .max(clus_sz)
                                .min(256 * 1024);
                            let max_cl = read_cap.saturating_add(clus_sz.max(1) - 1) / clus_sz.max(1);
                            let (mut dchain, _) = self.walk_cluster_chain(
                                ctx,
                                &mut cluster_owners,
                                del_clus,
                                &format!("{dir_path}/{del_name}(deleted)"),
                                max_cl.max(1),
                                false,
                            );
                            if dchain.is_empty() {
                                dchain.push(del_clus);
                            }
                            let payload = self.read_chain_bytes(&dchain, read_cap);
                            let nz_pay = count_nonzero(&payload);
                            if nz_pay > 0 {
                                let sha = sha256_hex(&payload);
                                let mut ev = Map::new();
                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                ev.insert("directory".to_string(), Value::from(dir_display));
                                ev.insert(
                                    "deleted_name".to_string(),
                                    Value::from(sanitize_bytes_name(del_name.as_bytes()).text),
                                );
                                ev.insert("first_cluster".to_string(), Value::from(del_clus));
                                ev.insert("declared_size".to_string(), Value::from(del_size));
                                ev.insert("recovered_bytes".to_string(), Value::from(payload.len() as u64));
                                ev.insert("nonzero_bytes".to_string(), Value::from(nz_pay as u64));
                                ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(&payload))));
                                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                                ev.insert(
                                    "preview".to_string(),
                                    Value::from(sanitize_text_preview(&payload, 64)),
                                );
                                ctx.add_finding(
                                    "FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN",
                                    Severity::High,
                                    "fat32",
                                    format!(
                                        "Deleted FAT32 entry '{del_name}' in {dir_display} retains recoverable payload at cluster {del_clus}"
                                    ),
                                    ev,
                                    &["FAT32_DELETED_ENTRY_RECOVERABLE"],
                                    None,
                                );
                                let del_off = self
                                    .cluster_offset(del_clus)
                                    .map(|o| self.pslice.base_offset().saturating_add(o));
                                ctx.add_carved_payload(
                                    CarvedSource::Fat32DeletedEntry,
                                    format!("fat32_deleted:{dir_display}/{del_name}"),
                                    Some(&self.label),
                                    del_off,
                                    None,
                                    sha,
                                    &payload,
                                );
                            }
                        }
                        continue;
                    }

                    // Long File Name (LFN) entry
                    if attr == 0x0F {
                        let seq_ord = first_byte & 0x1F;
                        let is_last_lfn = (first_byte & 0x40) != 0;
                        let lfn_csum = read_u8(ent, 13).unwrap_or(0);
                        if is_last_lfn && !pending_lfn.is_empty() {
                            flush_orphan_lfn(
                                ctx,
                                &self.label,
                                dir_display,
                                pending_lfn_clus,
                                &mut pending_lfn,
                                &mut pending_lfn_csum,
                                "new_lfn_started_without_short_entry",
                            );
                        }
                        if pending_lfn.is_empty() {
                            pending_lfn_csum = Some(lfn_csum);
                            pending_lfn_clus = clus;
                        } else if pending_lfn_csum != Some(lfn_csum) {
                            flush_orphan_lfn(
                                ctx,
                                &self.label,
                                dir_display,
                                pending_lfn_clus,
                                &mut pending_lfn,
                                &mut pending_lfn_csum,
                                "lfn_checksum_change_mid_sequence",
                            );
                            pending_lfn_csum = Some(lfn_csum);
                            pending_lfn_clus = clus;
                        }
                        pending_lfn.push((seq_ord, decode_lfn_entry_chars(ent)));
                        continue;
                    }

                    // Volume label entry
                    if (attr & 0x08) != 0 {
                        flush_orphan_lfn(
                            ctx,
                            &self.label,
                            dir_display,
                            pending_lfn_clus,
                            &mut pending_lfn,
                            &mut pending_lfn_csum,
                            "interrupted_by_volume_label",
                        );
                        continue;
                    }

                    // Regular 8.3 directory or file entry
                    let raw_short = ent.get(0..11).unwrap_or_default();
                    let short_name = decode_fat_short_name(raw_short);
                    let mut raw_entry_name = short_name.as_bytes().to_vec();
                    if !pending_lfn.is_empty() {
                        let expected_csum = fat83_checksum(raw_short);
                        if pending_lfn_csum == Some(expected_csum) {
                            let lfn_bytes = decode_lfn_sequence(&pending_lfn);
                            if !lfn_bytes.is_empty() {
                                raw_entry_name = lfn_bytes;
                            }
                            pending_lfn.clear();
                            pending_lfn_csum = None;
                        } else {
                            flush_orphan_lfn(
                                ctx,
                                &self.label,
                                dir_display,
                                pending_lfn_clus,
                                &mut pending_lfn,
                                &mut pending_lfn_csum,
                                &format!("checksum_mismatch_before_{short_name}"),
                            );
                        }
                    }

                    if short_name == "." || short_name == ".." {
                        continue;
                    }

                    let safe_name = ctx.check_name_hygiene(
                        &raw_entry_name,
                        &format!("{}:{dir_display}", self.label),
                    );
                    let full_path = if dir_path.is_empty() {
                        format!("/{safe_name}")
                    } else {
                        format!("{dir_path}/{safe_name}")
                    };
                    if full_path.len() > MAX_PATH_LENGTH {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert(
                            "path_prefix".to_string(),
                            Value::from(full_path.chars().take(256).collect::<String>()),
                        );
                        ev.insert("length".to_string(), Value::from(full_path.len() as u64));
                        ctx.add_gap(
                            "RESILIENCE_PATH_LENGTH_EXCEEDED",
                            format!("FAT32 path length exceeded {MAX_PATH_LENGTH} bytes"),
                            ev,
                            &[],
                            None,
                        );
                        continue;
                    }

                    let crt_tenth = read_u8(ent, 13).unwrap_or(0);
                    let crt_time = read_u16_le(ent, 14).unwrap_or(0);
                    let crt_date = read_u16_le(ent, 16).unwrap_or(0);
                    let fst_hi = u32::from(read_u16_le(ent, 20).unwrap_or(0));
                    let wrt_time = read_u16_le(ent, 22).unwrap_or(0);
                    let wrt_date = read_u16_le(ent, 24).unwrap_or(0);
                    let fst_lo = u32::from(read_u16_le(ent, 26).unwrap_or(0));
                    let first_clus = (fst_hi << 16) | fst_lo;
                    let file_size = read_u32_le(ent, 28).unwrap_or(0);

                    if !is_random_seed_path(&full_path) {
                        validate_fat_timestamps(
                            ctx,
                            &full_path,
                            crt_tenth,
                            crt_time,
                            crt_date,
                            wrt_time,
                            wrt_date,
                        );
                    }

                    let is_dir = (attr & 0x10) != 0;
                    if is_dir {
                        if first_clus >= 2 && first_clus < self.max_valid_cluster {
                            queue.push_back((first_clus, full_path, depth.saturating_add(1)));
                        }
                    } else {
                        ctx.stats.files_inspected = ctx.stats.files_inspected.saturating_add(1);
                        if first_clus >= 2 && first_clus < self.max_valid_cluster {
                            let (fchain, _) = self.walk_cluster_chain(
                                ctx,
                                &mut cluster_owners,
                                first_clus,
                                &full_path,
                                MAX_FAT_CHAIN_CLUSTERS,
                                true,
                            );

                            // Check file tail slack in last cluster
                            if !fchain.is_empty() && file_size > 0 && !is_random_seed_path(&full_path)
                            {
                                let fsize_u64 = u64::from(file_size);
                                let used_in_last = fsize_u64 % self.cluster_size;
                                if used_in_last != 0 {
                                    let last_idx = usize::try_from((fsize_u64 - 1) / self.cluster_size)
                                        .unwrap_or(usize::MAX);
                                    if let Some(&last_clus) = fchain.get(last_idx) {
                                        if let Some(lc_off) = self.cluster_offset(last_clus) {
                                            let last_raw = self.pslice.pread(lc_off, clus_sz);
                                            let u_off = usize::try_from(used_in_last).unwrap_or(last_raw.len());
                                            let slack = last_raw.get(u_off..).unwrap_or_default();
                                            let nz_slack = count_nonzero(slack);
                                            if nz_slack > 0 {
                                                let sha = sha256_hex(slack);
                                                let mut ev = Map::new();
                                                ev.insert("filesystem".to_string(), Value::from("fat32"));
                                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                                ev.insert("path".to_string(), Value::from(full_path.clone()));
                                                ev.insert("cluster".to_string(), Value::from(last_clus));
                                                ev.insert("logical_size".to_string(), Value::from(file_size));
                                                ev.insert("cluster_size".to_string(), Value::from(self.cluster_size));
                                                ev.insert("slack_bytes_nonzero".to_string(), Value::from(nz_slack as u64));
                                                ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(slack))));
                                                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                                                ev.insert(
                                                    "preview".to_string(),
                                                    Value::from(sanitize_text_preview(strip_leading_zeros(slack), 64)),
                                                );
                                                ctx.add_finding(
                                                    "FS_FILE_TAIL_SLACK_NONZERO",
                                                    Severity::High,
                                                    "fat32",
                                                    format!(
                                                        "Non-zero file tail slack ({nz_slack} bytes) in FAT32 file {full_path}"
                                                    ),
                                                    ev,
                                                    &["FAT32_FILE_TAIL_SLACK"],
                                                    None,
                                                );
                                                ctx.add_carved_payload(
                                                    CarvedSource::Fat32FileTailSlack,
                                                    format!("fat32_tail_slack:{full_path}"),
                                                    Some(&self.label),
                                                    Some(
                                                        self.pslice
                                                            .base_offset()
                                                            .saturating_add(lc_off)
                                                            .saturating_add(used_in_last),
                                                    ),
                                                    None,
                                                    sha,
                                                    slack,
                                                );
                                            }
                                        }
                                    }
                                }
                            }

                            // Audit boot-chain files (.efi, grub.cfg, grubenv, systemd-boot configs)
                            let low_path = full_path.to_ascii_lowercase();
                            let is_boot_target = low_path.ends_with(".efi")
                                || low_path.ends_with("/grub.cfg")
                                || low_path.ends_with("/grubenv")
                                || low_path.ends_with("/loader/loader.conf")
                                || (low_path.contains("/loader/entries/") && low_path.ends_with(".conf"));
                            if is_boot_target && !fchain.is_empty() && !is_random_seed_path(&full_path) {
                                let read_sz = usize::try_from(file_size)
                                    .unwrap_or(MAX_FILE_READ_BYTES)
                                    .min(MAX_FILE_READ_BYTES);
                                if read_sz > 0 {
                                    let fdata = self.read_chain_bytes(&fchain, read_sz);
                                    dispatch_boot_artifact(ctx, &full_path, &fdata);
                                }
                            }
                        }
                    }
                }
            }

            // End of all clusters in this directory: flush any dangling LFN entries
            flush_orphan_lfn(
                ctx,
                &self.label,
                dir_display,
                pending_lfn_clus,
                &mut pending_lfn,
                &mut pending_lfn_csum,
                "dangling_at_end_of_directory",
            );
        }
    }

    fn walk_cluster_chain(
        &mut self,
        ctx: &mut ScanContext,
        cluster_owners: &mut HashMap<u32, String>,
        start_clus: u32,
        owner_path: &str,
        max_clusters: usize,
        record_ownership: bool,
    ) -> (Vec<u32>, bool) {
        if start_clus < 2 || start_clus >= self.max_valid_cluster {
            return (Vec::new(), false);
        }
        let mut chain = Vec::new();
        let mut visited = VisitedBitSet::with_capacity_bits(u64::from(self.max_valid_cluster));
        let mut cur = start_clus;
        let mut had_err = false;

        while cur >= 2 && cur < self.max_valid_cluster {
            if !visited.insert(u64::from(cur)) {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("cycle_cluster".to_string(), Value::from(cur));
                ev.insert("chain_len".to_string(), Value::from(chain.len() as u64));
                let dk = format!("fat_cycle:{}:{cur}", self.label);
                ctx.add_gap(
                    "RESILIENCE_FAT32_CLUSTER_CYCLE",
                    format!("Circular FAT32 cluster chain at cluster {cur} for {owner_path}"),
                    ev,
                    &["MALFORMED_FAT_CYCLE"],
                    Some(&dk),
                );
                had_err = true;
                break;
            }

            if record_ownership {
                if let Some(prev_owner) = cluster_owners.get(&cur) {
                    if prev_owner != owner_path {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("cluster".to_string(), Value::from(cur));
                        ev.insert("first_owner".to_string(), Value::from(prev_owner.clone()));
                        ev.insert("second_owner".to_string(), Value::from(owner_path));
                        let dk = format!("fat_crosslink:{}:{cur}", self.label);
                        ctx.add_gap(
                            "RESILIENCE_FAT32_CROSSLINK",
                            format!(
                                "Cross-linked FAT32 cluster {cur} shared by '{prev_owner}' and '{owner_path}'"
                            ),
                            ev,
                            &[],
                            Some(&dk),
                        );
                        had_err = true;
                    }
                } else {
                    cluster_owners.insert(cur, owner_path.to_string());
                }
            }

            chain.push(cur);
            if chain.len() >= max_clusters {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("start_cluster".to_string(), Value::from(start_clus));
                ctx.add_gap(
                    "RESILIENCE_FAT32_CHAIN_CAP",
                    format!("FAT32 cluster chain cap ({max_clusters}) exceeded for {owner_path}"),
                    ev,
                    &[],
                    None,
                );
                had_err = true;
                break;
            }

            let nxt = self.read_fat_entry(cur);
            if nxt >= 0x0FFF_FFF8 {
                break;
            }
            if nxt == 0x0FFF_FFF7 || nxt == 0 || nxt < 2 || nxt >= self.max_valid_cluster {
                if nxt != 0 {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("path".to_string(), Value::from(owner_path));
                    ev.insert("cluster".to_string(), Value::from(cur));
                    ev.insert("next".to_string(), Value::from(nxt));
                    ctx.add_gap(
                        "RESILIENCE_FAT32_BAD_CLUSTER",
                        format!("Invalid next cluster 0x{nxt:x} in FAT32 chain for {owner_path}"),
                        ev,
                        &[],
                        None,
                    );
                    had_err = true;
                }
                break;
            }
            cur = nxt;
        }
        (chain, had_err)
    }
}

/// Top-level FAT32 forensic scanner entry point for a partition slice.
pub fn scan_fat32_partition(
    ctx: &mut ScanContext,
    pslice: PartitionSlice<'_>,
    partition_label: &str,
) {
    match Fat32Volume::open(pslice, partition_label) {
        Ok(mut vol) => vol.scan(ctx),
        Err(Fat32OpenError::Truncated { summary, evidence }) => {
            ctx.add_gap("RESILIENCE_TRUNCATED_IMAGE", summary, evidence, &[], None);
        }
        Err(Fat32OpenError::CorruptBpb { summary, evidence }) => {
            ctx.add_gap(
                "RESILIENCE_FAT32_CORRUPT_BPB",
                summary,
                evidence,
                &["RESILIENCE_FAT32_MALFORMED_BPB"],
                None,
            );
        }
    }
}

fn normalize_esp_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    let trimmed = p.trim();
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    with_slash.to_ascii_lowercase()
}

fn inspect_fat32_vbr_bootcode(ctx: &mut ScanContext, vbr: &[u8], partition_label: &str) {
    if vbr.len() < 512 {
        return;
    }
    let oem = vbr.get(3..11).unwrap_or_default();
    let boot = vbr.get(0x5A..0x1FE).unwrap_or_default();
    if is_all_zero(boot) {
        return;
    }

    let bc_info = inspect_bootcode(boot);

    // Standard mkfs.fat / dosfstools stub
    if boot.starts_with(MKFS_FAT_VBR_PREFIX)
        && contains_subslice(boot.get(..140.min(boot.len())).unwrap_or_default(), b"This is not a bootable disk")
    {
        let trailing = boot.get(140..).unwrap_or_default();
        let trailing_nz = count_nonzero(trailing);
        if trailing_nz == 0 && bc_info.max_nop_run < 8 {
            return;
        }
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::from(partition_label));
        ev.insert("trailing_nonzero_bytes".to_string(), Value::from(trailing_nz as u64));
        ev.insert("sha256".to_string(), Value::from(sha256_hex(boot)));
        ctx.add_finding(
            "BOOT_VBR_CODE_MODIFIED",
            Severity::High,
            "boot_chain",
            format!("Unexpected payload appended to FAT32 VBR boot code on {partition_label}"),
            ev,
            &[],
            None,
        );
        return;
    }

    const BENIGN_MARKERS: &[&[u8]] = &[
        b"Invalid system disk",
        b"Remove disks or other media",
        b"BOOTMGR",
        b"NTLDR",
        b"Non-System disk",
        b"GRUB ",
    ];
    if BENIGN_MARKERS.iter().any(|m| contains_subslice(boot, m))
        && bc_info.max_nop_run < 8
        && (bc_info.flags & RAWSCAN_FLAG_HLT_SLED) == 0
    {
        return;
    }

    let is_mkfs_oem = oem.starts_with(b"mkfs.fat") || oem.starts_with(b"MSDOS");
    if bc_info.max_nop_run >= 8
        || (bc_info.flags & (RAWSCAN_FLAG_HLT_SLED | RAWSCAN_FLAG_ELF_MAGIC)) != 0
        || bc_info.entropy > 5.8
        || (is_mkfs_oem && bc_info.nonzero > 0)
    {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::from(partition_label));
        ev.insert("oem".to_string(), Value::from(sanitize_text_preview(oem, 16)));
        ev.insert("nonzero_bytes".to_string(), Value::from(bc_info.nonzero as u64));
        ev.insert("entropy".to_string(), Value::from(bc_info.entropy));
        ev.insert("max_nop_run".to_string(), Value::from(bc_info.max_nop_run as u64));
        ev.insert(
            "flags".to_string(),
            Value::Array(
                decode_flags_list(bc_info.flags)
                    .into_iter()
                    .map(Value::from)
                    .collect(),
            ),
        );
        ev.insert("sha256".to_string(), Value::from(sha256_hex(boot)));
        ctx.add_finding(
            "BOOT_VBR_CODE_MODIFIED",
            Severity::High,
            "boot_chain",
            format!(
                "Modified or suspicious FAT32 VBR boot code on {partition_label} (H={})",
                bc_info.entropy
            ),
            ev,
            &[],
            None,
        );
    }
}

fn fat83_checksum(short_name_11: &[u8]) -> u8 {
    let mut s = 0u8;
    for &b in short_name_11 {
        s = s.rotate_right(1).wrapping_add(b);
    }
    s
}

fn decode_fat_short_name(raw11: &[u8]) -> String {
    let mut name_slice = raw11.get(0..8).unwrap_or_default();
    while let Some((&last, rest)) = name_slice.split_last() {
        if last == b' ' {
            name_slice = rest;
        } else {
            break;
        }
    }
    let mut ext_slice = raw11.get(8..11).unwrap_or_default();
    while let Some((&last, rest)) = ext_slice.split_last() {
        if last == b' ' {
            ext_slice = rest;
        } else {
            break;
        }
    }

    let mut name_buf = name_slice.to_vec();
    if let Some(first) = name_buf.first_mut() {
        if *first == 0x05 {
            *first = 0xE5;
        }
    }
    let base: String = name_buf
        .iter()
        .map(|&b| if b < 0x80 { char::from(b) } else { '\u{FFFD}' })
        .collect();
    let ext: String = ext_slice
        .iter()
        .map(|&b| if b < 0x80 { char::from(b) } else { '\u{FFFD}' })
        .collect();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn decode_lfn_entry_chars(ent: &[u8]) -> [u8; 26] {
    let mut out = [0u8; 26];
    if let (Some(dst), Some(src)) = (out.get_mut(0..10), ent.get(1..11)) {
        dst.copy_from_slice(src);
    }
    if let (Some(dst), Some(src)) = (out.get_mut(10..22), ent.get(14..26)) {
        dst.copy_from_slice(src);
    }
    if let (Some(dst), Some(src)) = (out.get_mut(22..26), ent.get(28..32)) {
        dst.copy_from_slice(src);
    }
    out
}

fn decode_lfn_sequence(lfn_parts: &[(u8, [u8; 26])]) -> Vec<u8> {
    let mut ordered = lfn_parts.to_vec();
    ordered.sort_by_key(|(ord, _)| *ord);
    let mut code_units: Vec<u16> = Vec::with_capacity(ordered.len().saturating_mul(13));
    'outer: for (_, chunk) in &ordered {
        for pair in chunk.chunks_exact(2) {
            let Ok(arr) = <[u8; 2]>::try_from(pair) else {
                continue;
            };
            let cu = u16::from_le_bytes(arr);
            if cu == 0x0000 || cu == 0xFFFF {
                break 'outer;
            }
            code_units.push(cu);
        }
    }
    String::from_utf16_lossy(&code_units).into_bytes()
}

fn flush_orphan_lfn(
    ctx: &mut ScanContext,
    partition_label: &str,
    dir_display: &str,
    pending_clus: u32,
    pending_lfn: &mut Vec<(u8, [u8; 26])>,
    pending_csum: &mut Option<u8>,
    reason: &str,
) {
    if !pending_lfn.is_empty() {
        let raw_lfn_bytes = decode_lfn_sequence(pending_lfn);
        let safe_lfn = sanitize_bytes_name(&raw_lfn_bytes).text;
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::from(partition_label));
        ev.insert("directory".to_string(), Value::from(dir_display));
        ev.insert("cluster".to_string(), Value::from(pending_clus));
        ev.insert("reason".to_string(), Value::from(reason));
        ev.insert("lfn_entries".to_string(), Value::from(pending_lfn.len() as u64));
        ev.insert("recovered_text".to_string(), Value::from(safe_lfn));
        ev.insert("raw_hex".to_string(), Value::from(hex_encode(&raw_lfn_bytes)));
        ctx.add_finding(
            "FAT32_ORPHAN_LFN_DATA",
            Severity::Medium,
            "fat32",
            format!("Orphaned FAT32 LFN sequence ({reason}) in {dir_display}"),
            ev,
            &["FAT32_ORPHAN_LFN"],
            None,
        );
    }
    pending_lfn.clear();
    *pending_csum = None;
}

fn decode_fat_date(d: u16) -> (u16, u16, u16) {
    (1980u16.saturating_add((d >> 9) & 0x7F), (d >> 5) & 0x0F, d & 0x1F)
}

fn decode_fat_time(t: u16) -> (u16, u16, u16) {
    ((t >> 11) & 0x1F, (t >> 5) & 0x3F, (t & 0x1F).saturating_mul(2))
}

fn validate_fat_timestamps(
    ctx: &mut ScanContext,
    full_path: &str,
    crt_tenth: u8,
    crt_time: u16,
    crt_date: u16,
    wrt_time: u16,
    wrt_date: u16,
) {
    let mut issues: Vec<String> = Vec::new();

    if crt_tenth >= 200 {
        issues.push(format!("invalid_crt_tenth:{crt_tenth}"));
    }
    if crt_date != 0 {
        let (cy, cm, cd) = decode_fat_date(crt_date);
        if cm == 0 || cm > 12 || cd == 0 || cd > 31 {
            issues.push(format!("invalid_crt_date:{cy}-{cm:02}-{cd:02}"));
        }
    }
    if crt_time != 0 {
        let (ch, cmi, cs) = decode_fat_time(crt_time);
        if ch > 23 || cmi > 59 || cs > 59 {
            issues.push(format!("invalid_crt_time:{ch:02}:{cmi:02}:{cs:02}"));
        }
    }
    if wrt_date != 0 {
        let (wy, wm, wd) = decode_fat_date(wrt_date);
        if wm == 0 || wm > 12 || wd == 0 || wd > 31 {
            issues.push(format!("invalid_wrt_date:{wy}-{wm:02}-{wd:02}"));
        }
    }
    if wrt_time != 0 {
        let (wh, wmi, ws) = decode_fat_time(wrt_time);
        if wh > 23 || wmi > 59 || ws > 59 {
            issues.push(format!("invalid_wrt_time:{wh:02}:{wmi:02}:{ws:02}"));
        }
    }
    if crt_date != 0 && wrt_date != 0 {
        if wrt_date < crt_date {
            issues.push("wrt_date_before_crt_date".to_string());
        } else if wrt_date == crt_date && wrt_time != 0 && crt_time != 0 {
            let (ch, cmi, cs) = decode_fat_time(crt_time);
            let (wh, wmi, ws) = decode_fat_time(wrt_time);
            let crt_sec = i32::from(ch) * 3600 + i32::from(cmi) * 60 + i32::from(cs);
            let wrt_sec = i32::from(wh) * 3600 + i32::from(wmi) * 60 + i32::from(ws);
            if crt_sec.saturating_sub(wrt_sec) > 2 {
                issues.push("wrt_time_before_crt_time".to_string());
            }
        }
    }

    if !issues.is_empty() {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(full_path));
        ev.insert(
            "issues".to_string(),
            Value::Array(issues.iter().cloned().map(Value::String).collect()),
        );
        ev.insert("crt_date_raw".to_string(), Value::from(format!("0x{crt_date:04x}")));
        ev.insert("crt_time_raw".to_string(), Value::from(format!("0x{crt_time:04x}")));
        ev.insert("crt_time_tenth".to_string(), Value::from(crt_tenth));
        ev.insert("wrt_date_raw".to_string(), Value::from(format!("0x{wrt_date:04x}")));
        ev.insert("wrt_time_raw".to_string(), Value::from(format!("0x{wrt_time:04x}")));
        ctx.add_finding(
            "FAT32_TIMESTAMP_INCONSISTENCY",
            Severity::Medium,
            "fat32",
            format!("FAT32 timestamp anomaly ({}) on {full_path}", issues.join(", ")),
            ev,
            &["FAT32_TIMESTAMP_ANOMALY"],
            None,
        );
    }
}

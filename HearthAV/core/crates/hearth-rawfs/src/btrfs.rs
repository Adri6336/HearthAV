// SPDX-License-Identifier: GPL-2.0-only
//! Zero-unsafe, zero-mount Btrfs read-only forensic filesystem parser.
//!
//! Implements:
//! - Primary superblock (`0x10000`) & backup mirror (`0x400_0000`) validation with
//!   CRC-32C (`csum_type == 0`), XXH64 (`csum_type == 1`), and SHA-256 (`csum_type == 2`)
//!   checksum verification.
//! - `sys_chunk_array` + Chunk Tree (`CHUNK_ITEM`, type `228`) logical-to-physical
//!   address translation.
//! - Cycle-proof (`VisitedBitSet`, max depth `<= 8`, bounded node budget) B-tree walker
//!   verifying per-node checksums, FSID, and `bytenr`.
//! - Root Tree (`ROOT_ITEM`, type `132`) and FS Tree (`INODE_ITEM`, `DIR_ITEM`,
//!   `DIR_INDEX`, `XATTR_ITEM`, `EXTENT_DATA` inline & regular extents) decoding.
//! - Path reconstruction, RFC 8259 / Bidi filename hygiene checks, bootloader artifact
//!   auditing, and [`BtrfsVolume::read_path_bytes`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::bootcfg::dispatch_boot_artifact;
use crate::macb::{analyze_directory_macb_and_inodes, MacbRecord};
use crate::reader::{
    crc32c, read_u16_le, read_u32_le, read_u64_le, read_u8, PartitionSlice,
    VisitedBitSet,
};
use crate::types::{
    format_uuid, sanitize_bytes_name, sanitize_str, RawFsError, ScanContext, Severity,
    MAX_DIR_DEPTH, MAX_ENTRIES_PER_VOL, MAX_FILE_READ_BYTES,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

const BTRFS_SUPER_OFFSET: u64 = 0x1_0000;
const BTRFS_SUPER_MIRROR1_OFFSET: u64 = 0x400_0000;
const BTRFS_SUPER_SIZE: usize = 4096;
const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";

const BTRFS_CSUM_TYPE_CRC32C: u16 = 0;
const BTRFS_CSUM_TYPE_XXHASH64: u16 = 1;
const BTRFS_CSUM_TYPE_SHA256: u16 = 2;
const BTRFS_CSUM_TYPE_MAX_KNOWN: u16 = 3;

const BTRFS_HEADER_SIZE: usize = 101;
const BTRFS_KEY_SIZE: usize = 17;
const BTRFS_KEY_PTR_SIZE: usize = 33;
const BTRFS_ITEM_SIZE: usize = 25;
const BTRFS_MAX_TREE_DEPTH: u8 = 8;
const BTRFS_MAX_TREE_NODES: usize = 16_384;
const BTRFS_MAX_TOTAL_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const BTRFS_MAX_CHUNKS: usize = 8_192;

const BTRFS_INODE_ITEM_KEY: u8 = 1;
const BTRFS_XATTR_ITEM_KEY: u8 = 24;
const BTRFS_DIR_ITEM_KEY: u8 = 84;
const BTRFS_DIR_INDEX_KEY: u8 = 96;
const BTRFS_EXTENT_DATA_KEY: u8 = 108;
const BTRFS_ROOT_ITEM_KEY: u8 = 132;
const BTRFS_CHUNK_ITEM_KEY: u8 = 228;

const BTRFS_FS_TREE_OBJECTID: u64 = 5;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;

const BTRFS_FT_REG_FILE: u8 = 1;
const BTRFS_FT_DIR: u8 = 2;

const BTRFS_FILE_EXTENT_INLINE: u8 = 0;
const BTRFS_FILE_EXTENT_REG: u8 = 1;

/// Parsed Btrfs superblock metadata.
#[derive(Debug, Clone)]
pub struct BtrfsSuperblock {
    pub fsid: [u8; 16],
    pub uuid: String,
    pub bytenr: u64,
    pub generation: u64,
    pub root: u64,
    pub chunk_root: u64,
    pub total_bytes: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub sys_chunk_array_size: u32,
    pub csum_type: u16,
    pub label: String,
    pub csum_valid: bool,
    pub csum_verified: bool,
    pub csum_unsupported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsumStatus {
    Valid,
    Mismatch,
    Unsupported,
}

#[derive(Debug, Clone, Copy)]
struct BtrfsKey {
    objectid: u64,
    ty: u8,
    offset: u64,
}

#[derive(Debug, Clone)]
struct ChunkMapping {
    logical_start: u64,
    length: u64,
    physical_start: u64,
}

#[derive(Debug, Clone)]
struct BtrfsLeafItem {
    key: BtrfsKey,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct BtrfsInode {
    size: u64,
    mode: u32,
    atime_s: i64,
    atime_ns: u32,
    ctime_s: i64,
    ctime_ns: u32,
    mtime_s: i64,
    mtime_ns: u32,
    otime_s: i64,
    otime_ns: u32,
}

#[derive(Debug, Clone)]
struct BtrfsDirEntry {
    child_ino: u64,
    file_type: u8,
    raw_name: Vec<u8>,
}

#[derive(Debug, Clone)]
enum BtrfsExtent {
    Inline {
        file_offset: u64,
        data: Vec<u8>,
        compression: u8,
    },
    Regular {
        file_offset: u64,
        disk_bytenr: u64,
        extent_offset: u64,
        num_bytes: u64,
        compression: u8,
    },
}

#[derive(Debug, Clone)]
struct BtrfsXattr {
    name: String,
    value: Vec<u8>,
}

struct BtrfsTreeContents {
    inodes: HashMap<u64, BtrfsInode>,
    dirs: HashMap<u64, Vec<BtrfsDirEntry>>,
    extents: HashMap<u64, Vec<BtrfsExtent>>,
    xattrs: HashMap<u64, Vec<BtrfsXattr>>,
}

/// Pure-Rust zero-unsafe standard XXH64 (used by Btrfs `csum_type == 1` with `seed = 0`).
pub(crate) fn xxhash64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    let round = |acc: u64, lane: u64| acc.wrapping_add(lane.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
    let merge = |acc: u64, val: u64| (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4);
    let le64 = |b: &[u8]| <[u8; 8]>::try_from(b).map_or(0, u64::from_le_bytes);

    let mut pos = 0usize;
    let mut h = if data.len() >= 32 {
        let (mut v1, mut v2, mut v3, mut v4) = (seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1));
        for stripe in data.chunks_exact(32) {
            v1 = round(v1, stripe.get(0..8).map_or(0, le64));
            v2 = round(v2, stripe.get(8..16).map_or(0, le64));
            v3 = round(v3, stripe.get(16..24).map_or(0, le64));
            v4 = round(v4, stripe.get(24..32).map_or(0, le64));
            pos = pos.saturating_add(32);
        }
        let s = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
        [v1, v2, v3, v4].into_iter().fold(s, merge)
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(data.len() as u64);
    let mut rem = data.get(pos..).unwrap_or_default();
    while let Some((chunk, rest)) = rem.split_first_chunk::<8>() {
        h = (h ^ round(0, u64::from_le_bytes(*chunk))).rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        rem = rest;
    }
    if let Some((chunk, rest)) = rem.split_first_chunk::<4>() {
        h = (h ^ u64::from(u32::from_le_bytes(*chunk)).wrapping_mul(P1)).rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rem = rest;
    }
    for &b in rem {
        h = (h ^ u64::from(b).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

fn verify_btrfs_csum(buf: &[u8], csum_type: u16) -> CsumStatus {
    if buf.len() <= 0x20 {
        return CsumStatus::Mismatch;
    }
    let Some(payload) = buf.get(0x20..) else {
        return CsumStatus::Mismatch;
    };
    match csum_type {
        BTRFS_CSUM_TYPE_CRC32C => {
            let Some(stored) = read_u32_le(buf, 0) else {
                return CsumStatus::Mismatch;
            };
            let computed = crc32c(payload);
            if stored == computed {
                CsumStatus::Valid
            } else {
                CsumStatus::Mismatch
            }
        }
        BTRFS_CSUM_TYPE_XXHASH64 => {
            let Some(stored) = read_u64_le(buf, 0) else {
                return CsumStatus::Mismatch;
            };
            if stored == xxhash64(payload, 0) {
                CsumStatus::Valid
            } else {
                CsumStatus::Mismatch
            }
        }
        BTRFS_CSUM_TYPE_SHA256 => {
            let Some(stored) = buf.get(0..32) else {
                return CsumStatus::Mismatch;
            };
            let computed = Sha256::digest(payload);
            if stored == computed.as_slice() {
                CsumStatus::Valid
            } else {
                CsumStatus::Mismatch
            }
        }
        _ => CsumStatus::Unsupported, // Fail-closed: unsupported csum algorithms are NEVER treated as valid
    }
}

fn parse_key(buf: &[u8], off: usize) -> Option<BtrfsKey> {
    Some(BtrfsKey {
        objectid: read_u64_le(buf, off)?,
        ty: read_u8(buf, off.checked_add(8)?)?,
        offset: read_u64_le(buf, off.checked_add(9)?)?,
    })
}

fn parse_superblock_bytes(buf: &[u8], expected_bytenr: u64) -> Option<(BtrfsSuperblock, Vec<ChunkMapping>)> {
    if buf.len() < BTRFS_SUPER_SIZE || buf.get(0x40..0x48) != Some(BTRFS_MAGIC.as_slice()) {
        return None;
    }
    let fsid_slice = buf.get(0x20..0x30)?;
    let fsid: [u8; 16] = fsid_slice.try_into().ok()?;
    let bytenr = read_u64_le(buf, 0x30)?;
    let generation = read_u64_le(buf, 0x48)?;
    let root = read_u64_le(buf, 0x50)?;
    let chunk_root = read_u64_le(buf, 0x58)?;
    let total_bytes = read_u64_le(buf, 0x70)?;
    let sectorsize = read_u32_le(buf, 0x90)?;
    let nodesize = read_u32_le(buf, 0x94)?;
    let sys_chunk_array_size = read_u32_le(buf, 0xA0)?;
    let csum_type = read_u16_le(buf, 0xC4)?;

    let label_raw = buf.get(0x12B..0x22B).unwrap_or_default();
    let label_end = label_raw.iter().position(|&b| b == 0).unwrap_or(label_raw.len());
    let label = sanitize_str(&String::from_utf8_lossy(
        label_raw.get(..label_end).unwrap_or_default(),
    ));

    let csum_status = verify_btrfs_csum(buf, csum_type);
    let csum_verified = csum_status == CsumStatus::Valid;
    let csum_unsupported = csum_status == CsumStatus::Unsupported;
    let bytenr_ok = bytenr == expected_bytenr;

    // Parse embedded sys_chunk_array at 0x32B (max 2048 bytes)
    let mut chunks = Vec::new();
    let sca_len = usize::try_from(sys_chunk_array_size.min(2048)).unwrap_or(0);
    if let Some(sca) = buf.get(0x32B..0x32Busize.saturating_add(sca_len)) {
        let mut pos = 0usize;
        while pos.saturating_add(BTRFS_KEY_SIZE + 48) <= sca.len() && chunks.len() < BTRFS_MAX_CHUNKS {
            let Some(key) = parse_key(sca, pos) else {
                break;
            };
            pos = pos.saturating_add(BTRFS_KEY_SIZE);
            let Some(chunk_len) = read_u64_le(sca, pos) else {
                break;
            };
            let Some(num_stripes) = read_u16_le(sca, pos.saturating_add(44)) else {
                break;
            };
            let stripes_bytes = usize::from(num_stripes).saturating_mul(32);
            let item_end = pos.saturating_add(48).saturating_add(stripes_bytes);
            if num_stripes == 0 || item_end > sca.len() {
                break;
            }
            if key.ty == BTRFS_CHUNK_ITEM_KEY && chunk_len > 0 {
                if let Some(phys_off) = read_u64_le(sca, pos.saturating_add(48 + 8)) {
                    chunks.push(ChunkMapping {
                        logical_start: key.offset,
                        length: chunk_len,
                        physical_start: phys_off,
                    });
                }
            }
            pos = item_end;
        }
    }

    let sb = BtrfsSuperblock {
        fsid,
        uuid: format_uuid(&fsid),
        bytenr,
        generation,
        root,
        chunk_root,
        total_bytes,
        sectorsize,
        nodesize,
        sys_chunk_array_size,
        csum_type,
        label,
        csum_valid: csum_verified && bytenr_ok,
        csum_verified,
        csum_unsupported,
    };
    Some((sb, chunks))
}

fn parse_inode_item(data: &[u8]) -> Option<BtrfsInode> {
    if data.len() < 160 {
        return None;
    }
    let read_ts = |off: usize| -> (i64, u32) {
        let s = read_u64_le(data, off).map_or(0, |v| v as i64);
        let ns = read_u32_le(data, off.saturating_add(8)).unwrap_or(0);
        (s, ns)
    };
    let (atime_s, atime_ns) = read_ts(112);
    let (ctime_s, ctime_ns) = read_ts(124);
    let (mtime_s, mtime_ns) = read_ts(136);
    let (otime_s, otime_ns) = read_ts(148);
    Some(BtrfsInode {
        size: read_u64_le(data, 16)?,
        mode: read_u32_le(data, 52)?,
        atime_s,
        atime_ns,
        ctime_s,
        ctime_ns,
        mtime_s,
        mtime_ns,
        otime_s,
        otime_ns,
    })
}

fn parse_dir_items(data: &[u8]) -> Vec<(BtrfsDirEntry, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos.saturating_add(30) <= data.len() {
        let Some(loc) = parse_key(data, pos) else {
            break;
        };
        let Some(data_len) = read_u16_le(data, pos.saturating_add(25)) else {
            break;
        };
        let Some(name_len) = read_u16_le(data, pos.saturating_add(27)) else {
            break;
        };
        let Some(ftype) = read_u8(data, pos.saturating_add(29)) else {
            break;
        };
        let name_start = pos.saturating_add(30);
        let name_end = name_start.saturating_add(usize::from(name_len));
        let data_end = name_end.saturating_add(usize::from(data_len));
        if data_end > data.len() {
            break;
        }
        let raw_name = data.get(name_start..name_end).unwrap_or_default().to_vec();
        let val = data.get(name_end..data_end).unwrap_or_default().to_vec();
        out.push((
            BtrfsDirEntry {
                child_ino: loc.objectid,
                file_type: ftype,
                raw_name,
            },
            val,
        ));
        pos = data_end;
    }
    out
}

fn parse_extent_data(file_offset: u64, data: &[u8]) -> Option<BtrfsExtent> {
    if data.len() < 21 {
        return None;
    }
    let compression = read_u8(data, 16)?;
    let etype = read_u8(data, 20)?;
    if etype == BTRFS_FILE_EXTENT_INLINE {
        let inline_bytes = data.get(21..)?.to_vec();
        Some(BtrfsExtent::Inline {
            file_offset,
            data: inline_bytes,
            compression,
        })
    } else if etype == BTRFS_FILE_EXTENT_REG && data.len() >= 53 {
        let disk_bytenr = read_u64_le(data, 21)?;
        let extent_offset = read_u64_le(data, 37)?;
        let num_bytes = read_u64_le(data, 45)?;
        Some(BtrfsExtent::Regular {
            file_offset,
            disk_bytenr,
            extent_offset,
            num_bytes,
            compression,
        })
    } else {
        None
    }
}

/// Zero-mount read-only Btrfs volume parser.
pub struct BtrfsVolume<'a> {
    pslice: PartitionSlice<'a>,
    label: String,
    pub sb: BtrfsSuperblock,
    chunks: Vec<ChunkMapping>,
    pub tree_cycle_detected: bool,
    pub csum_mismatch_count: u64,
    pub unsupported_csum_count: u64,
    pub leaf_item_overlap_detected: bool,
    pub leaf_overlap_count: u64,
    pub tree_truncated: bool,
    pub payload_budget_exceeded: bool,
    pub total_copied_bytes: usize,
    pub nodes_visited: usize,
}

impl<'a> BtrfsVolume<'a> {
    /// Open and parse a Btrfs volume from a partition slice.
    pub fn open(pslice: PartitionSlice<'a>, label: &str) -> Option<Self> {
        let raw_sb = pslice.pread(BTRFS_SUPER_OFFSET, BTRFS_SUPER_SIZE);
        let (sb, sys_chunks) = parse_superblock_bytes(&raw_sb, BTRFS_SUPER_OFFSET)?;
        if !(4096..=65536).contains(&sb.nodesize) || !sb.nodesize.is_power_of_two() {
            return None;
        }
        let mut vol = Self {
            pslice,
            label: label.to_string(),
            sb,
            chunks: sys_chunks,
            tree_cycle_detected: false,
            csum_mismatch_count: 0,
            unsupported_csum_count: 0,
            leaf_item_overlap_detected: false,
            leaf_overlap_count: 0,
            tree_truncated: false,
            payload_budget_exceeded: false,
            total_copied_bytes: 0,
            nodes_visited: 0,
        };
        vol.load_chunk_tree();
        Some(vol)
    }

    fn translate_logical(&self, logical: u64) -> Option<u64> {
        for c in &self.chunks {
            let end = c.logical_start.saturating_add(c.length);
            if logical >= c.logical_start && logical < end {
                let delta = logical.saturating_sub(c.logical_start);
                return c.physical_start.checked_add(delta);
            }
        }
        None
    }

    fn read_logical(&self, logical: u64, len: usize) -> Option<Vec<u8>> {
        let phys = self.translate_logical(logical)?;
        let buf = self.pslice.pread(phys, len);
        if buf.len() == len {
            Some(buf)
        } else {
            None
        }
    }

    fn walk_btree(&mut self, root_logical: u64) -> Result<Vec<BtrfsLeafItem>, RawFsError> {
        let mut items = Vec::new();
        let mut visited = VisitedBitSet::with_capacity_bits(0);
        let mut stack: Vec<(u64, u8)> = vec![(root_logical, 0)];
        let node_sz = usize::try_from(self.sb.nodesize).unwrap_or(16384);

        while let Some((logical, depth)) = stack.pop() {
            if depth > BTRFS_MAX_TREE_DEPTH {
                self.tree_truncated = true;
                return Err(RawFsError::InvalidFormat(format!(
                    "Btrfs B-tree depth {depth} exceeded maximum {BTRFS_MAX_TREE_DEPTH}"
                )));
            }
            if self.nodes_visited >= BTRFS_MAX_TREE_NODES {
                self.tree_truncated = true;
                return Err(RawFsError::InvalidFormat(format!(
                    "Btrfs B-tree traversal exceeded node limit ({BTRFS_MAX_TREE_NODES})"
                )));
            }
            if !visited.insert(logical) {
                self.tree_cycle_detected = true;
                continue;
            }
            self.nodes_visited = self.nodes_visited.saturating_add(1);

            let Some(node) = self.read_logical(logical, node_sz) else {
                continue;
            };
            if node.len() < BTRFS_HEADER_SIZE {
                continue;
            }
            match verify_btrfs_csum(&node, self.sb.csum_type) {
                CsumStatus::Valid => {}
                CsumStatus::Mismatch => {
                    self.csum_mismatch_count = self.csum_mismatch_count.saturating_add(1);
                    continue;
                }
                CsumStatus::Unsupported => {
                    self.unsupported_csum_count = self.unsupported_csum_count.saturating_add(1);
                    return Err(RawFsError::InvalidFormat(format!(
                        "unsupported Btrfs checksum type {} on tree node {logical:#x}",
                        self.sb.csum_type
                    )));
                }
            }
            if node.get(0x20..0x30) != Some(self.sb.fsid.as_slice()) {
                continue;
            }
            if read_u64_le(&node, 0x30) != Some(logical) {
                continue;
            }
            let nritems = usize::try_from(read_u32_le(&node, 0x60).unwrap_or(0)).unwrap_or(0);
            let level = read_u8(&node, 0x64).unwrap_or(0);
            if level > BTRFS_MAX_TREE_DEPTH {
                continue;
            }

            if level == 0 {
                let max_items = node
                    .len()
                    .saturating_sub(BTRFS_HEADER_SIZE)
                    / BTRFS_ITEM_SIZE;
                if nritems > max_items {
                    self.leaf_item_overlap_detected = true;
                    self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                    return Err(RawFsError::InvalidFormat(format!(
                        "Btrfs leaf nritems ({nritems}) exceeds node capacity ({max_items}) at {logical:#x}"
                    )));
                }
                let item_table_end =
                    BTRFS_HEADER_SIZE.saturating_add(nritems.saturating_mul(BTRFS_ITEM_SIZE));
                let mut descriptors: Vec<(BtrfsKey, usize, usize)> = Vec::with_capacity(nritems);
                let mut non_empty_ranges: Vec<(usize, usize)> = Vec::with_capacity(nritems);
                let mut leaf_payload_bytes = 0usize;

                for i in 0..nritems {
                    let off = BTRFS_HEADER_SIZE.saturating_add(i.saturating_mul(BTRFS_ITEM_SIZE));
                    if off.saturating_add(BTRFS_ITEM_SIZE) > node.len() {
                        self.leaf_item_overlap_detected = true;
                        self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                        return Err(RawFsError::InvalidFormat(format!(
                            "Btrfs leaf item header out of bounds at {logical:#x}"
                        )));
                    }
                    let Some(key) = parse_key(&node, off) else {
                        return Err(RawFsError::InvalidFormat(format!(
                            "Btrfs leaf item key truncated at {logical:#x}"
                        )));
                    };
                    let data_rel =
                        usize::try_from(read_u32_le(&node, off.saturating_add(17)).unwrap_or(0))
                            .unwrap_or(0);
                    let data_sz =
                        usize::try_from(read_u32_le(&node, off.saturating_add(21)).unwrap_or(0))
                            .unwrap_or(0);
                    let Some(start) = BTRFS_HEADER_SIZE.checked_add(data_rel) else {
                        self.leaf_item_overlap_detected = true;
                        self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                        return Err(RawFsError::InvalidFormat(format!(
                            "Btrfs leaf item offset overflow at {logical:#x}"
                        )));
                    };
                    let Some(end) = start.checked_add(data_sz) else {
                        self.leaf_item_overlap_detected = true;
                        self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                        return Err(RawFsError::InvalidFormat(format!(
                            "Btrfs leaf item end overflow at {logical:#x}"
                        )));
                    };
                    if start < item_table_end || end > node.len() {
                        self.leaf_item_overlap_detected = true;
                        self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                        return Err(RawFsError::InvalidFormat(format!(
                            "Btrfs leaf item range [{start}..{end}] overlaps item header table or exceeds node bounds at {logical:#x}"
                        )));
                    }
                    if data_sz > 0 {
                        non_empty_ranges.push((start, end));
                        leaf_payload_bytes = leaf_payload_bytes.saturating_add(data_sz);
                    }
                    descriptors.push((key, start, end));
                }

                // Enforce strictly non-overlapping item payload intervals before allocating any heap copies.
                non_empty_ranges.sort_unstable_by_key(|&(s, e)| (s, e));
                for pair in non_empty_ranges.windows(2) {
                    if let (Some(&(_, prev_end)), Some(&(next_start, _))) =
                        (pair.first(), pair.get(1))
                    {
                        if next_start < prev_end {
                            self.leaf_item_overlap_detected = true;
                            self.leaf_overlap_count = self.leaf_overlap_count.saturating_add(1);
                            return Err(RawFsError::InvalidFormat(format!(
                                "overlapping Btrfs leaf item ranges ({prev_end} > {next_start}) at {logical:#x}"
                            )));
                        }
                    }
                }

                let Some(next_total) = self.total_copied_bytes.checked_add(leaf_payload_bytes) else {
                    self.payload_budget_exceeded = true;
                    return Err(RawFsError::InvalidFormat(
                        "Btrfs cumulative copied payload byte budget overflow".to_string(),
                    ));
                };
                if next_total > BTRFS_MAX_TOTAL_PAYLOAD_BYTES {
                    self.payload_budget_exceeded = true;
                    return Err(RawFsError::InvalidFormat(format!(
                        "Btrfs cumulative copied payload bytes ({next_total}) exceeded cap ({BTRFS_MAX_TOTAL_PAYLOAD_BYTES})"
                    )));
                }

                for (key, start, end) in descriptors {
                    if let Some(payload) = node.get(start..end) {
                        self.total_copied_bytes =
                            self.total_copied_bytes.saturating_add(payload.len());
                        items.push(BtrfsLeafItem {
                            key,
                            data: payload.to_vec(),
                        });
                    }
                }
            } else {
                // Push children in reverse so leftmost is popped first
                let max_ptrs = node
                    .len()
                    .saturating_sub(BTRFS_HEADER_SIZE)
                    / BTRFS_KEY_PTR_SIZE;
                let count = nritems.min(max_ptrs);
                for i in (0..count).rev() {
                    let off =
                        BTRFS_HEADER_SIZE.saturating_add(i.saturating_mul(BTRFS_KEY_PTR_SIZE));
                    if let Some(child_ptr) = read_u64_le(&node, off.saturating_add(17)) {
                        if visited.contains(child_ptr) {
                            self.tree_cycle_detected = true;
                        } else {
                            stack.push((child_ptr, depth.saturating_add(1)));
                        }
                    }
                }
            }
        }
        Ok(items)
    }

    fn load_chunk_tree(&mut self) {
        if self.sb.chunk_root == 0 {
            return;
        }
        let Ok(items) = self.walk_btree(self.sb.chunk_root) else {
            return;
        };
        for item in items {
            if item.key.ty != BTRFS_CHUNK_ITEM_KEY || item.data.len() < 48 + 32 {
                continue;
            }
            let Some(chunk_len) = read_u64_le(&item.data, 0) else {
                continue;
            };
            let Some(num_stripes) = read_u16_le(&item.data, 44) else {
                continue;
            };
            if chunk_len == 0 || num_stripes == 0 {
                continue;
            }
            if let Some(phys_off) = read_u64_le(&item.data, 48 + 8) {
                let exists = self
                    .chunks
                    .iter()
                    .any(|c| c.logical_start == item.key.offset && c.length == chunk_len);
                if !exists && self.chunks.len() < BTRFS_MAX_CHUNKS {
                    self.chunks.push(ChunkMapping {
                        logical_start: item.key.offset,
                        length: chunk_len,
                        physical_start: phys_off,
                    });
                }
            }
        }
    }

    fn find_fs_tree_roots(&mut self) -> Result<Vec<(u64, u64, u64)>, RawFsError> {
        let mut roots = Vec::new();
        if self.sb.root == 0 {
            return Ok(roots);
        }
        let root_items = self.walk_btree(self.sb.root)?;
        for item in root_items {
            if item.key.ty != BTRFS_ROOT_ITEM_KEY || item.data.len() < 184 {
                continue;
            }
            if item.key.objectid == BTRFS_FS_TREE_OBJECTID
                || item.key.objectid >= BTRFS_FIRST_FREE_OBJECTID
            {
                let root_dirid = read_u64_le(&item.data, 168).unwrap_or(BTRFS_FIRST_FREE_OBJECTID);
                let bytenr = read_u64_le(&item.data, 176).unwrap_or(0);
                if bytenr != 0 {
                    roots.push((item.key.objectid, root_dirid, bytenr));
                }
            }
        }
        roots.sort_by_key(|&(oid, _, _)| oid);
        Ok(roots)
    }

    fn collect_fs_tree(&mut self, fs_root_bytenr: u64) -> Result<BtrfsTreeContents, RawFsError> {
        let mut inodes: HashMap<u64, BtrfsInode> = HashMap::new();
        let mut dirs: HashMap<u64, Vec<BtrfsDirEntry>> = HashMap::new();
        let mut extents: HashMap<u64, Vec<BtrfsExtent>> = HashMap::new();
        let mut xattrs: HashMap<u64, Vec<BtrfsXattr>> = HashMap::new();

        let items = self.walk_btree(fs_root_bytenr)?;
        for item in items {
            match item.key.ty {
                BTRFS_INODE_ITEM_KEY => {
                    if let Some(ino) = parse_inode_item(&item.data) {
                        inodes.insert(item.key.objectid, ino);
                    }
                }
                BTRFS_DIR_ITEM_KEY | BTRFS_DIR_INDEX_KEY => {
                    let entries = dirs.entry(item.key.objectid).or_default();
                    for (de, _) in parse_dir_items(&item.data) {
                        let dup = entries
                            .iter()
                            .any(|e| e.child_ino == de.child_ino && e.raw_name == de.raw_name);
                        if !dup && entries.len() < MAX_ENTRIES_PER_VOL {
                            entries.push(de);
                        }
                    }
                }
                BTRFS_XATTR_ITEM_KEY => {
                    let xs = xattrs.entry(item.key.objectid).or_default();
                    for (de, val) in parse_dir_items(&item.data) {
                        let xname = sanitize_bytes_name(&de.raw_name).text;
                        xs.push(BtrfsXattr {
                            name: xname,
                            value: val,
                        });
                    }
                }
                BTRFS_EXTENT_DATA_KEY => {
                    if let Some(ext) = parse_extent_data(item.key.offset, &item.data) {
                        extents.entry(item.key.objectid).or_default().push(ext);
                    }
                }
                _ => {}
            }
        }
        Ok(BtrfsTreeContents {
            inodes,
            dirs,
            extents,
            xattrs,
        })
    }

    fn read_inode_bytes(
        &self,
        inode: &BtrfsInode,
        exts: &[BtrfsExtent],
        max_bytes: usize,
    ) -> Result<Vec<u8>, u8> {
        let target_len = usize::try_from(inode.size).unwrap_or(max_bytes).min(max_bytes);
        let mut out = vec![0u8; target_len];
        for ext in exts {
            match ext {
                BtrfsExtent::Inline { file_offset, data, compression } => {
                    if *compression != 0 {
                        return Err(*compression);
                    }
                    let start = usize::try_from(*file_offset).unwrap_or(usize::MAX);
                    if start >= target_len {
                        continue;
                    }
                    let copy_len = data.len().min(target_len.saturating_sub(start));
                    if let (Some(dst), Some(src)) =
                        (out.get_mut(start..start.saturating_add(copy_len)), data.get(..copy_len))
                    {
                        dst.copy_from_slice(src);
                    }
                }
                BtrfsExtent::Regular {
                    file_offset,
                    disk_bytenr,
                    extent_offset,
                    num_bytes,
                    compression,
                } => {
                    if *disk_bytenr == 0 {
                        continue; // Sparse hole
                    }
                    if *compression != 0 {
                        return Err(*compression); // Fail-closed: caller records explicit coverage gap
                    }
                    let start = usize::try_from(*file_offset).unwrap_or(usize::MAX);
                    if start >= target_len {
                        continue;
                    }
                    let want = usize::try_from(*num_bytes)
                        .unwrap_or(target_len)
                        .min(target_len.saturating_sub(start));
                    let Some(logical_src) = disk_bytenr.checked_add(*extent_offset) else {
                        continue;
                    };
                    if let Some(raw) = self.read_logical(logical_src, want) {
                        let copy_len = raw.len().min(want);
                        if let (Some(dst), Some(src)) =
                            (out.get_mut(start..start.saturating_add(copy_len)), raw.get(..copy_len))
                        {
                            dst.copy_from_slice(src);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Read a regular file by POSIX path from the default FS tree (or first subvolume matching).
    pub fn read_path_bytes(&mut self, target_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        if !self.sb.csum_verified {
            return None;
        }
        let comps: Vec<&str> = target_path
            .trim_matches('/')
            .split('/')
            .filter(|c| !c.is_empty())
            .collect();
        if comps.is_empty() {
            return None;
        }
        let roots = self.find_fs_tree_roots().ok()?;
        for (_, root_dirid, bytenr) in roots {
            let tree = self.collect_fs_tree(bytenr).ok()?;
            let mut cur_ino = root_dirid;
            let mut matched = true;
            for comp in &comps {
                let Some(entries) = tree.dirs.get(&cur_ino) else {
                    matched = false;
                    break;
                };
                let found = entries
                    .iter()
                    .find(|e| e.raw_name.as_slice() == comp.as_bytes());
                if let Some(de) = found {
                    cur_ino = de.child_ino;
                } else {
                    matched = false;
                    break;
                }
            }
            if matched {
                if let Some(ino) = tree.inodes.get(&cur_ino) {
                    let exts = tree.extents.get(&cur_ino).map_or(&[][..], Vec::as_slice);
                    return self.read_inode_bytes(ino, exts, max_bytes).ok();
                }
            }
        }
        None
    }

    /// Audit the Btrfs partition into `ctx`.
    pub fn scan(&mut self, ctx: &mut ScanContext) {
        let label = self.label.clone();
        ctx.register_fs_uuid("btrfs", &self.sb.uuid, &label);

        if self.sb.csum_unsupported {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("csum_type".to_string(), Value::from(self.sb.csum_type));
            ev.insert("bytenr".to_string(), Value::from(self.sb.bytenr));
            ev.insert("csum_verified".to_string(), Value::Bool(false));
            ctx.add_gap(
                "FS_UNVERIFIED_CSUM",
                format!(
                    "Btrfs superblock on {label} uses unsupported checksum type {} (integrity unverified; fail-closed)",
                    self.sb.csum_type
                ),
                ev.clone(),
                &["BTRFS_UNSUPPORTED_CSUM_TYPE", "CV_RAWFS_UNVERIFIED_CSUM"],
                Some(&format!("btrfs:unverified_csum:{label}")),
            );
            if self.sb.csum_type > BTRFS_CSUM_TYPE_MAX_KNOWN {
                ctx.add_finding(
                    "BTRFS_UNSUPPORTED_CSUM_TYPE",
                    Severity::Critical,
                    "btrfs",
                    format!(
                        "Btrfs primary superblock on {label} declares invalid/forged csum_type={}",
                        self.sb.csum_type
                    ),
                    ev,
                    &["FS_UNVERIFIED_CSUM"],
                    Some(&format!("btrfs:forged_csum_type:{label}")),
                );
            }
        } else if !self.sb.csum_valid {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("csum_type".to_string(), Value::from(self.sb.csum_type));
            ev.insert("bytenr".to_string(), Value::from(self.sb.bytenr));
            ctx.add_finding(
                "BTRFS_SUPERBLOCK_CHECKSUM_MISMATCH",
                Severity::Critical,
                "btrfs",
                format!("Btrfs primary superblock checksum or bytenr mismatch on {label}"),
                ev,
                &[],
                Some(&format!("btrfs:sb_csum:{label}")),
            );
        }

        // Cross-check backup superblock mirror at 64 MiB if present in partition slice
        if self.pslice.size() >= BTRFS_SUPER_MIRROR1_OFFSET.saturating_add(BTRFS_SUPER_SIZE as u64) {
            let mirror_raw = self.pslice.pread(BTRFS_SUPER_MIRROR1_OFFSET, BTRFS_SUPER_SIZE);
            if mirror_raw.get(0x40..0x48) == Some(BTRFS_MAGIC.as_slice()) {
                match parse_superblock_bytes(&mirror_raw, BTRFS_SUPER_MIRROR1_OFFSET) {
                    Some((m_sb, _)) if m_sb.csum_valid && m_sb.fsid == self.sb.fsid => {}
                    _ => {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::String(label.clone()));
                        ev.insert("mirror_offset".to_string(), Value::from(BTRFS_SUPER_MIRROR1_OFFSET));
                        ctx.add_finding(
                            "BTRFS_BACKUP_SUPERBLOCK_MISMATCH",
                            Severity::High,
                            "btrfs",
                            format!("Btrfs backup superblock mirror mismatch on {label}"),
                            ev,
                            &[],
                            Some(&format!("btrfs:sb_mirror:{label}")),
                        );
                    }
                }
            }
        }

        let roots = self.find_fs_tree_roots().unwrap_or_default();
        let mut total_entries = 0usize;

        for (root_oid, root_dirid, bytenr) in roots {
            let Ok(BtrfsTreeContents {
                inodes,
                dirs,
                extents,
                xattrs,
            }) = self.collect_fs_tree(bytenr)
            else {
                ctx.add_gap("RESILIENCE_BTRFS_SUBVOL_UNREADABLE", format!("Btrfs subvolume root {root_oid} unreadable on {label}"), Map::new(), &[], None);
                continue;
            };
            let mut visited_dirs = VisitedBitSet::with_capacity_bits(0);
            let mut stack: Vec<(u64, String, usize)> = vec![(root_dirid, String::new(), 0)];

            while let Some((dir_ino, dir_path, depth)) = stack.pop() {
                if depth > MAX_DIR_DEPTH || !visited_dirs.insert(dir_ino) {
                    continue;
                }
                ctx.stats.dirs_inspected = ctx.stats.dirs_inspected.saturating_add(1);
                let Some(entries) = dirs.get(&dir_ino) else {
                    continue;
                };
                let mut macb_records: Vec<MacbRecord> = Vec::new();
                let mut sorted_entries: BTreeMap<Vec<u8>, &BtrfsDirEntry> = BTreeMap::new();
                for de in entries {
                    sorted_entries.insert(de.raw_name.clone(), de);
                }

                for de in sorted_entries.values() {
                    if total_entries >= MAX_ENTRIES_PER_VOL {
                        ctx.add_gap("RESILIENCE_ENTRY_CAP_EXCEEDED", format!("Btrfs entry cap ({MAX_ENTRIES_PER_VOL}) reached on {label}"), Map::new(), &[], Some("btrfs_cap"));
                        break;
                    }
                    total_entries = total_entries.saturating_add(1);
                    let loc = format!("{label}:root{root_oid}:{dir_path}");
                    let safe_name = ctx.check_name_hygiene(&de.raw_name, &loc);
                    let full_path = if dir_path.is_empty() {
                        format!("/{safe_name}")
                    } else {
                        format!("{dir_path}/{safe_name}")
                    };

                    if let Some(ino) = inodes.get(&de.child_ino) {
                        ctx.stats.inodes_inspected = ctx.stats.inodes_inspected.saturating_add(1);
                        if let Some(xs) = xattrs.get(&de.child_ino) {
                            for x in xs {
                                if x.name.starts_with("security.") && x.value.len() > 256 {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::String(label.clone()));
                                    ev.insert("path".to_string(), Value::String(full_path.clone()));
                                    ev.insert("xattr".to_string(), Value::String(x.name.clone()));
                                    ev.insert("size".to_string(), Value::from(x.value.len() as u64));
                                    ctx.add_finding(
                                        "BTRFS_SUSPICIOUS_XATTR",
                                        Severity::High,
                                        "btrfs",
                                        format!("Oversized security xattr '{}' ({} bytes) on {full_path}", x.name, x.value.len()),
                                        ev,
                                        &[],
                                        Some(&format!("btrfs:xattr:{label}:{}:{full_path}", x.name)),
                                    );
                                }
                            }
                        }

                        if let Ok(ino_u32) = u32::try_from(de.child_ino) {
                            macb_records.push(MacbRecord {
                                ino: ino_u32,
                                path: full_path.clone(),
                                atime_s: ino.atime_s,
                                atime_ns: ino.atime_ns,
                                mtime_s: ino.mtime_s,
                                mtime_ns: ino.mtime_ns,
                                ctime_s: ino.ctime_s,
                                ctime_ns: ino.ctime_ns,
                                crtime_s: ino.otime_s,
                                crtime_ns: ino.otime_ns,
                                has_crtime: ino.otime_s > 0,
                                has_extra_ts: true,
                            });
                        }

                        let is_dir = de.file_type == BTRFS_FT_DIR || (ino.mode & 0o170000) == 0o040000;
                        let is_reg = de.file_type == BTRFS_FT_REG_FILE || (ino.mode & 0o170000) == 0o100000;
                        if is_dir {
                            stack.push((de.child_ino, full_path, depth.saturating_add(1)));
                        } else if is_reg {
                            ctx.stats.files_inspected = ctx.stats.files_inspected.saturating_add(1);
                            let low = full_path.to_ascii_lowercase();
                            if low.ends_with(".efi")
                                || low.ends_with("/grub.cfg")
                                || low.ends_with("/grubenv")
                                || low.contains("/loader/")
                            {
                                let exts = extents.get(&de.child_ino).map_or(&[][..], Vec::as_slice);
                                match self.read_inode_bytes(ino, exts, MAX_FILE_READ_BYTES) {
                                    Ok(bytes) => dispatch_boot_artifact(ctx, &full_path, &bytes),
                                    Err(comp) => emit_compressed_extent_gap(ctx, &label, &full_path, comp),
                                }
                            }
                        }
                    } else if de.file_type == BTRFS_FT_DIR {
                        stack.push((de.child_ino, full_path, depth.saturating_add(1)));
                    }
                }

                if !macb_records.is_empty() {
                    let dpath = if dir_path.is_empty() { "/" } else { dir_path.as_str() };
                    analyze_directory_macb_and_inodes(ctx, &label, 0, dpath, &macb_records);
                }
            }
        }

        if self.tree_cycle_detected {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ctx.add_finding(
                "BTRFS_BTREE_CYCLE_DETECTED",
                Severity::Critical,
                "btrfs",
                format!("Cycle detected in Btrfs B-tree metadata on {label}"),
                ev,
                &[],
                Some(&format!("btrfs:cycle:{label}")),
            );
        }

        if self.csum_mismatch_count > 0 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("mismatch_count".to_string(), Value::from(self.csum_mismatch_count));
            ctx.add_finding(
                "BTRFS_NODE_CHECKSUM_MISMATCH",
                Severity::Critical,
                "btrfs",
                format!(
                    "{} Btrfs tree node checksum mismatch(es) on {label}",
                    self.csum_mismatch_count
                ),
                ev,
                &[],
                Some(&format!("btrfs:node_csum:{label}")),
            );
        }

        if self.leaf_item_overlap_detected {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("overlap_count".to_string(), Value::from(self.leaf_overlap_count));
            ctx.add_finding(
                "BTRFS_LEAF_ITEM_OVERLAP",
                Severity::Critical,
                "btrfs",
                format!(
                    "Overlapping or out-of-bounds Btrfs leaf item payload ranges detected on {label} (OOM amplification blocked)"
                ),
                ev,
                &[],
                Some(&format!("btrfs:leaf_overlap:{label}")),
            );
        }

        if self.payload_budget_exceeded {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert(
                "max_total_payload_bytes".to_string(),
                Value::from(BTRFS_MAX_TOTAL_PAYLOAD_BYTES as u64),
            );
            ev.insert(
                "total_copied_bytes".to_string(),
                Value::from(self.total_copied_bytes as u64),
            );
            ctx.add_gap(
                "BTRFS_PAYLOAD_BUDGET_EXCEEDED",
                format!(
                    "Btrfs tree walk on {label} exceeded cumulative payload budget ({BTRFS_MAX_TOTAL_PAYLOAD_BYTES} bytes)"
                ),
                ev,
                &[],
                Some(&format!("btrfs:payload_budget:{label}")),
            );
        }

        if self.tree_truncated {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("nodes_visited".to_string(), Value::from(self.nodes_visited as u64));
            ev.insert("max_nodes".to_string(), Value::from(BTRFS_MAX_TREE_NODES as u64));
            ctx.add_gap(
                "BTRFS_TREE_TRUNCATED",
                format!(
                    "Btrfs B-tree walk on {label} hit node/depth safety limit ({} nodes visited)",
                    self.nodes_visited
                ),
                ev,
                &[],
                Some(&format!("btrfs:tree_trunc:{label}")),
            );
        }

        if self.unsupported_csum_count > 0 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("csum_type".to_string(), Value::from(self.sb.csum_type));
            ev.insert("unverified_nodes".to_string(), Value::from(self.unsupported_csum_count));
            ctx.add_gap(
                "FS_UNVERIFIED_CSUM",
                format!(
                    "Btrfs tree walk on {label} aborted on unsupported checksum type {}",
                    self.sb.csum_type
                ),
                ev,
                &["BTRFS_UNSUPPORTED_CSUM_TYPE", "CV_RAWFS_UNVERIFIED_CSUM"],
                Some(&format!("btrfs:unverified_csum:{label}")),
            );
        }
    }
}

/// Top-level partition entry point for Btrfs forensic scanning.
fn emit_compressed_extent_gap(ctx: &mut ScanContext, label: &str, full_path: &str, comp: u8) {
    let name = match comp { 1 => "zlib", 2 => "lzo", 3 => "zstd", _ => "unknown" };
    let mut ev = Map::new();
    ev.insert("partition".to_string(), Value::String(label.to_string()));
    ev.insert("path".to_string(), Value::String(full_path.to_string()));
    ev.insert("compression_id".to_string(), Value::from(comp));
    ev.insert("compression".to_string(), Value::from(name));
    ctx.add_gap(
        "BTRFS_COMPRESSED_EXTENT_UNSUPPORTED",
        format!("Btrfs file {full_path} on {label} uses unsupported {name} compression (type {comp}); content uninspected"),
        ev,
        &["RESILIENCE_BTRFS_COMPRESSED_EXTENT"],
        Some(&format!("btrfs:comp_ext:{label}:{full_path}")),
    );
}

pub fn scan_btrfs_partition(ctx: &mut ScanContext, pslice: PartitionSlice<'_>, label: &str) {
    let Some(mut vol) = BtrfsVolume::open(pslice, label) else {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ctx.add_gap(
            "BTRFS_SUPERBLOCK_INVALID",
            format!("Unable to parse Btrfs superblock on partition {label}"),
            ev,
            &[],
            Some(&format!("btrfs:bad_sb:{label}")),
        );
        return;
    };
    vol.scan(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_btrfs_file_bytes, scan_image};

    fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) {
        if let Some(s) = dst.get_mut(off..off.saturating_add(src.len())) {
            s.copy_from_slice(src);
        }
    }

    fn build_leaf(fsid: &[u8; 16], bytenr: u64, owner: u64, items: &[(BtrfsKey, Vec<u8>)]) -> Vec<u8> {
        let nodesize = 4096usize;
        let mut node = vec![0u8; nodesize];
        write_bytes(&mut node, 0x20, fsid);
        write_bytes(&mut node, 0x30, &bytenr.to_le_bytes());
        write_bytes(&mut node, 0x58, &owner.to_le_bytes());
        write_bytes(&mut node, 0x60, &(items.len() as u32).to_le_bytes());
        if let Some(lvl) = node.get_mut(0x64) {
            *lvl = 0;
        }
        let mut data_tail = nodesize;
        for (i, (key, payload)) in items.iter().enumerate() {
            data_tail = data_tail.saturating_sub(payload.len());
            write_bytes(&mut node, data_tail, payload);
            let rel_off = data_tail.saturating_sub(BTRFS_HEADER_SIZE) as u32;
            let ioff = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
            write_bytes(&mut node, ioff, &key.objectid.to_le_bytes());
            if let Some(t) = node.get_mut(ioff + 8) {
                *t = key.ty;
            }
            write_bytes(&mut node, ioff + 9, &key.offset.to_le_bytes());
            write_bytes(&mut node, ioff + 17, &rel_off.to_le_bytes());
            write_bytes(&mut node, ioff + 21, &(payload.len() as u32).to_le_bytes());
        }
        let csum = crc32c(node.get(0x20..).unwrap_or_default());
        write_bytes(&mut node, 0, &csum.to_le_bytes());
        node
    }

    fn make_inode_payload(size: u64, mode: u32) -> Vec<u8> {
        let mut b = vec![0u8; 160];
        write_bytes(&mut b, 16, &size.to_le_bytes());
        write_bytes(&mut b, 52, &mode.to_le_bytes());
        b
    }

    fn make_dir_entry_payload(child_ino: u64, ftype: u8, name: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 30 + name.len()];
        write_bytes(&mut b, 0, &child_ino.to_le_bytes());
        if let Some(t) = b.get_mut(8) {
            *t = BTRFS_INODE_ITEM_KEY;
        }
        write_bytes(&mut b, 27, &(name.len() as u16).to_le_bytes());
        if let Some(ft) = b.get_mut(29) {
            *ft = ftype;
        }
        write_bytes(&mut b, 30, name);
        b
    }

    fn build_synthetic_btrfs(tamper_sb: bool, inject_bidi: bool, inject_cycle: bool) -> Vec<u8> {
        let mut img = vec![0u8; 256 * 1024];
        let fsid: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9, 10, 11, 12, 13, 14, 15, 16];
        let logical_base: u64 = 0x10_0000;
        let phys_base: u64 = 0x2_0000;
        let root_tree_logical = logical_base;
        let fs_tree_logical = logical_base + 4096;
        let data_extent_logical = logical_base + 8192;

        // Build superblock at 0x10000
        let mut sb = vec![0u8; BTRFS_SUPER_SIZE];
        write_bytes(&mut sb, 0x20, &fsid);
        write_bytes(&mut sb, 0x30, &BTRFS_SUPER_OFFSET.to_le_bytes());
        write_bytes(&mut sb, 0x40, BTRFS_MAGIC);
        write_bytes(&mut sb, 0x48, &1u64.to_le_bytes());
        write_bytes(&mut sb, 0x50, &root_tree_logical.to_le_bytes());
        write_bytes(&mut sb, 0x58, &0u64.to_le_bytes()); // chunk_root unused when sys_chunk_array covers all
        write_bytes(&mut sb, 0x70, &(img.len() as u64).to_le_bytes());
        write_bytes(&mut sb, 0x90, &4096u32.to_le_bytes());
        write_bytes(&mut sb, 0x94, &4096u32.to_le_bytes());
        write_bytes(&mut sb, 0xC4, &BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        write_bytes(&mut sb, 0x12B, b"hearth_btrfs");

        // sys_chunk_array: 17B key + 48B chunk + 32B stripe = 97 bytes
        let mut sca = vec![0u8; 97];
        write_bytes(&mut sca, 0, &256u64.to_le_bytes());
        if let Some(t) = sca.get_mut(8) {
            *t = BTRFS_CHUNK_ITEM_KEY;
        }
        write_bytes(&mut sca, 9, &logical_base.to_le_bytes());
        write_bytes(&mut sca, 17, &65536u64.to_le_bytes()); // length
        write_bytes(&mut sca, 17 + 44, &1u16.to_le_bytes()); // num_stripes = 1
        write_bytes(&mut sca, 17 + 48 + 8, &phys_base.to_le_bytes()); // stripe phys offset
        write_bytes(&mut sb, 0xA0, &(sca.len() as u32).to_le_bytes());
        write_bytes(&mut sb, 0x32B, &sca);

        let sb_csum = crc32c(sb.get(0x20..).unwrap_or_default());
        write_bytes(&mut sb, 0, &sb_csum.to_le_bytes());
        if tamper_sb {
            if let Some(b) = sb.get_mut(0) {
                *b ^= 0xFF;
            }
        }
        write_bytes(&mut img, BTRFS_SUPER_OFFSET as usize, &sb);

        // Root Tree leaf (or internal self-loop node if inject_cycle)
        if inject_cycle {
            let mut node = vec![0u8; 4096];
            write_bytes(&mut node, 0x20, &fsid);
            write_bytes(&mut node, 0x30, &root_tree_logical.to_le_bytes());
            write_bytes(&mut node, 0x60, &1u32.to_le_bytes());
            if let Some(lvl) = node.get_mut(0x64) {
                *lvl = 1;
            }
            write_bytes(&mut node, BTRFS_HEADER_SIZE + 17, &root_tree_logical.to_le_bytes());
            let csum = crc32c(node.get(0x20..).unwrap_or_default());
            write_bytes(&mut node, 0, &csum.to_le_bytes());
            write_bytes(&mut img, phys_base as usize, &node);
            return img;
        }

        let mut root_item = vec![0u8; 240];
        write_bytes(&mut root_item, 168, &256u64.to_le_bytes()); // root_dirid
        write_bytes(&mut root_item, 176, &fs_tree_logical.to_le_bytes());
        let root_leaf = build_leaf(
            &fsid,
            root_tree_logical,
            1,
            &[(
                BtrfsKey {
                    objectid: BTRFS_FS_TREE_OBJECTID,
                    ty: BTRFS_ROOT_ITEM_KEY,
                    offset: 0,
                },
                root_item,
            )],
        );
        write_bytes(&mut img, phys_base as usize, &root_leaf);

        // Regular extent file content at data_extent_logical
        let reg_content = b"set default=0\nmenuentry 'Hearth' { linux /vmlinuz ro quiet }\n";
        write_bytes(&mut img, (phys_base + 8192) as usize, reg_content);

        // FS tree items: root dir 256 -> "boot" (257) -> "grub.cfg" (258, reg extent), "inline.txt" (259, inline)
        let fname259: &[u8] = if inject_bidi {
            b"evil_\xe2\x80\xae_txt"
        } else {
            b"inline.txt"
        };
        let inline_content = b"hello btrfs inline";
        let mut ext_inline = vec![0u8; 21 + inline_content.len()];
        write_bytes(&mut ext_inline, 21, inline_content);

        let mut ext_reg = vec![0u8; 53];
        if let Some(t) = ext_reg.get_mut(20) {
            *t = BTRFS_FILE_EXTENT_REG;
        }
        write_bytes(&mut ext_reg, 21, &data_extent_logical.to_le_bytes());
        write_bytes(&mut ext_reg, 29, &4096u64.to_le_bytes());
        write_bytes(&mut ext_reg, 37, &0u64.to_le_bytes());
        write_bytes(&mut ext_reg, 45, &(reg_content.len() as u64).to_le_bytes());

        let fs_leaf = build_leaf(
            &fsid,
            fs_tree_logical,
            BTRFS_FS_TREE_OBJECTID,
            &[
                (BtrfsKey { objectid: 256, ty: BTRFS_INODE_ITEM_KEY, offset: 0 }, make_inode_payload(0, 0o040755)),
                (BtrfsKey { objectid: 256, ty: BTRFS_DIR_INDEX_KEY, offset: 2 }, make_dir_entry_payload(257, BTRFS_FT_DIR, b"boot")),
                (BtrfsKey { objectid: 256, ty: BTRFS_DIR_INDEX_KEY, offset: 3 }, make_dir_entry_payload(259, BTRFS_FT_REG_FILE, fname259)),
                (BtrfsKey { objectid: 257, ty: BTRFS_INODE_ITEM_KEY, offset: 0 }, make_inode_payload(0, 0o040755)),
                (BtrfsKey { objectid: 257, ty: BTRFS_DIR_INDEX_KEY, offset: 2 }, make_dir_entry_payload(258, BTRFS_FT_REG_FILE, b"grub.cfg")),
                (BtrfsKey { objectid: 258, ty: BTRFS_INODE_ITEM_KEY, offset: 0 }, make_inode_payload(reg_content.len() as u64, 0o100644)),
                (BtrfsKey { objectid: 258, ty: BTRFS_EXTENT_DATA_KEY, offset: 0 }, ext_reg),
                (BtrfsKey { objectid: 259, ty: BTRFS_INODE_ITEM_KEY, offset: 0 }, make_inode_payload(inline_content.len() as u64, 0o100644)),
                (BtrfsKey { objectid: 259, ty: BTRFS_EXTENT_DATA_KEY, offset: 0 }, ext_inline),
            ],
        );
        write_bytes(&mut img, (phys_base + 4096) as usize, &fs_leaf);
        img
    }

    #[test]
    fn test_btrfs_valid_read_bidi_tamper_and_cycle() -> Result<(), Box<dyn std::error::Error>> {
        let clean = build_synthetic_btrfs(false, false, false);
        let p = std::env::temp_dir().join("hearth_rawfs_btrfs_clean.img");
        std::fs::write(&p, &clean)?;
        let rep = scan_image(&p)?;
        assert_eq!(rep.image_type, "btrfs_partition");
        assert!(rep.findings.is_empty(), "unexpected findings: {:?}", rep.findings);
        assert_eq!(
            read_btrfs_file_bytes(&p, "/inline.txt", 4096)?,
            Some(b"hello btrfs inline".to_vec())
        );
        let grub = read_btrfs_file_bytes(&p, "/boot/grub.cfg", 4096)?;
        assert!(grub.as_deref().is_some_and(|b| b.starts_with(b"set default=0")));
        let _ = std::fs::remove_file(&p);

        // Tampered superblock + Bidi filename
        let bad = build_synthetic_btrfs(true, true, false);
        let p2 = std::env::temp_dir().join("hearth_rawfs_btrfs_bad.img");
        std::fs::write(&p2, &bad)?;
        let rep2 = scan_image(&p2)?;
        let _ = std::fs::remove_file(&p2);
        assert!(rep2.indicators.contains(&"BTRFS_SUPERBLOCK_CHECKSUM_MISMATCH".to_string()));
        assert!(rep2.indicators.contains(&"FILENAME_BIDI_OVERRIDE_DETECTED".to_string()));

        // Cycle in B-tree must terminate cleanly and emit BTRFS_BTREE_CYCLE_DETECTED
        let cyc = build_synthetic_btrfs(false, false, true);
        let p3 = std::env::temp_dir().join("hearth_rawfs_btrfs_cycle.img");
        std::fs::write(&p3, &cyc)?;
        let rep3 = scan_image(&p3)?;
        let _ = std::fs::remove_file(&p3);
        assert!(rep3.indicators.contains(&"BTRFS_BTREE_CYCLE_DETECTED".to_string()));
        Ok(())
    }

    #[test]
    fn test_btrfs_overlapping_64k_leaf_rejected_without_oom() -> Result<(), Box<dyn std::error::Error>> {
        let nodesize = 65536usize;
        let mut img = vec![0u8; 384 * 1024];
        let fsid: [u8; 16] = [0xAA; 16];
        let logical_base: u64 = 0x10_0000;
        let phys_base: u64 = 0x2_0000;

        let mut sb = vec![0u8; BTRFS_SUPER_SIZE];
        write_bytes(&mut sb, 0x20, &fsid);
        write_bytes(&mut sb, 0x30, &BTRFS_SUPER_OFFSET.to_le_bytes());
        write_bytes(&mut sb, 0x40, BTRFS_MAGIC);
        write_bytes(&mut sb, 0x48, &1u64.to_le_bytes());
        write_bytes(&mut sb, 0x50, &logical_base.to_le_bytes());
        write_bytes(&mut sb, 0x70, &(img.len() as u64).to_le_bytes());
        write_bytes(&mut sb, 0x90, &4096u32.to_le_bytes());
        write_bytes(&mut sb, 0x94, &(nodesize as u32).to_le_bytes());
        write_bytes(&mut sb, 0xC4, &BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        let mut sca = vec![0u8; 97];
        write_bytes(&mut sca, 0, &256u64.to_le_bytes());
        if let Some(t) = sca.get_mut(8) {
            *t = BTRFS_CHUNK_ITEM_KEY;
        }
        write_bytes(&mut sca, 9, &logical_base.to_le_bytes());
        write_bytes(&mut sca, 17, &(nodesize as u64 * 2).to_le_bytes());
        write_bytes(&mut sca, 17 + 44, &1u16.to_le_bytes());
        write_bytes(&mut sca, 17 + 48 + 8, &phys_base.to_le_bytes());
        write_bytes(&mut sb, 0xA0, &(sca.len() as u32).to_le_bytes());
        write_bytes(&mut sb, 0x32B, &sca);
        let sb_csum = crc32c(sb.get(0x20..).unwrap_or_default());
        write_bytes(&mut sb, 0, &sb_csum.to_le_bytes());
        write_bytes(&mut img, BTRFS_SUPER_OFFSET as usize, &sb);

        // Craft 64 KiB leaf with 2,000 items all aliasing the same 10 KiB payload slice (20 MiB overlap)
        let nritems = 2_000usize;
        let item_table_end = BTRFS_HEADER_SIZE + nritems * BTRFS_ITEM_SIZE;
        let shared_rel = (item_table_end - BTRFS_HEADER_SIZE) as u32;
        let shared_sz = (nodesize - item_table_end) as u32;
        let mut leaf = vec![0u8; nodesize];
        write_bytes(&mut leaf, 0x20, &fsid);
        write_bytes(&mut leaf, 0x30, &logical_base.to_le_bytes());
        write_bytes(&mut leaf, 0x60, &(nritems as u32).to_le_bytes());
        if let Some(lvl) = leaf.get_mut(0x64) {
            *lvl = 0;
        }
        for i in 0..nritems {
            let ioff = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
            write_bytes(&mut leaf, ioff, &(256u64 + i as u64).to_le_bytes());
            if let Some(t) = leaf.get_mut(ioff + 8) {
                *t = BTRFS_ROOT_ITEM_KEY;
            }
            write_bytes(&mut leaf, ioff + 17, &shared_rel.to_le_bytes());
            write_bytes(&mut leaf, ioff + 21, &shared_sz.to_le_bytes());
        }
        let leaf_csum = crc32c(leaf.get(0x20..).unwrap_or_default());
        write_bytes(&mut leaf, 0, &leaf_csum.to_le_bytes());
        write_bytes(&mut img, phys_base as usize, &leaf);

        let p = std::env::temp_dir().join("hearth_rawfs_btrfs_overlap_64k.img");
        std::fs::write(&p, &img)?;
        let reader = crate::reader::RawImageReader::open(&p)?;
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "btrfs_overlap");
        let mut vol = BtrfsVolume::open(pslice, "btrfs_overlap").ok_or("open overlap")?;
        let walk_res = vol.walk_btree(logical_base);
        assert!(walk_res.is_err(), "overlapping 64 KiB leaf must return Err");
        assert!(vol.leaf_item_overlap_detected);
        assert_eq!(vol.total_copied_bytes, 0, "must reject before copying amplified payloads");

        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, crate::types::Verdict::Findings);
        assert!(rep.indicators.contains(&"BTRFS_LEAF_ITEM_OVERLAP".to_string()));
        Ok(())
    }

    #[test]
    fn test_btrfs_csum_type_99_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let mut img = build_synthetic_btrfs(false, false, false);
        // Flip csum_type at superblock offset 0x10000 + 0xC4 to unsupported forged value 99
        write_bytes(&mut img, (BTRFS_SUPER_OFFSET as usize) + 0xC4, &99u16.to_le_bytes());
        let p = std::env::temp_dir().join("hearth_rawfs_btrfs_csum99.img");
        std::fs::write(&p, &img)?;

        let reader = crate::reader::RawImageReader::open(&p)?;
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "btrfs_csum99");
        let vol = BtrfsVolume::open(pslice, "btrfs_csum99").ok_or("open csum99")?;
        assert!(!vol.sb.csum_valid, "unsupported csum_type=99 must NOT set csum_valid=true");
        assert!(!vol.sb.csum_verified);
        assert!(vol.sb.csum_unsupported);
        assert_eq!(read_btrfs_file_bytes(&p, "/inline.txt", 4096)?, None);

        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, crate::types::Verdict::Findings);
        assert!(rep.indicators.contains(&"FS_UNVERIFIED_CSUM".to_string()));
        assert!(rep.indicators.contains(&"BTRFS_UNSUPPORTED_CSUM_TYPE".to_string()));

        // Known-but-unimplemented algorithm (csum_type=3 BLAKE2b) must still fail closed with IncompleteGap
        let mut img_b2 = build_synthetic_btrfs(false, false, false);
        write_bytes(&mut img_b2, (BTRFS_SUPER_OFFSET as usize) + 0xC4, &3u16.to_le_bytes());
        let p2 = std::env::temp_dir().join("hearth_rawfs_btrfs_csum3.img");
        std::fs::write(&p2, &img_b2)?;
        let rep2 = scan_image(&p2)?;
        let _ = std::fs::remove_file(&p2);
        assert_eq!(rep2.verdict, crate::types::Verdict::IncompleteGap);
        assert!(rep2.incomplete);
        assert!(rep2.indicators.contains(&"FS_UNVERIFIED_CSUM".to_string()));
        Ok(())
    }

    #[test]
    fn test_btrfs_xxhash64_and_compressed_extent_gap() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(xxhash64(b"", 0), 0xef46_db37_51d8_e999);
        assert_eq!(xxhash64(b"", 0x9E37_79B1), 0xac75_fda2_929b_17ef);
        assert_eq!(xxhash64(b"Nobody inspects the spammish repetition", 0), 0xfbce_a83c_8a37_8bf1);
        assert_eq!(xxhash64(b"Nobody inspects the spammish repetition!", 0), 0xe47e_9a81_618e_db79);

        // 1. Re-sign synthetic Btrfs image (superblock + root leaf + fs leaf) with XXH64 (csum_type=1).
        let mut img_xx = build_synthetic_btrfs(false, false, false);
        write_bytes(&mut img_xx, (BTRFS_SUPER_OFFSET as usize) + 0xC4, &BTRFS_CSUM_TYPE_XXHASH64.to_le_bytes());
        for off in [BTRFS_SUPER_OFFSET as usize, 0x2_0000usize, 0x2_1000usize] {
            let h = xxhash64(img_xx.get(off + 0x20..off + 4096).unwrap_or_default(), 0);
            write_bytes(&mut img_xx, off, &h.to_le_bytes());
            write_bytes(&mut img_xx, off + 8, &[0u8; 24]);
        }
        let p_xx = std::env::temp_dir().join("hearth_rawfs_btrfs_xxh64.img");
        std::fs::write(&p_xx, &img_xx)?;
        let rep_xx = scan_image(&p_xx)?;
        assert_eq!(rep_xx.verdict, crate::types::Verdict::Clean, "unexpected: {:?}", rep_xx.indicators);
        assert!(read_btrfs_file_bytes(&p_xx, "/boot/grub.cfg", 4096)?.is_some_and(|b| b.starts_with(b"set default=0")));
        // Tamper a byte inside XXH64 superblock -> BTRFS_SUPERBLOCK_CHECKSUM_MISMATCH.
        if let Some(b) = img_xx.get_mut(BTRFS_SUPER_OFFSET as usize) { *b ^= 0x01; }
        std::fs::write(&p_xx, &img_xx)?;
        let rep_bad = scan_image(&p_xx)?;
        let _ = std::fs::remove_file(&p_xx);
        assert!(rep_bad.indicators.contains(&"BTRFS_SUPERBLOCK_CHECKSUM_MISMATCH".to_string()));

        // 2. Mark /boot/grub.cfg regular extent as zstd-compressed (compression=3) -> explicit IncompleteGap.
        let mut img_z = build_synthetic_btrfs(false, false, false);
        let needle: Vec<u8> = [BTRFS_FILE_EXTENT_REG].into_iter().chain((0x10_0000u64 + 8192).to_le_bytes()).collect();
        let fs_off = 0x2_1000usize;
        if let Some(fs_leaf) = img_z.get_mut(fs_off..fs_off + 4096) {
            if let Some(pos) = fs_leaf.windows(needle.len()).position(|w| w == needle.as_slice()) {
                if let Some(c) = fs_leaf.get_mut(pos - 4) { *c = 3; } // compression = zstd
            }
            let csum = crc32c(fs_leaf.get(0x20..).unwrap_or_default());
            write_bytes(fs_leaf, 0, &csum.to_le_bytes());
        }
        let p_z = std::env::temp_dir().join("hearth_rawfs_btrfs_zstd_ext.img");
        std::fs::write(&p_z, &img_z)?;
        assert_eq!(read_btrfs_file_bytes(&p_z, "/boot/grub.cfg", 4096)?, None);
        let rep_z = scan_image(&p_z)?;
        let _ = std::fs::remove_file(&p_z);
        assert_eq!(rep_z.verdict, crate::types::Verdict::IncompleteGap);
        assert!(rep_z.incomplete && rep_z.indicators.contains(&"BTRFS_COMPRESSED_EXTENT_UNSUPPORTED".to_string()));
        Ok(())
    }
}

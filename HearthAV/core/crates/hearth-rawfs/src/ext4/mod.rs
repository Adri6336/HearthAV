//! Cycle-proof pure-Rust Ext4 forensic parser and zero-mount in-memory snapshot extractor.

use crate::bootcfg::dispatch_boot_artifact;
use crate::macb::{analyze_directory_macb_and_inodes, MacbRecord};
use crate::reader::{
    contains_subslice, count_nonzero, is_all_zero, read_i32_le, read_u16_be, read_u16_le,
    read_u32_be, read_u32_le, read_u8, sha256_hex, shannon_entropy, PartitionSlice, VisitedBitSet,
};
use crate::types::{
    format_uuid, round4, sanitize_bytes_name, sanitize_text_preview, strip_leading_zeros,
    CarvedSource, Ext4FileEntry, Ext4Snapshot, Ext4Xattr, ScanContext, Severity, MAX_DIR_DEPTH,
    MAX_ENTRIES_PER_VOL, MAX_EXTENT_DEPTH, MAX_EXTENT_NODES, MAX_FILE_READ_BYTES,
    MAX_INODE_SIZE_BUDGET, MAX_JBD2_SCAN_BLOCKS, MAX_PATH_LENGTH,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};


mod forensics;
mod scan;

const BENIGN_XATTR_NAMES: &[&str] = &[
    "security.capability",
    "security.selinux",
    "security.apparmor",
    "security.ima",
    "security.evm",
    "security.SMACK64",
    "security.SMACK64EXEC",
    "security.SMACK64TRANSMUTE",
    "security.SMACK64MMAP",
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.data",
];

const SYSTEM_PATH_PREFIXES: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/etc/",
    "/boot/",
    "/var/lib/",
    "/opt/",
];

fn xattr_prefix(index: u8) -> String {
    match index {
        1 => "user.".to_string(),
        2 => "system.posix_acl_access".to_string(),
        3 => "system.posix_acl_default".to_string(),
        4 => "trusted.".to_string(),
        6 => "security.".to_string(),
        7 => "system.".to_string(),
        8 => "system.richacl".to_string(),
        other => format!("idx{other}."),
    }
}

fn decode_ext4_extra_time(base_i32: i32, extra_u32: u32) -> (i64, u32) {
    let epoch_bits = i64::from(extra_u32 & 0x03);
    let nsec = extra_u32 >> 2;
    let sec = i64::from(base_i32).wrapping_add(epoch_bits << 32);
    (sec, nsec)
}

#[derive(Debug, Clone, Copy)]
struct BlockGroupDesc {
    inode_bitmap: u64,
    inode_table: u64,
}

#[derive(Debug, Clone)]
pub struct Ext4Inode {
    pub ino: u32,
    pub raw: Vec<u8>,
    pub mode: u16,
    pub file_type: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub links_count: u16,
    pub blocks_512: u32,
    pub flags: u32,
    pub i_block: [u8; 60],
    pub dtime_raw: u32,
    pub file_acl: u64,
    pub extra_isize: u16,
    pub atime_s: i64,
    pub atime_ns: u32,
    pub mtime_s: i64,
    pub mtime_ns: u32,
    pub ctime_s: i64,
    pub ctime_ns: u32,
    pub crtime_s: i64,
    pub crtime_ns: u32,
    pub has_crtime: bool,
    pub has_extra_ts: bool,
}

/// Extent descriptor: `(logical_blk, phys_blk, count, is_unwritten)`.
pub type Ext4Extent = (u64, u64, u64, bool);

/// Bounds-checked, overflow-safe, strictly read-only Ext4 volume parser.
pub struct Ext4Volume<'a> {
    pslice: PartitionSlice<'a>,
    label: String,
    pub valid: bool,
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub first_data_block: u64,
    pub block_size: u64,
    pub blocks_per_group: u64,
    pub inodes_per_group: u32,
    pub state: u16,
    pub first_ino: u32,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: String,
    pub journal_inum: u32,
    pub last_orphan: u32,
    pub desc_size: u16,
    pub mkfs_time: u32,
    pub is_64bit: bool,
    pub num_groups: u64,
    groups: Vec<BlockGroupDesc>,
    inode_bitmaps: HashMap<usize, Vec<u8>>,
}

impl<'a> Ext4Volume<'a> {
    #[must_use]
    pub fn new(pslice: PartitionSlice<'a>, partition_label: &str) -> Self {
        Self {
            pslice,
            label: partition_label.to_string(),
            valid: false,
            inodes_count: 0,
            blocks_count: 0,
            first_data_block: 0,
            block_size: 4096,
            blocks_per_group: 0,
            inodes_per_group: 0,
            state: 0,
            first_ino: 11,
            inode_size: 256,
            feature_compat: 0,
            feature_incompat: 0,
            feature_ro_compat: 0,
            uuid: String::new(),
            journal_inum: 8,
            last_orphan: 0,
            desc_size: 32,
            mkfs_time: 0,
            is_64bit: false,
            num_groups: 0,
            groups: Vec::new(),
            inode_bitmaps: HashMap::new(),
        }
    }

    /// Parse & validate the Ext4 superblock and Block Group Descriptor Table.
    pub fn load_superblock(&mut self, ctx: &mut ScanContext) -> bool {
        let sb = self.pslice.pread(1024, 1024);
        if sb.len() < 1024 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("size".to_string(), Value::from(self.pslice.size()));
            ctx.add_gap(
                "RESILIENCE_TRUNCATED_IMAGE",
                format!("Ext4 superblock truncated on {}", self.label),
                ev,
                &[],
                None,
            );
            return false;
        }

        let magic = read_u16_le(&sb, 56).unwrap_or(0);
        if magic != 0xEF53 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("magic".to_string(), Value::from(format!("0x{magic:04x}")));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Invalid ext4 superblock magic 0x{magic:x} on {}", self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        self.inodes_count = read_u32_le(&sb, 0).unwrap_or(0);
        let blocks_lo = u64::from(read_u32_le(&sb, 4).unwrap_or(0));
        self.first_data_block = u64::from(read_u32_le(&sb, 20).unwrap_or(0));
        let log_block_size = read_u32_le(&sb, 24).unwrap_or(0);
        self.blocks_per_group = u64::from(read_u32_le(&sb, 32).unwrap_or(0));
        self.inodes_per_group = read_u32_le(&sb, 40).unwrap_or(0);
        self.state = read_u16_le(&sb, 58).unwrap_or(0);
        let rev_level = read_u32_le(&sb, 76).unwrap_or(0);
        self.first_ino = if rev_level >= 1 {
            read_u32_le(&sb, 84).unwrap_or(11)
        } else {
            11
        };
        self.inode_size = if rev_level >= 1 {
            read_u16_le(&sb, 88).unwrap_or(128)
        } else {
            128
        };
        self.feature_compat = read_u32_le(&sb, 92).unwrap_or(0);
        self.feature_incompat = read_u32_le(&sb, 96).unwrap_or(0);
        self.feature_ro_compat = read_u32_le(&sb, 100).unwrap_or(0);
        self.uuid = format_uuid(sb.get(104..120).unwrap_or_default());
        self.journal_inum = read_u32_le(&sb, 224).unwrap_or(8);
        self.last_orphan = read_u32_le(&sb, 232).unwrap_or(0);
        let raw_desc_size = read_u16_le(&sb, 254).unwrap_or(0);
        self.mkfs_time = read_u32_le(&sb, 264).unwrap_or(0);
        let blocks_hi = u64::from(read_u32_le(&sb, 336).unwrap_or(0));

        self.is_64bit = (self.feature_incompat & 0x0080) != 0;
        self.blocks_count = if self.is_64bit {
            blocks_lo | (blocks_hi << 32)
        } else {
            blocks_lo
        };

        if log_block_size > 6
            || self.inodes_count == 0
            || self.blocks_count == 0
            || self.blocks_per_group == 0
            || self.inodes_per_group == 0
            || self.first_data_block >= self.blocks_count
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("s_log_block_size".to_string(), Value::from(log_block_size));
            ev.insert("s_inodes_count".to_string(), Value::from(self.inodes_count));
            ev.insert("s_blocks_count".to_string(), Value::from(self.blocks_count));
            ev.insert("s_blocks_per_group".to_string(), Value::from(self.blocks_per_group));
            ev.insert("s_inodes_per_group".to_string(), Value::from(self.inodes_per_group));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Corrupt ext4 superblock geometry on {}", self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        self.block_size = 1024u64 << log_block_size;
        let isz_u64 = u64::from(self.inode_size);
        if self.inode_size < 128
            || isz_u64 > self.block_size
            || (self.inode_size & (self.inode_size - 1)) != 0
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("s_inode_size".to_string(), Value::from(self.inode_size));
            ev.insert("block_size".to_string(), Value::from(self.block_size));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Invalid ext4 s_inode_size ({}) on {}", self.inode_size, self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        self.desc_size = if self.is_64bit && raw_desc_size >= 64 {
            raw_desc_size
        } else {
            32
        };
        if self.desc_size < 32
            || self.desc_size > 256
            || (self.desc_size & (self.desc_size - 1)) != 0
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("s_desc_size".to_string(), Value::from(self.desc_size));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Invalid ext4 s_desc_size ({}) on {}", self.desc_size, self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        let span_blocks = self.blocks_count.saturating_sub(self.first_data_block);
        self.num_groups = span_blocks
            .saturating_add(self.blocks_per_group.saturating_sub(1))
            / self.blocks_per_group;
        if self.num_groups == 0 || self.num_groups > 1_000_000 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("num_groups".to_string(), Value::from(self.num_groups));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Invalid ext4 block group count ({}) on {}", self.num_groups, self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        // Check truncation relative to declared blocks_count
        if let Some(expected_bytes) = self.blocks_count.checked_mul(self.block_size) {
            if self.pslice.size() < expected_bytes {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("actual_bytes".to_string(), Value::from(self.pslice.size()));
                ev.insert("declared_bytes".to_string(), Value::from(expected_bytes));
                ctx.add_gap(
                    "RESILIENCE_TRUNCATED_IMAGE",
                    format!(
                        "Ext4 image truncated ({} < {expected_bytes} declared bytes) on {}",
                        self.pslice.size(),
                        self.label
                    ),
                    ev,
                    &[],
                    None,
                );
            }
        }

        // Load Block Group Descriptors
        let Some(bgdt_block) = self.first_data_block.checked_add(1) else {
            return false;
        };
        let Some(bgdt_off) = bgdt_block.checked_mul(self.block_size) else {
            return false;
        };
        let bgdt_len_u64 = self.num_groups.saturating_mul(u64::from(self.desc_size));
        let bgdt_len = usize::try_from(bgdt_len_u64.min(64 * 1024 * 1024)).unwrap_or(0);
        let bgdt_raw = self.pslice.pread(bgdt_off, bgdt_len);
        let dsz = usize::from(self.desc_size);
        if bgdt_raw.len() < dsz {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("bgdt_off".to_string(), Value::from(bgdt_off));
            ctx.add_gap(
                "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                format!("Ext4 Block Group Descriptor Table truncated on {}", self.label),
                ev,
                &["RESILIENCE_EXT4_MALFORMED_SUPERBLOCK"],
                None,
            );
            return false;
        }

        let actual_groups = usize::try_from(self.num_groups)
            .unwrap_or(usize::MAX)
            .min(bgdt_raw.len() / dsz);
        self.groups.clear();
        self.groups.reserve(actual_groups);
        for g in 0..actual_groups {
            let off = g.saturating_mul(dsz);
            let ib_lo = u64::from(read_u32_le(&bgdt_raw, off.saturating_add(4)).unwrap_or(0));
            let it_lo = u64::from(read_u32_le(&bgdt_raw, off.saturating_add(8)).unwrap_or(0));
            let (ib_hi, it_hi) = if self.is_64bit && self.desc_size >= 64 {
                (
                    u64::from(read_u32_le(&bgdt_raw, off.saturating_add(36)).unwrap_or(0)),
                    u64::from(read_u32_le(&bgdt_raw, off.saturating_add(40)).unwrap_or(0)),
                )
            } else {
                (0, 0)
            };
            self.groups.push(BlockGroupDesc {
                inode_bitmap: ib_lo | (ib_hi << 32),
                inode_table: it_lo | (it_hi << 32),
            });
        }

        ctx.register_fs_uuid("ext4", &self.uuid, &self.label);
        self.valid = true;
        true
    }

    #[must_use]
    pub fn read_block(&self, blk_num: u64) -> Option<Vec<u8>> {
        if blk_num >= self.blocks_count {
            return None;
        }
        let off = blk_num.checked_mul(self.block_size)?;
        let end = off.checked_add(self.block_size)?;
        if end > self.pslice.size() {
            return None;
        }
        let bs = usize::try_from(self.block_size).ok()?;
        let raw = self.pslice.pread(off, bs);
        if raw.len() == bs {
            Some(raw)
        } else {
            None
        }
    }

    pub fn is_inode_allocated_in_bitmap(&mut self, ino: u32) -> bool {
        if ino < 1 || ino > self.inodes_count || self.inodes_per_group == 0 {
            return false;
        }
        let g = usize::try_from((ino - 1) / self.inodes_per_group).unwrap_or(usize::MAX);
        let idx = usize::try_from((ino - 1) % self.inodes_per_group).unwrap_or(usize::MAX);
        let Some(&grp) = self.groups.get(g) else {
            return false;
        };
        let loaded;
        let bmap = if let Some(cached) = self.inode_bitmaps.get(&g) {
            cached
        } else {
            loaded = self.read_block(grp.inode_bitmap).unwrap_or_default();
            if self.inode_bitmaps.len() < 256 {
                self.inode_bitmaps.entry(g).or_insert_with(|| loaded.clone())
            } else {
                &loaded
            }
        };
        let byte_idx = idx / 8;
        let bit_idx = idx % 8;
        bmap.get(byte_idx).is_some_and(|&byte| (byte & (1u8 << bit_idx)) != 0)
    }

    pub fn read_inode(&self, ctx: Option<&mut ScanContext>, ino: u32) -> Option<Ext4Inode> {
        if ino < 1 || ino > self.inodes_count || self.inodes_per_group == 0 {
            return None;
        }
        let g = usize::try_from((ino - 1) / self.inodes_per_group).ok()?;
        let idx = u64::from((ino - 1) % self.inodes_per_group);
        let grp = self.groups.get(g)?;
        if grp.inode_table >= self.blocks_count {
            return None;
        }
        let table_off = grp.inode_table.checked_mul(self.block_size)?;
        let inode_off = idx.checked_mul(u64::from(self.inode_size))?;
        let off = table_off.checked_add(inode_off)?;
        let isz_u64 = u64::from(self.inode_size);
        if off.checked_add(isz_u64)? > self.pslice.size() {
            return None;
        }
        let raw = self.pslice.pread(off, usize::from(self.inode_size));
        if raw.len() < 128 {
            return None;
        }

        if let Some(c) = ctx {
            c.stats.inodes_inspected = c.stats.inodes_inspected.saturating_add(1);
        }

        let i_mode = read_u16_le(&raw, 0)?;
        let i_uid_lo = u32::from(read_u16_le(&raw, 2)?);
        let i_size_lo = u64::from(read_u32_le(&raw, 4)?);
        let i_atime = read_i32_le(&raw, 8)?;
        let i_ctime = read_i32_le(&raw, 12)?;
        let i_mtime = read_i32_le(&raw, 16)?;
        let dtime_raw = read_u32_le(&raw, 20)?;
        let i_gid_lo = u32::from(read_u16_le(&raw, 24)?);
        let i_links_count = read_u16_le(&raw, 26)?;
        let i_blocks_lo = read_u32_le(&raw, 28)?;
        let i_flags = read_u32_le(&raw, 32)?;

        let mut i_block = [0u8; 60];
        if let Some(blk_slice) = raw.get(40..100) {
            i_block.copy_from_slice(blk_slice);
        }

        let i_file_acl_lo = u64::from(read_u32_le(&raw, 104)?);
        let i_size_high = u64::from(read_u32_le(&raw, 108)?);
        let i_file_acl_hi = u64::from(read_u16_le(&raw, 118)?);
        let i_uid_hi = u32::from(read_u16_le(&raw, 120)?);
        let i_gid_hi = u32::from(read_u16_le(&raw, 122)?);

        let uid = i_uid_lo | (i_uid_hi << 16);
        let gid = i_gid_lo | (i_gid_hi << 16);
        let file_type = i_mode & 0xF000;
        let size = if file_type == 0x8000 {
            i_size_lo | (i_size_high << 32)
        } else {
            i_size_lo
        };
        let file_acl = i_file_acl_lo | (i_file_acl_hi << 32);

        let mut extra_isize = 0u16;
        let mut ctime_s = i64::from(i_ctime);
        let mut ctime_ns = 0u32;
        let mut mtime_s = i64::from(i_mtime);
        let mut mtime_ns = 0u32;
        let mut atime_s = i64::from(i_atime);
        let mut atime_ns = 0u32;
        let mut crtime_s = 0i64;
        let mut crtime_ns = 0u32;
        let mut has_crtime = false;
        let mut has_extra_ts = false;

        if self.inode_size > 128 && raw.len() >= 132 {
            extra_isize = read_u16_le(&raw, 128).unwrap_or(0);
            if 128usize.saturating_add(usize::from(extra_isize)) <= raw.len() {
                if extra_isize >= 8 && raw.len() >= 136 {
                    let c_extra = read_u32_le(&raw, 132).unwrap_or(0);
                    (ctime_s, ctime_ns) = decode_ext4_extra_time(i_ctime, c_extra);
                    has_extra_ts = true;
                }
                if extra_isize >= 12 && raw.len() >= 140 {
                    let m_extra = read_u32_le(&raw, 136).unwrap_or(0);
                    (mtime_s, mtime_ns) = decode_ext4_extra_time(i_mtime, m_extra);
                }
                if extra_isize >= 16 && raw.len() >= 144 {
                    let a_extra = read_u32_le(&raw, 140).unwrap_or(0);
                    (atime_s, atime_ns) = decode_ext4_extra_time(i_atime, a_extra);
                }
                if extra_isize >= 20 && raw.len() >= 148 {
                    let cr_base = read_i32_le(&raw, 144).unwrap_or(0);
                    let cr_extra = if extra_isize >= 24 && raw.len() >= 152 {
                        read_u32_le(&raw, 148).unwrap_or(0)
                    } else {
                        0
                    };
                    (crtime_s, crtime_ns) = decode_ext4_extra_time(cr_base, cr_extra);
                    has_crtime = true;
                }
            }
        }

        Some(Ext4Inode {
            ino,
            raw,
            mode: i_mode,
            file_type,
            uid,
            gid,
            size,
            links_count: i_links_count,
            blocks_512: i_blocks_lo,
            flags: i_flags,
            i_block,
            dtime_raw,
            file_acl,
            extra_isize,
            atime_s,
            atime_ns,
            mtime_s,
            mtime_ns,
            ctime_s,
            ctime_ns,
            crtime_s,
            crtime_ns,
            has_crtime,
            has_extra_ts,
        })
    }

    /// Cycle-proof, depth-bounded extent-tree and legacy direct/indirect block mapper.
    pub fn get_extents_or_blocks(
        &self,
        ctx: &mut ScanContext,
        inode: &Ext4Inode,
        owner_path: &str,
    ) -> (Vec<Ext4Extent>, bool) {
        let ino = inode.ino;
        let mut extents: Vec<Ext4Extent> = Vec::new();
        let mut had_error = false;

        // Sparse / giant i_size budget guard (D6-02B)
        let size_cap = self.pslice.size().saturating_mul(4).max(MAX_INODE_SIZE_BUDGET);
        if inode.size > size_cap {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("inode".to_string(), Value::from(ino));
            ev.insert("path".to_string(), Value::from(owner_path));
            ev.insert("i_size".to_string(), Value::from(inode.size));
            let dk = format!("ext4_size_cap:{}:{ino}", self.label);
            ctx.add_gap(
                "RESILIENCE_EXT4_SIZE_BUDGET_EXCEEDED",
                format!("Ext4 inode #{ino} ({owner_path}) declares excessive i_size={} bytes", inode.size),
                ev,
                &[],
                Some(&dk),
            );
            had_error = true;
        }

        // Ext4 Extent Tree (EXT4_EXTENTS_FL = 0x80000)
        if (inode.flags & 0x0008_0000) != 0 {
            let mut visited_nodes = VisitedBitSet::with_capacity_bits(self.blocks_count);
            let mut nodes_processed = 0usize;

            let eh_magic = read_u16_le(&inode.i_block, 0).unwrap_or(0);
            let eh_depth = read_u16_le(&inode.i_block, 6).unwrap_or(0);
            if eh_magic != 0xF30A {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(ino));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("magic".to_string(), Value::from(format!("0x{eh_magic:04x}")));
                ctx.add_gap(
                    "RESILIENCE_EXT4_CORRUPT_EXTENT",
                    format!("Invalid extent header magic 0x{eh_magic:x} on inode #{ino} ({owner_path})"),
                    ev,
                    &[],
                    None,
                );
                return (Vec::new(), true);
            }
            if eh_depth > MAX_EXTENT_DEPTH {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(ino));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("eh_depth".to_string(), Value::from(eh_depth));
                let dk = format!("ext4_depth:{}:{ino}", self.label);
                ctx.add_gap(
                    "RESILIENCE_EXT4_EXTENT_DEPTH_INVALID",
                    format!(
                        "Ext4 extent tree depth {eh_depth} > {MAX_EXTENT_DEPTH} on inode #{ino} ({owner_path})"
                    ),
                    ev,
                    &[],
                    Some(&dk),
                );
                return (Vec::new(), true);
            }

            let mut stack: Vec<(Vec<u8>, u16, Option<u64>)> =
                vec![(inode.i_block.to_vec(), eh_depth, None)];

            while let Some((buf, expected_depth, blk_id)) = stack.pop() {
                nodes_processed = nodes_processed.saturating_add(1);
                if nodes_processed > MAX_EXTENT_NODES {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(ino));
                    ev.insert("path".to_string(), Value::from(owner_path));
                    ctx.add_gap(
                        "RESILIENCE_EXT4_EXTENT_CYCLE",
                        format!("Ext4 extent node budget ({MAX_EXTENT_NODES}) exceeded on inode #{ino}"),
                        ev,
                        &["MALFORMED_EXTENT_LOOP"],
                        None,
                    );
                    had_error = true;
                    break;
                }

                if buf.len() < 12 {
                    had_error = true;
                    continue;
                }
                let magic = read_u16_le(&buf, 0).unwrap_or(0);
                let mut entries = usize::from(read_u16_le(&buf, 2).unwrap_or(0));
                let max_ent = usize::from(read_u16_le(&buf, 4).unwrap_or(0));
                let depth = read_u16_le(&buf, 6).unwrap_or(0);

                if magic != 0xF30A || depth != expected_depth {
                    // Bounded multi-hop cycle chase even when depth mismatches (D6-01: b1 -> b2 -> b1)
                    if magic == 0xF30A && depth > 0 {
                        let mut chase_visited = visited_nodes.clone();
                        if let Some(bid) = blk_id {
                            chase_visited.insert(bid);
                        }
                        let mut chase_stack: Vec<(Vec<u8>, Option<u64>)> = vec![(buf, blk_id)];
                        let mut chase_hops = 0usize;
                        while let Some((cbuf, cblk)) = chase_stack.pop() {
                            if chase_hops >= 32 {
                                break;
                            }
                            chase_hops = chase_hops.saturating_add(1);
                            if cbuf.len() < 12 {
                                continue;
                            }
                            let cmagic = read_u16_le(&cbuf, 0).unwrap_or(0);
                            let centries = usize::from(read_u16_le(&cbuf, 2).unwrap_or(0));
                            let cdepth = read_u16_le(&cbuf, 6).unwrap_or(0);
                            if cmagic != 0xF30A || cdepth == 0 {
                                continue;
                            }
                            let max_p = centries.min((cbuf.len().saturating_sub(12)) / 12);
                            for pi in 0..max_p {
                                let eo = 12usize.saturating_add(pi.saturating_mul(12));
                                let p_leaf_lo = u64::from(read_u32_le(&cbuf, eo.saturating_add(4)).unwrap_or(0));
                                let p_leaf_hi = u64::from(read_u16_le(&cbuf, eo.saturating_add(8)).unwrap_or(0));
                                let p_leaf = p_leaf_lo | (p_leaf_hi << 32);
                                if chase_visited.contains(p_leaf) || cblk == Some(p_leaf) {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("inode".to_string(), Value::from(ino));
                                    ev.insert("path".to_string(), Value::from(owner_path));
                                    ev.insert("cycle_block".to_string(), Value::from(p_leaf));
                                    let dk = format!("ext4_cycle:{}:{ino}:{p_leaf}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_EXT4_EXTENT_CYCLE",
                                        format!(
                                            "Circular ext4 extent index pointing to block {p_leaf} on inode #{ino} ({owner_path})"
                                        ),
                                        ev,
                                        &["MALFORMED_EXTENT_LOOP"],
                                        Some(&dk),
                                    );
                                } else if p_leaf < self.blocks_count {
                                    chase_visited.insert(p_leaf);
                                    if let Some(nxt_buf) = self.read_block(p_leaf) {
                                        chase_stack.push((nxt_buf, Some(p_leaf)));
                                    }
                                }
                            }
                        }
                    }

                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(ino));
                    ev.insert("path".to_string(), Value::from(owner_path));
                    ev.insert("block".to_string(), blk_id.map_or(Value::from(-1i64), Value::from));
                    ctx.add_gap(
                        "RESILIENCE_EXT4_EXTENT_DEPTH_INVALID",
                        format!(
                            "Corrupt or cyclic extent node depth ({depth} != {expected_depth}) on inode #{ino}"
                        ),
                        ev,
                        &[],
                        None,
                    );
                    had_error = true;
                    continue;
                }

                let max_possible = buf.len().saturating_sub(12) / 12;
                if entries > max_possible || (max_ent > 0 && entries > max_ent) {
                    entries = entries.min(max_possible);
                    had_error = true;
                }

                if depth == 0 {
                    for i in 0..entries {
                        let eo = 12usize.saturating_add(i.saturating_mul(12));
                        let ee_block = u64::from(read_u32_le(&buf, eo).unwrap_or(0));
                        let ee_len = read_u16_le(&buf, eo.saturating_add(4)).unwrap_or(0);
                        let ee_start_hi = u64::from(read_u16_le(&buf, eo.saturating_add(6)).unwrap_or(0));
                        let ee_start_lo = u64::from(read_u32_le(&buf, eo.saturating_add(8)).unwrap_or(0));
                        let is_unwritten = ee_len > 32_768;
                        let actual_len = u64::from(if is_unwritten { ee_len - 32_768 } else { ee_len });
                        let phys = ee_start_lo | (ee_start_hi << 32);
                        if actual_len == 0 {
                            continue;
                        }
                        if phys >= self.blocks_count
                            || phys.checked_add(actual_len).is_none_or(|e| e > self.blocks_count)
                        {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("inode".to_string(), Value::from(ino));
                            ev.insert("path".to_string(), Value::from(owner_path));
                            ev.insert("phys_block".to_string(), Value::from(phys));
                            ev.insert("count".to_string(), Value::from(actual_len));
                            ev.insert("s_blocks_count".to_string(), Value::from(self.blocks_count));
                            let dk = format!("ext4_oob:{}:{ino}:{phys}", self.label);
                            ctx.add_gap(
                                "RESILIENCE_EXT4_OOB_BLOCK",
                                format!(
                                    "Ext4 extent physical block {phys}+{actual_len} out of bounds on inode #{ino} ({owner_path})"
                                ),
                                ev,
                                &[],
                                Some(&dk),
                            );
                            had_error = true;
                            continue;
                        }
                        extents.push((ee_block, phys, actual_len, is_unwritten));
                    }
                } else {
                    let mut children: Vec<(Vec<u8>, u16, Option<u64>)> = Vec::new();
                    for i in 0..entries {
                        let eo = 12usize.saturating_add(i.saturating_mul(12));
                        let ei_leaf_lo = u64::from(read_u32_le(&buf, eo.saturating_add(4)).unwrap_or(0));
                        let ei_leaf_hi = u64::from(read_u16_le(&buf, eo.saturating_add(8)).unwrap_or(0));
                        let leaf_blk = ei_leaf_lo | (ei_leaf_hi << 32);

                        if visited_nodes.contains(leaf_blk) || blk_id == Some(leaf_blk) {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("inode".to_string(), Value::from(ino));
                            ev.insert("path".to_string(), Value::from(owner_path));
                            ev.insert("cycle_block".to_string(), Value::from(leaf_blk));
                            let dk = format!("ext4_cycle:{}:{ino}:{leaf_blk}", self.label);
                            ctx.add_gap(
                                "RESILIENCE_EXT4_EXTENT_CYCLE",
                                format!(
                                    "Circular ext4 extent index pointing to block {leaf_blk} on inode #{ino} ({owner_path})"
                                ),
                                ev,
                                &["MALFORMED_EXTENT_LOOP"],
                                Some(&dk),
                            );
                            had_error = true;
                            continue;
                        }
                        if leaf_blk >= self.blocks_count {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("inode".to_string(), Value::from(ino));
                            ev.insert("path".to_string(), Value::from(owner_path));
                            ev.insert("block".to_string(), Value::from(leaf_blk));
                            let dk = format!("ext4_oob_idx:{}:{ino}:{leaf_blk}", self.label);
                            ctx.add_gap(
                                "RESILIENCE_EXT4_OOB_BLOCK",
                                format!("Ext4 extent index block {leaf_blk} out of bounds on inode #{ino}"),
                                ev,
                                &[],
                                Some(&dk),
                            );
                            had_error = true;
                            continue;
                        }
                        visited_nodes.insert(leaf_blk);
                        match self.read_block(leaf_blk) {
                            Some(child_buf) => {
                                children.push((child_buf, depth.saturating_sub(1), Some(leaf_blk)));
                            }
                            None => {
                                let mut ev = Map::new();
                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                ev.insert("inode".to_string(), Value::from(ino));
                                ev.insert("block".to_string(), Value::from(leaf_blk));
                                ctx.add_gap(
                                    "RESILIENCE_EXT4_OOB_BLOCK",
                                    format!("Unreadable ext4 extent node block {leaf_blk} on inode #{ino}"),
                                    ev,
                                    &[],
                                    None,
                                );
                                had_error = true;
                            }
                        }
                    }
                    for ch in children.into_iter().rev() {
                        stack.push(ch);
                    }
                }
            }

            extents.sort_by_key(|e| e.0);
            return (extents, had_error);
        }

        // Legacy Direct / Indirect Block Pointers
        let mut ptrs = [0u64; 15];
        for i in 0..15usize {
            let val = u64::from(read_u32_le(&inode.i_block, i.saturating_mul(4)).unwrap_or(0));
            if let Some(slot) = ptrs.get_mut(i) {
                *slot = val;
            }
        }

        let mut visited_ind = VisitedBitSet::with_capacity_bits(self.blocks_count);
        let ptrs_per_blk = self.block_size / 4;
        let max_blocks_cap = 65_536usize;
        let mut mapped_count = 0usize;

        for (i, &pblk) in ptrs.iter().take(12).enumerate() {
            if pblk == 0 {
                continue;
            }
            if pblk >= self.blocks_count {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(ino));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("block".to_string(), Value::from(pblk));
                let dk = format!("ext4_oob_leg:{}:{ino}:{pblk}", self.label);
                ctx.add_gap(
                    "RESILIENCE_EXT4_OOB_BLOCK",
                    format!("Ext4 direct/indirect block {pblk} out of bounds on inode #{ino}"),
                    ev,
                    &[],
                    Some(&dk),
                );
                had_error = true;
            } else {
                extents.push((i as u64, pblk, 1, false));
                mapped_count = mapped_count.saturating_add(1);
            }
        }

        let p12 = ptrs.get(12).copied().unwrap_or(0);
        let p13 = ptrs.get(13).copied().unwrap_or(0);
        let p14 = ptrs.get(14).copied().unwrap_or(0);
        let mut ind_stack: Vec<(u64, u8, u64)> = Vec::new();
        if p14 != 0 {
            let base = 12u64
                .saturating_add(ptrs_per_blk)
                .saturating_add(ptrs_per_blk.saturating_mul(ptrs_per_blk));
            ind_stack.push((p14, 3, base));
        }
        if p13 != 0 {
            ind_stack.push((p13, 2, 12u64.saturating_add(ptrs_per_blk)));
        }
        if p12 != 0 {
            ind_stack.push((p12, 1, 12));
        }

        while let Some((ind_blk, level, base_lblk)) = ind_stack.pop() {
            if mapped_count >= max_blocks_cap {
                break;
            }
            if !visited_ind.insert(ind_blk) {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(ino));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("block".to_string(), Value::from(ind_blk));
                ctx.add_gap(
                    "RESILIENCE_EXT4_EXTENT_CYCLE",
                    format!("Circular ext4 indirect block {ind_blk} on inode #{ino}"),
                    ev,
                    &["MALFORMED_EXTENT_LOOP"],
                    None,
                );
                had_error = true;
                continue;
            }
            if ind_blk >= self.blocks_count {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(ino));
                ev.insert("path".to_string(), Value::from(owner_path));
                ev.insert("block".to_string(), Value::from(ind_blk));
                ctx.add_gap(
                    "RESILIENCE_EXT4_OOB_BLOCK",
                    format!("Ext4 indirect block {ind_blk} out of bounds on inode #{ino}"),
                    ev,
                    &[],
                    None,
                );
                had_error = true;
                continue;
            }
            let Some(raw_ind) = self.read_block(ind_blk) else {
                had_error = true;
                continue;
            };
            let count_ptrs = usize::try_from(ptrs_per_blk).unwrap_or(0).min(raw_ind.len() / 4);
            if level == 1 {
                for idx_p in 0..count_ptrs {
                    if mapped_count >= max_blocks_cap {
                        break;
                    }
                    let p = u64::from(read_u32_le(&raw_ind, idx_p.saturating_mul(4)).unwrap_or(0));
                    if p == 0 {
                        continue;
                    }
                    if p >= self.blocks_count {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("inode".to_string(), Value::from(ino));
                        ev.insert("path".to_string(), Value::from(owner_path));
                        ev.insert("block".to_string(), Value::from(p));
                        let dk = format!("ext4_oob_leg:{}:{ino}:{p}", self.label);
                        ctx.add_gap(
                            "RESILIENCE_EXT4_OOB_BLOCK",
                            format!("Ext4 direct/indirect block {p} out of bounds on inode #{ino}"),
                            ev,
                            &[],
                            Some(&dk),
                        );
                        had_error = true;
                    } else {
                        extents.push((base_lblk.saturating_add(idx_p as u64), p, 1, false));
                        mapped_count = mapped_count.saturating_add(1);
                    }
                }
            } else {
                let stride_blks = if level == 2 {
                    ptrs_per_blk
                } else {
                    ptrs_per_blk.saturating_mul(ptrs_per_blk)
                };
                for idx_p in (0..count_ptrs).rev() {
                    let p = u64::from(read_u32_le(&raw_ind, idx_p.saturating_mul(4)).unwrap_or(0));
                    if p != 0 {
                        ind_stack.push((
                            p,
                            level.saturating_sub(1),
                            base_lblk.saturating_add((idx_p as u64).saturating_mul(stride_blks)),
                        ));
                    }
                }
            }
        }

        extents.sort_by_key(|e| e.0);
        (extents, had_error)
    }

    /// Read up to `max_bytes` of logical file data from an inode's mapped extents.
    #[must_use]
    pub fn read_inode_data(
        &self,
        inode: &Ext4Inode,
        extents: &[Ext4Extent],
        max_bytes: usize,
    ) -> Vec<u8> {
        let target_u64 = inode.size.min(max_bytes as u64);
        let Ok(target_size) = usize::try_from(target_u64) else {
            return Vec::new();
        };
        if target_size == 0 {
            return Vec::new();
        }
        let mut out = vec![0u8; target_size];
        let bs = usize::try_from(self.block_size).unwrap_or(4096);
        for &(lblk, pblk, count, is_unwritten) in extents {
            if is_unwritten {
                continue;
            }
            let Some(start_byte_u64) = lblk.checked_mul(self.block_size) else {
                break;
            };
            if start_byte_u64 >= target_u64 {
                break;
            }
            for i in 0..count {
                let Some(cur_byte_u64) = lblk.checked_add(i).and_then(|b| b.checked_mul(self.block_size)) else {
                    break;
                };
                if cur_byte_u64 >= target_u64 {
                    break;
                }
                let Ok(cur_byte) = usize::try_from(cur_byte_u64) else {
                    break;
                };
                let Some(blk_data) = self.read_block(pblk.saturating_add(i)) else {
                    break;
                };
                let take = bs.min(target_size.saturating_sub(cur_byte)).min(blk_data.len());
                if let (Some(dst), Some(src)) = (
                    out.get_mut(cur_byte..cur_byte.saturating_add(take)),
                    blk_data.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }
            }
        }
        out
    }
}

/// Top-level Ext4 forensic scanner entry point for a partition slice.
pub fn scan_ext4_partition(
    ctx: &mut ScanContext,
    pslice: PartitionSlice<'_>,
    partition_label: &str,
) {
    let mut vol = Ext4Volume::new(pslice, partition_label);
    vol.scan(ctx);
}

/// Search a JBD2 journal block for high-signal security/persistence tokens without regex backtracking.
fn find_sensitive_journal_token(data: &[u8]) -> Option<String> {
    if contains_subslice(data, b"\x7fELF") {
        return Some("\\x7fELF".to_string());
    }
    let lower: Vec<u8> = data.iter().map(u8::to_ascii_lowercase).collect();
    const LITERAL_PATTERNS: &[&[u8]] = &[
        b"nopasswd",
        b"ld.so.preload",
        b"/etc/sudoers",
        b"authorized_keys",
        b"all=(all",
        b"#!/bin/",
        b"#!/usr/bin/",
        b"insmod",
        b"bpftool",
        b"ssh-rsa ",
        b"ssh-ed25519 ",
    ];
    for &pat in LITERAL_PATTERNS {
        if contains_subslice(&lower, pat) {
            return Some(sanitize_text_preview(pat, 64));
        }
    }

    // Match `/(?:usr/)?lib[^\x00\n]*\.so(?:\.\d+)*`
    for prefix in [b"/usr/lib".as_slice(), b"/lib".as_slice()] {
        let mut search_from = 0usize;
        while let Some(rel) = find_subslice_pos(lower.get(search_from..).unwrap_or_default(), prefix)
        {
            let start = search_from.saturating_add(rel);
            let rest = lower.get(start..).unwrap_or_default();
            let line_end = rest
                .iter()
                .position(|&b| b == 0 || b == b'\n' || b == b'\r')
                .unwrap_or(rest.len());
            let candidate = rest.get(..line_end).unwrap_or_default();
            if contains_subslice(candidate, b".so") {
                return Some(sanitize_text_preview(
                    data.get(start..start.saturating_add(line_end))
                        .unwrap_or_default(),
                    64,
                ));
            }
            search_from = start.saturating_add(1);
        }
    }
    None
}

fn find_subslice_pos(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let &first = needle.first()?;
    if needle.len() > haystack.len() {
        return None;
    }
    let mut start = 0usize;
    while let Some(rel) = memchr::memchr(first, haystack.get(start..).unwrap_or_default()) {
        let pos = start.saturating_add(rel);
        let end = pos.checked_add(needle.len())?;
        if end > haystack.len() {
            return None;
        }
        if haystack.get(pos..end) == Some(needle) {
            return Some(pos);
        }
        start = pos.saturating_add(1);
    }
    None
}

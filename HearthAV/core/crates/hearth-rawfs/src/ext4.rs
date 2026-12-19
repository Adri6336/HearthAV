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
        if !self.inode_bitmaps.contains_key(&g) {
            let bmap = self.read_block(grp.inode_bitmap).unwrap_or_default();
            self.inode_bitmaps.insert(g, bmap);
        }
        let Some(bmap) = self.inode_bitmaps.get(&g) else {
            return false;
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

    fn parse_xattr_entries(
        buf: &[u8],
        entry_start: usize,
        val_base: usize,
        location: &str,
        external_block: Option<u64>,
    ) -> Vec<Ext4Xattr> {
        let mut results = Vec::new();
        let mut off = entry_start;
        let n = buf.len();
        let mut count = 0usize;

        while off.saturating_add(16) <= n && count < 256 {
            let e_name_len = usize::from(read_u8(buf, off).unwrap_or(0));
            let e_name_index = read_u8(buf, off.saturating_add(1)).unwrap_or(0);
            let e_value_offs = usize::from(read_u16_le(buf, off.saturating_add(2)).unwrap_or(0));
            let e_value_inum = read_u32_le(buf, off.saturating_add(4)).unwrap_or(0);
            let e_value_size = read_u32_le(buf, off.saturating_add(8)).unwrap_or(0);

            if e_name_len == 0 && e_name_index == 0 && e_value_offs == 0 && e_value_inum == 0 {
                break;
            }
            let Some(name_end) = off.checked_add(16).and_then(|s| s.checked_add(e_name_len)) else {
                break;
            };
            if name_end > n {
                break;
            }
            let raw_name = buf.get(off.saturating_add(16)..name_end).unwrap_or_default();
            let prefix = xattr_prefix(e_name_index);
            let suffix = sanitize_bytes_name(raw_name).text;
            let full_name = format!("{prefix}{suffix}");

            let mut val_bytes = Vec::new();
            if e_value_inum == 0 && e_value_size > 0 {
                if let Ok(vsz) = usize::try_from(e_value_size) {
                    if let Some(vstart) = val_base.checked_add(e_value_offs) {
                        if let Some(vend) = vstart.checked_add(vsz) {
                            if vend <= n {
                                if let Some(vs) = buf.get(vstart..vend) {
                                    val_bytes = vs.to_vec();
                                }
                            }
                        }
                    }
                }
            }

            results.push(Ext4Xattr {
                name: full_name,
                name_index: e_name_index,
                value_size: e_value_size,
                location: location.to_string(),
                external_block,
                value: val_bytes,
            });

            let step = (16usize.saturating_add(e_name_len).saturating_add(3) / 4).saturating_mul(4);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
            count = count.saturating_add(1);
        }
        results
    }

    /// Extract all inline and external (`i_file_acl`) extended attributes from an inode.
    pub fn extract_xattrs(&self, ctx: Option<&mut ScanContext>, inode: &Ext4Inode) -> Vec<Ext4Xattr> {
        let mut all_xattrs = Vec::new();
        let raw = &inode.raw;

        // 1. Inline xattrs inside 256-byte inode after 128 + i_extra_isize
        if self.inode_size > 128 {
            let ibody_start = 128usize.saturating_add(usize::from(inode.extra_isize));
            if ibody_start.saturating_add(4) <= raw.len()
                && read_u32_le(raw, ibody_start) == Some(0xEA02_0000)
            {
                let start = ibody_start.saturating_add(4);
                all_xattrs.extend(Self::parse_xattr_entries(raw, start, start, "inline", None));
            }
        }

        // 2. External xattr block via i_file_acl
        let acl_blk = inode.file_acl;
        if acl_blk != 0 {
            if acl_blk >= self.blocks_count {
                if let Some(c) = ctx {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(inode.ino));
                    ev.insert("block".to_string(), Value::from(acl_blk));
                    c.add_gap(
                        "RESILIENCE_EXT4_OOB_BLOCK",
                        format!("External xattr block {acl_blk} out of bounds on inode #{}", inode.ino),
                        ev,
                        &[],
                        None,
                    );
                }
            } else if let Some(blk) = self.read_block(acl_blk) {
                if blk.len() >= 32 && read_u32_le(&blk, 0) == Some(0xEA02_0000) {
                    all_xattrs.extend(Self::parse_xattr_entries(
                        &blk,
                        32,
                        0,
                        "external_block",
                        Some(acl_blk),
                    ));
                }
            }
        }

        all_xattrs
    }

    fn inspect_xattrs(&self, ctx: &mut ScanContext, inode: &Ext4Inode, file_path: &str) {
        let all_xattrs = self.extract_xattrs(Some(ctx), inode);
        let is_system_path = SYSTEM_PATH_PREFIXES.iter().any(|p| file_path.starts_with(p));

        for xa in all_xattrs {
            if BENIGN_XATTR_NAMES.contains(&xa.name.as_str()) {
                continue;
            }
            let val = &xa.value;
            let vsize = xa.value_size;
            let ent = if val.is_empty() {
                0.0
            } else {
                round4(shannon_entropy(val))
            };
            let has_magic = contains_subslice(val, b"\x7fELF")
                || contains_subslice(val, b"#!/")
                || val.get(0..2) == Some(b"MZ");
            let non_printable = val
                .iter()
                .filter(|&&b| (b < 0x20 && !matches!(b, 9 | 10 | 13)) || b >= 0x7F)
                .count();
            let is_binary = !val.is_empty() && ((non_printable as f64) / (val.len() as f64)) > 0.25;

            if xa.name.starts_with("trusted.")
                || xa.name.starts_with("user.")
                || xa.name.starts_with("security.")
            {
                let suspicious_payload =
                    vsize >= 64 || has_magic || is_binary || (val.len() >= 24 && ent >= 4.5);
                if is_system_path
                    || xa.name.starts_with("trusted.")
                    || xa.name.starts_with("security.")
                    || suspicious_payload
                {
                    let mut aliases: Vec<&str> = vec!["EXT4_SUSPICIOUS_XATTR"];
                    if vsize >= 128 || has_magic || ent >= 5.5 {
                        aliases.push("EXT4_XATTR_LARGE_PAYLOAD");
                    }
                    let sha = sha256_hex(val);
                    let severity = if xa.name.starts_with("trusted.")
                        || xa.name.starts_with("security.")
                        || vsize >= 128
                        || has_magic
                    {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(inode.ino));
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("xattr_name".to_string(), Value::from(xa.name.clone()));
                    ev.insert("location".to_string(), Value::from(xa.location.clone()));
                    ev.insert(
                        "external_block".to_string(),
                        xa.external_block.map_or(Value::Null, Value::from),
                    );
                    ev.insert("value_size".to_string(), Value::from(vsize));
                    ev.insert("entropy".to_string(), Value::from(ent));
                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                    ev.insert("preview".to_string(), Value::from(sanitize_text_preview(val, 64)));
                    ctx.add_finding(
                        "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                        severity,
                        "ext4",
                        format!("Suspicious {} xattr '{}' ({vsize}B) on {file_path}", xa.location, xa.name),
                        ev,
                        &aliases,
                        None,
                    );
                    ctx.add_carved_payload(
                        CarvedSource::Ext4SuspiciousXattr,
                        format!("ext4_xattr:{file_path}:{}", xa.name),
                        Some(&self.label),
                        xa.external_block.and_then(|b| {
                            b.checked_mul(self.block_size)
                                .map(|o| self.pslice.base_offset().saturating_add(o))
                        }),
                        Some(inode.ino),
                        sha,
                        val,
                    );
                }
            } else if vsize > 512 {
                let sha = sha256_hex(val);
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(inode.ino));
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("xattr_name".to_string(), Value::from(xa.name.clone()));
                ev.insert("location".to_string(), Value::from(xa.location.clone()));
                ev.insert(
                    "external_block".to_string(),
                    xa.external_block.map_or(Value::Null, Value::from),
                );
                ev.insert("value_size".to_string(), Value::from(vsize));
                ev.insert("entropy".to_string(), Value::from(ent));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ctx.add_finding(
                    "EXT4_XATTR_LARGE_PAYLOAD",
                    Severity::Medium,
                    "ext4",
                    format!("Large unexpected xattr '{}' ({vsize}B) on {file_path}", xa.name),
                    ev,
                    &["EXT4_SUSPICIOUS_XATTR"],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::Ext4SuspiciousXattr,
                    format!("ext4_xattr_large:{file_path}:{}", xa.name),
                    Some(&self.label),
                    xa.external_block.and_then(|b| {
                        b.checked_mul(self.block_size)
                            .map(|o| self.pslice.base_offset().saturating_add(o))
                    }),
                    Some(inode.ino),
                    sha,
                    val,
                );
            }
        }
    }

    fn inspect_file_tail_slack(
        &self,
        ctx: &mut ScanContext,
        inode: &Ext4Inode,
        extents: &[Ext4Extent],
        file_path: &str,
    ) {
        let fsize = inode.size;
        if fsize == 0 || extents.is_empty() {
            return;
        }
        let bs = self.block_size;
        let used_in_last = fsize % bs;
        if used_in_last == 0 {
            return;
        }
        let last_lblk = (fsize - 1) / bs;

        let mut target_pblk: Option<u64> = None;
        for &(lblk, pblk, count, is_unwritten) in extents {
            if is_unwritten {
                continue;
            }
            if last_lblk >= lblk && last_lblk < lblk.saturating_add(count) {
                target_pblk = Some(pblk.saturating_add(last_lblk - lblk));
                break;
            }
        }
        let Some(pblk) = target_pblk else {
            return;
        };
        let Some(blk_data) = self.read_block(pblk) else {
            return;
        };
        let u_off = usize::try_from(used_in_last).unwrap_or(blk_data.len());
        let slack = blk_data.get(u_off..).unwrap_or_default();
        let nz = count_nonzero(slack);
        if nz > 0 {
            let sha = sha256_hex(slack);
            let mut ev = Map::new();
            ev.insert("filesystem".to_string(), Value::from("ext4"));
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("inode".to_string(), Value::from(inode.ino));
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("physical_block".to_string(), Value::from(pblk));
            ev.insert("logical_size".to_string(), Value::from(fsize));
            ev.insert("block_size".to_string(), Value::from(bs));
            ev.insert("slack_length".to_string(), Value::from(slack.len() as u64));
            ev.insert("slack_bytes_nonzero".to_string(), Value::from(nz as u64));
            ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(slack))));
            ev.insert("sha256".to_string(), Value::from(sha.clone()));
            ev.insert(
                "preview".to_string(),
                Value::from(sanitize_text_preview(strip_leading_zeros(slack), 64)),
            );
            ctx.add_finding(
                "EXT4_FILE_TAIL_SLACK",
                Severity::High,
                "ext4",
                format!("Non-zero file tail slack ({nz} bytes) in ext4 file {file_path}"),
                ev,
                &["FS_FILE_TAIL_SLACK_NONZERO"],
                None,
            );
            ctx.add_carved_payload(
                CarvedSource::Ext4FileTailSlack,
                format!("ext4_tail_slack:{file_path}"),
                Some(&self.label),
                pblk.checked_mul(bs)
                    .and_then(|o| o.checked_add(used_in_last))
                    .map(|o| self.pslice.base_offset().saturating_add(o)),
                Some(inode.ino),
                sha,
                slack,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_dirent_slack(
        &mut self,
        ctx: &mut ScanContext,
        blk_data: &[u8],
        dir_ino: u32,
        dir_path: &str,
        phys_blk: u64,
        entry_off: usize,
        actual_min_len: usize,
        rec_len: usize,
    ) {
        let slack_start = entry_off.saturating_add(actual_min_len);
        let slack_end = entry_off.saturating_add(rec_len).min(blk_data.len());
        if slack_end.saturating_sub(slack_start) < 12 {
            return;
        }
        let slack_region = blk_data.get(slack_start..slack_end).unwrap_or_default();
        if is_all_zero(slack_region) {
            return;
        }

        let mut s_off = slack_start;
        while s_off.saturating_add(8) <= slack_end {
            let h_ino = read_u32_le(blk_data, s_off).unwrap_or(0);
            let h_rec_len = usize::from(read_u16_le(blk_data, s_off.saturating_add(4)).unwrap_or(0));
            let h_name_len = usize::from(read_u8(blk_data, s_off.saturating_add(6)).unwrap_or(0));
            let h_ftype = read_u8(blk_data, s_off.saturating_add(7)).unwrap_or(0);

            // Skip ext4 metadata_csum directory tail (inode=0, rec_len=12, ftype=0xDE)
            if h_ino == 0 && h_ftype == 0xDE && h_rec_len == 12 {
                break;
            }

            if h_ino >= 1
                && h_ino <= self.inodes_count
                && h_rec_len >= 8
                && (h_rec_len % 4) == 0
                && s_off.saturating_add(h_rec_len) <= slack_end
                && (1..=255).contains(&h_name_len)
                && 8usize.saturating_add(h_name_len) <= h_rec_len
                && h_ftype <= 7
            {
                let name_start = s_off.saturating_add(8);
                let name_end = name_start.saturating_add(h_name_len);
                let raw_hname = blk_data.get(name_start..name_end).unwrap_or_default();
                if !raw_hname.contains(&0u8) && raw_hname != b"." && raw_hname != b".." {
                    let is_alloc = self.is_inode_allocated_in_bitmap(h_ino);
                    let target_inode = self.read_inode(Some(ctx), h_ino);
                    let inode_live = target_inode.as_ref().is_some_and(|ti| {
                        ti.mode != 0 && (is_alloc || (ti.dtime_raw == 0 && ti.links_count > 0))
                    });
                    if is_alloc || inode_live {
                        let safe_hname =
                            ctx.check_name_hygiene(raw_hname, &format!("{}:{dir_path}(slack)", self.label));
                        let mut payload_sha: Option<String> = None;
                        let payload_size = target_inode.as_ref().map_or(0, |ti| ti.size);
                        let mut carved_data: Vec<u8> = Vec::new();
                        if let Some(ref ti) = target_inode {
                            if ti.file_type == 0x8000 && ti.size > 0 {
                                let (exts, _) = self.get_extents_or_blocks(
                                    ctx,
                                    ti,
                                    &format!("{dir_path}/{safe_hname}(hidden)"),
                                );
                                let pdata = self.read_inode_data(ti, &exts, 256 * 1024);
                                if !pdata.is_empty() {
                                    payload_sha = Some(sha256_hex(&pdata));
                                    carved_data = pdata;
                                }
                            }
                        }

                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("directory".to_string(), Value::from(dir_path));
                        ev.insert("directory_inode".to_string(), Value::from(dir_ino));
                        ev.insert("physical_block".to_string(), Value::from(phys_blk));
                        ev.insert("offset_in_block".to_string(), Value::from(s_off as u64));
                        ev.insert("hidden_name".to_string(), Value::from(safe_hname.clone()));
                        ev.insert("target_inode".to_string(), Value::from(h_ino));
                        ev.insert("file_type".to_string(), Value::from(h_ftype));
                        ev.insert("inode_allocated".to_string(), Value::from(is_alloc));
                        ev.insert("target_size".to_string(), Value::from(payload_size));
                        ev.insert(
                            "payload_sha256".to_string(),
                            payload_sha.clone().map_or(Value::Null, Value::from),
                        );
                        let dk = format!("dirent_slack:{}:{dir_ino}:{s_off}:{h_ino}", self.label);
                        ctx.add_finding(
                            "EXT4_DIRENT_SLACK_HIDDEN",
                            Severity::Critical,
                            "ext4",
                            format!(
                                "Hidden directory entry '{safe_hname}' (inode #{h_ino}) recovered from rec_len slack in {dir_path}"
                            ),
                            ev,
                            &["EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY"],
                            Some(&dk),
                        );
                        if !carved_data.is_empty() {
                            if let Some(sha) = payload_sha {
                                ctx.add_carved_payload(
                                    CarvedSource::Ext4DirentSlackTarget,
                                    format!("ext4_dirent_slack:{dir_path}/{safe_hname}"),
                                    Some(&self.label),
                                    phys_blk
                                        .checked_mul(self.block_size)
                                        .map(|o| self.pslice.base_offset().saturating_add(o)),
                                    Some(h_ino),
                                    sha,
                                    &carved_data,
                                );
                            }
                        }
                        s_off = s_off.saturating_add(h_rec_len);
                        continue;
                    }
                }
            }
            s_off = s_off.saturating_add(4);
        }
    }

    fn inspect_jbd2_journal(&self, ctx: &mut ScanContext) {
        let needs_recovery = (self.feature_incompat & 0x0004) != 0;
        if needs_recovery {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert(
                "s_feature_incompat".to_string(),
                Value::from(format!("0x{:08x}", self.feature_incompat)),
            );
            ev.insert("s_state".to_string(), Value::from(format!("0x{:04x}", self.state)));
            let dk = format!("dirty_journal:{}", self.label);
            ctx.add_gap(
                "EXT4_DIRTY_JOURNAL",
                format!(
                    "Ext4 filesystem {} has EXT4_FEATURE_INCOMPAT_RECOVER set (dirty/unclean journal)",
                    self.label
                ),
                ev,
                &["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                Some(&dk),
            );
        }

        if (self.feature_compat & 0x0004) == 0 {
            return;
        }
        let j_ino = if self.journal_inum >= 1 {
            self.journal_inum
        } else {
            8
        };
        let Some(j_inode) = self.read_inode(Some(ctx), j_ino) else {
            return;
        };
        if j_inode.mode == 0 {
            return;
        }
        let (j_exts, _) = self.get_extents_or_blocks(ctx, &j_inode, &format!("<journal:#{j_ino}>"));
        if j_exts.is_empty() {
            return;
        }

        let mut j_phys_map: HashMap<u64, u64> = HashMap::new();
        for &(lblk, pblk, count, is_unwritten) in &j_exts {
            if is_unwritten {
                continue;
            }
            for i in 0..count {
                let l = lblk.saturating_add(i);
                if l >= MAX_JBD2_SCAN_BLOCKS {
                    break;
                }
                j_phys_map.insert(l, pblk.saturating_add(i));
            }
        }

        let Some(&sb_pblk) = j_phys_map.get(&0) else {
            return;
        };
        let Some(jsb) = self.read_block(sb_pblk) else {
            return;
        };
        if jsb.len() < 64 {
            return;
        }

        let j_magic = read_u32_be(&jsb, 0).unwrap_or(0);
        let j_blocktype = read_u32_be(&jsb, 4).unwrap_or(0);
        if j_magic != 0xC03B_3998 || !matches!(j_blocktype, 3 | 4) {
            return;
        }

        let j_maxlen = u64::from(read_u32_be(&jsb, 16).unwrap_or(0));
        let j_first = u64::from(read_u32_be(&jsb, 20).unwrap_or(0));
        let j_start = read_u32_be(&jsb, 28).unwrap_or(0);
        let j_incompat = read_u32_be(&jsb, 40).unwrap_or(0);

        if j_start != 0 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("journal_inode".to_string(), Value::from(j_ino));
            ev.insert("j_start".to_string(), Value::from(j_start));
            ev.insert("j_maxlen".to_string(), Value::from(j_maxlen));
            let dk = format!("dirty_journal:{}", self.label);
            ctx.add_gap(
                "EXT4_DIRTY_JOURNAL",
                format!(
                    "JBD2 journal inode #{j_ino} on {} has active uncheckpointed log (s_start={j_start})",
                    self.label
                ),
                ev,
                &["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                Some(&dk),
            );
        }

        let has_csum_v3 = (j_incompat & 0x10) != 0;
        let has_j64 = (j_incompat & 0x02) != 0;
        let tag_base_size: usize = if has_csum_v3 {
            16
        } else if has_j64 {
            12
        } else {
            8
        };
        let scan_limit = if j_maxlen > 0 {
            j_maxlen.min(MAX_JBD2_SCAN_BLOCKS)
        } else {
            MAX_JBD2_SCAN_BLOCKS
        };
        let start_blk = if j_first > 0 && j_first < scan_limit {
            j_first
        } else {
            1
        };
        let journal_is_dirty = needs_recovery || j_start != 0;

        let mut cur = start_blk;
        while cur < scan_limit {
            let Some(&pblk) = j_phys_map.get(&cur) else {
                cur = cur.saturating_add(1);
                continue;
            };
            let Some(blk) = self.read_block(pblk) else {
                cur = cur.saturating_add(1);
                continue;
            };
            if blk.len() < 32 {
                cur = cur.saturating_add(1);
                continue;
            }
            let h_magic = read_u32_be(&blk, 0).unwrap_or(0);
            let h_type = read_u32_be(&blk, 4).unwrap_or(0);
            let h_seq = read_u32_be(&blk, 8).unwrap_or(0);

            if h_magic == 0xC03B_3998 && h_type == 1 {
                let mut toff = 12usize;
                let mut data_jblk = cur.saturating_add(1);
                let mut tags_seen = 0usize;

                while toff.saturating_add(tag_base_size) <= blk.len().saturating_sub(4)
                    && tags_seen < 256
                    && data_jblk < scan_limit
                {
                    let (t_blocknr, t_flags): (u64, u32) = if has_csum_v3 {
                        let lo = u64::from(read_u32_be(&blk, toff).unwrap_or(0));
                        let fl = read_u32_be(&blk, toff.saturating_add(4)).unwrap_or(0);
                        let hi = u64::from(read_u32_be(&blk, toff.saturating_add(8)).unwrap_or(0));
                        (lo | (hi << 32), fl)
                    } else {
                        let lo = u64::from(read_u32_be(&blk, toff).unwrap_or(0));
                        let fl = u32::from(read_u16_be(&blk, toff.saturating_add(6)).unwrap_or(0));
                        let hi = if has_j64 {
                            u64::from(read_u32_be(&blk, toff.saturating_add(8)).unwrap_or(0))
                        } else {
                            0
                        };
                        (lo | (hi << 32), fl)
                    };

                    if let Some(&dpblk) = j_phys_map.get(&data_jblk) {
                        if let Some(jdata) = self.read_block(dpblk) {
                            if !is_all_zero(&jdata) {
                                let cur_fs_blk = if t_blocknr < self.blocks_count {
                                    self.read_block(t_blocknr)
                                } else {
                                    None
                                };
                                let differs_from_main = cur_fs_blk
                                    .as_ref()
                                    .is_none_or(|cur_blk| cur_blk.as_slice() != jdata.as_slice());
                                let sens_match = find_sensitive_journal_token(&jdata);
                                let dirty_divergent = journal_is_dirty
                                    && differs_from_main
                                    && cur_fs_blk
                                        .as_ref()
                                        .is_some_and(|cur_blk| !is_all_zero(cur_blk));

                                if (differs_from_main && sens_match.is_some()) || dirty_divergent {
                                    let sha = sha256_hex(&jdata);
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("journal_tx_seq".to_string(), Value::from(h_seq));
                                    ev.insert("journal_block".to_string(), Value::from(data_jblk));
                                    ev.insert("target_fs_block".to_string(), Value::from(t_blocknr));
                                    ev.insert(
                                        "dirty_journal_divergent".to_string(),
                                        Value::from(dirty_divergent),
                                    );
                                    ev.insert(
                                        "matched_token".to_string(),
                                        sens_match.map_or(Value::Null, Value::from),
                                    );
                                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                                    ev.insert(
                                        "preview".to_string(),
                                        Value::from(sanitize_text_preview(
                                            strip_leading_zeros(&jdata),
                                            96,
                                        )),
                                    );
                                    let dk = format!("jbd2_res:{}:{h_seq}:{t_blocknr}", self.label);
                                    ctx.add_finding(
                                        "EXT4_JOURNAL_RESIDUAL_ARTIFACT",
                                        Severity::High,
                                        "ext4",
                                        format!(
                                            "Reverted/residual artifact recovered from JBD2 journal tx #{h_seq} (target block {t_blocknr}) on {}",
                                            self.label
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                    ctx.add_carved_payload(
                                        CarvedSource::Ext4JournalResidual,
                                        format!("jbd2_tx{h_seq}_blk{t_blocknr}"),
                                        Some(&self.label),
                                        dpblk
                                            .checked_mul(self.block_size)
                                            .map(|o| self.pslice.base_offset().saturating_add(o)),
                                        None,
                                        sha,
                                        &jdata,
                                    );
                                }
                            }
                        }
                    }

                    tags_seen = tags_seen.saturating_add(1);
                    data_jblk = data_jblk.saturating_add(1);
                    let is_same_uuid = (t_flags & 0x0002) != 0;
                    let is_last_tag = (t_flags & 0x0008) != 0;
                    toff = toff
                        .saturating_add(tag_base_size)
                        .saturating_add(if is_same_uuid { 0 } else { 16 });
                    if is_last_tag {
                        break;
                    }
                }
                cur = data_jblk;
                continue;
            }
            cur = cur.saturating_add(1);
        }
    }

    fn read_symlink_target(&self, ctx: &mut ScanContext, inode: &Ext4Inode, full_path: &str) -> Vec<u8> {
        if inode.blocks_512 == 0 && inode.size <= 60 {
            let sz = usize::try_from(inode.size).unwrap_or(0).min(60);
            inode.i_block.get(..sz).unwrap_or_default().to_vec()
        } else {
            let (exts, _) = self.get_extents_or_blocks(ctx, inode, full_path);
            self.read_inode_data(inode, &exts, 4096)
        }
    }

    fn inspect_symlink(&self, ctx: &mut ScanContext, inode: &Ext4Inode, full_path: &str) {
        let raw_target = self.read_symlink_target(ctx, inode, full_path);
        let safe_target = sanitize_bytes_name(&raw_target).text;
        const SENSITIVE_PATHS: &[&str] = &[
            "/boot/grub/grub.cfg",
            "/boot/grub/grubenv",
            "/etc/crypttab",
            "/etc/fstab",
            "/etc/sudoers",
            "/etc/ld.so.preload",
        ];
        let low = full_path.to_ascii_lowercase();
        if SENSITIVE_PATHS.contains(&low.as_str())
            && (safe_target.starts_with("/proc/")
                || safe_target.matches("../").count() >= 3
                || safe_target.starts_with("/etc/passwd"))
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("path".to_string(), Value::from(full_path));
            ev.insert("symlink_target".to_string(), Value::from(safe_target.clone()));
            ctx.add_finding(
                "OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                Severity::High,
                "boot_chain",
                format!("Sensitive config {full_path} replaced with escaping symlink -> {safe_target}"),
                ev,
                &[],
                None,
            );
        }
    }

    /// Execute the full cycle-proof Ext4 forensic audit.
    pub fn scan(&mut self, ctx: &mut ScanContext) {
        if !self.load_superblock(ctx) {
            return;
        }

        // 1. JBD2 Journal Dirty & Residual Artifact Check
        self.inspect_jbd2_journal(ctx);

        // 2. Iterative Directory Tree Walk starting at root inode #2
        let ino_universe = u64::from(self.inodes_count).saturating_add(1);
        let mut reachable_inodes = VisitedBitSet::with_capacity_bits(ino_universe);
        reachable_inodes.insert(2);
        let mut visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        let mut queued_or_visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        queued_or_visited_dirs.insert(2);
        let mut scanned_file_inodes = VisitedBitSet::with_capacity_bits(ino_universe);

        let mut queue: VecDeque<(u32, String, usize, u32)> = VecDeque::new();
        queue.push_back((2, String::new(), 0, 2));
        let mut total_entries = 0usize;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        while let Some((dir_ino, dir_path, depth, parent_ino)) = queue.pop_front() {
            let dir_display = if dir_path.is_empty() { "/" } else { &dir_path };
            if visited_dirs.contains(u64::from(dir_ino)) {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                ev.insert("path".to_string(), Value::from(dir_display));
                let dk = format!("ext4_dir_cycle:{}:{dir_ino}", self.label);
                ctx.add_gap(
                    "RESILIENCE_EXT4_DIR_CYCLE",
                    format!("Circular ext4 directory reference to inode #{dir_ino} at {dir_display}"),
                    ev,
                    &[],
                    Some(&dk),
                );
                continue;
            }
            if depth > MAX_DIR_DEPTH {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert(
                    "path".to_string(),
                    Value::from(dir_path.chars().take(256).collect::<String>()),
                );
                ev.insert("depth".to_string(), Value::from(depth as u64));
                ev.insert("inode".to_string(), Value::from(dir_ino));
                ctx.add_gap(
                    "RESILIENCE_DIR_DEPTH_EXCEEDED",
                    format!("Ext4 directory recursion depth > {MAX_DIR_DEPTH} at {dir_display}"),
                    ev,
                    &[],
                    None,
                );
                continue;
            }
            visited_dirs.insert(u64::from(dir_ino));

            let Some(dir_inode) = self.read_inode(Some(ctx), dir_ino) else {
                continue;
            };
            if dir_inode.file_type != 0x4000 {
                continue;
            }
            ctx.stats.dirs_inspected = ctx.stats.dirs_inspected.saturating_add(1);
            self.inspect_xattrs(ctx, &dir_inode, dir_display);

            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let (dir_exts, _) = self.get_extents_or_blocks(ctx, &dir_inode, dir_display);
            let mut dir_file_records: Vec<MacbRecord> = Vec::new();

            for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };

                    // Skip HTree internal index blocks (fake dirent inode=0, rec_len=block_size)
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }

                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);

                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                            ev.insert("block".to_string(), Value::from(cur_pblk));
                            ev.insert("offset".to_string(), Value::from(off as u64));
                            ctx.add_gap(
                                "MALFORMED_EXT4_DIRENT",
                                format!("Malformed ext4 directory entry rec_len={e_rlen} in {dir_display}"),
                                ev,
                                &[],
                                None,
                            );
                            break;
                        }

                        // Ext4 metadata checksum tail entry (ftype=0xDE)
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }

                        let is_htree_root_dotdot = is_htree && cur_lblk == 0 && off == 12;

                        if e_ino == 0 {
                            // Unused/placeholder directory entry (including 2nd-level dir blocks; BYP-03)
                            if !is_htree_root_dotdot && e_rlen >= 20 {
                                self.inspect_dirent_slack(
                                    ctx,
                                    &blk_data,
                                    dir_ino,
                                    dir_display,
                                    cur_pblk,
                                    off,
                                    8,
                                    e_rlen,
                                );
                            }
                        } else if e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            let actual_min_len =
                                (8usize.saturating_add(e_nlen).saturating_add(3) / 4).saturating_mul(4);

                            if !is_htree_root_dotdot && e_rlen > actual_min_len {
                                self.inspect_dirent_slack(
                                    ctx,
                                    &blk_data,
                                    dir_ino,
                                    dir_display,
                                    cur_pblk,
                                    off,
                                    actual_min_len,
                                    e_rlen,
                                );
                            }

                            if raw_name == b"." {
                                if e_ino != dir_ino {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                    ev.insert("dot_inode".to_string(), Value::from(e_ino));
                                    ev.insert("path".to_string(), Value::from(dir_display));
                                    let dk = format!("ext4_dir_cycle_dot:{}:{dir_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_EXT4_DIR_CYCLE",
                                        format!(
                                            "Corrupt '.' entry in {dir_display} (inode #{e_ino} != #{dir_ino})"
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                }
                            } else if raw_name == b".." {
                                if dir_ino != 2 && (e_ino == dir_ino || e_ino != parent_ino) {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                    ev.insert("dotdot_inode".to_string(), Value::from(e_ino));
                                    ev.insert("expected_parent".to_string(), Value::from(parent_ino));
                                    ev.insert("path".to_string(), Value::from(dir_display));
                                    let dk = format!("ext4_dir_cycle_dotdot:{}:{dir_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_EXT4_DIR_CYCLE",
                                        format!(
                                            "Circular/corrupt '..' entry in {dir_display} (points to #{e_ino}, expected #{parent_ino})"
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                }
                            } else {
                                total_entries = total_entries.saturating_add(1);
                                if total_entries > MAX_ENTRIES_PER_VOL {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ctx.add_gap(
                                        "RESILIENCE_ENTRY_CAP_EXCEEDED",
                                        format!("Ext4 entry cap ({MAX_ENTRIES_PER_VOL}) reached on {}", self.label),
                                        ev,
                                        &[],
                                        None,
                                    );
                                    return;
                                }

                                let safe_name = ctx.check_name_hygiene(
                                    raw_name,
                                    &format!("{}:{dir_display}", self.label),
                                );
                                let full_path = if dir_path.is_empty() {
                                    format!("/{safe_name}")
                                } else {
                                    format!("{dir_path}/{safe_name}")
                                };
                                reachable_inodes.insert(u64::from(e_ino));

                                if full_path.len() > MAX_PATH_LENGTH {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert(
                                        "path_prefix".to_string(),
                                        Value::from(full_path.chars().take(256).collect::<String>()),
                                    );
                                    ev.insert("length".to_string(), Value::from(full_path.len() as u64));
                                    let dk = format!("ext4_pathlen:{}:{e_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_PATH_LENGTH_EXCEEDED",
                                        format!("Ext4 path length ({}) > {MAX_PATH_LENGTH}", full_path.len()),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                    off = off.saturating_add(e_rlen);
                                    continue;
                                }

                                if let Some(child_inode) = self.read_inode(Some(ctx), e_ino) {
                                    match child_inode.file_type {
                                        0x4000 => {
                                            if e_ino == dir_ino
                                                || visited_dirs.contains(u64::from(e_ino))
                                                || queued_or_visited_dirs.contains(u64::from(e_ino))
                                            {
                                                let mut ev = Map::new();
                                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                                ev.insert("path".to_string(), Value::from(full_path.clone()));
                                                ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                                ev.insert("target_inode".to_string(), Value::from(e_ino));
                                                let dk = format!(
                                                    "ext4_dir_cycle:{}:{dir_ino}:{e_ino}",
                                                    self.label
                                                );
                                                ctx.add_gap(
                                                    "RESILIENCE_EXT4_DIR_CYCLE",
                                                    format!(
                                                        "Circular ext4 directory link {full_path} -> inode #{e_ino} (parent #{dir_ino})"
                                                    ),
                                                    ev,
                                                    &[],
                                                    Some(&dk),
                                                );
                                            } else {
                                                queued_or_visited_dirs.insert(u64::from(e_ino));
                                                queue.push_back((
                                                    e_ino,
                                                    full_path,
                                                    depth.saturating_add(1),
                                                    dir_ino,
                                                ));
                                            }
                                        }
                                        0xA000 => {
                                            self.inspect_symlink(ctx, &child_inode, &full_path);
                                        }
                                        0x8000 => {
                                            dir_file_records.push(MacbRecord {
                                                ino: e_ino,
                                                path: full_path.clone(),
                                                atime_s: child_inode.atime_s,
                                                atime_ns: child_inode.atime_ns,
                                                mtime_s: child_inode.mtime_s,
                                                mtime_ns: child_inode.mtime_ns,
                                                ctime_s: child_inode.ctime_s,
                                                ctime_ns: child_inode.ctime_ns,
                                                crtime_s: child_inode.crtime_s,
                                                crtime_ns: child_inode.crtime_ns,
                                                has_crtime: child_inode.has_crtime,
                                                has_extra_ts: child_inode.has_extra_ts,
                                            });
                                            if scanned_file_inodes.insert(u64::from(e_ino)) {
                                                ctx.stats.files_inspected =
                                                    ctx.stats.files_inspected.saturating_add(1);
                                                self.inspect_xattrs(ctx, &child_inode, &full_path);
                                                let (f_exts, _) = self.get_extents_or_blocks(
                                                    ctx,
                                                    &child_inode,
                                                    &full_path,
                                                );
                                                self.inspect_file_tail_slack(
                                                    ctx,
                                                    &child_inode,
                                                    &f_exts,
                                                    &full_path,
                                                );

                                                let low_p = full_path.to_ascii_lowercase();
                                                if low_p.ends_with(".efi")
                                                    || low_p.ends_with("/grub.cfg")
                                                    || low_p.ends_with("/grubenv")
                                                    || low_p.ends_with("/loader/loader.conf")
                                                    || (low_p.contains("/loader/entries/")
                                                        && low_p.ends_with(".conf"))
                                                {
                                                    let fdata = self.read_inode_data(
                                                        &child_inode,
                                                        &f_exts,
                                                        MAX_FILE_READ_BYTES,
                                                    );
                                                    if !fdata.is_empty() {
                                                        dispatch_boot_artifact(ctx, &full_path, &fdata);
                                                    }
                                                } else if low_p == "/etc/ld.so.preload"
                                                    && child_inode.size > 0
                                                {
                                                    let fdata =
                                                        self.read_inode_data(&child_inode, &f_exts, 65_536);
                                                    if fdata.iter().any(|b| !b.is_ascii_whitespace()) {
                                                        let mut ev = Map::new();
                                                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                                        ev.insert("inode".to_string(), Value::from(e_ino));
                                                        ev.insert(
                                                            "content".to_string(),
                                                            Value::from(sanitize_text_preview(&fdata, 256)),
                                                        );
                                                        ctx.add_finding(
                                                            "PERSISTENCE_LD_SO_PRELOAD",
                                                            Severity::Critical,
                                                            "ext4",
                                                            format!("Non-empty /etc/ld.so.preload detected on {}", self.label),
                                                            ev,
                                                            &[],
                                                            None,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }

            analyze_directory_macb_and_inodes(
                ctx,
                &self.label,
                self.mkfs_time,
                dir_display,
                &dir_file_records,
            );
        }

        // 3. Inspect s_last_orphan Active Orphan Chain (D4-01A)
        let mut reported_orphans: HashSet<u32> = HashSet::new();
        if self.last_orphan != 0 {
            let mut cur_orphan = self.last_orphan;
            let mut orphan_steps = 0usize;
            while cur_orphan >= 1
                && cur_orphan <= self.inodes_count
                && reported_orphans.insert(cur_orphan)
                && orphan_steps < 4096
            {
                orphan_steps = orphan_steps.saturating_add(1);
                let Some(oinode) = self.read_inode(Some(ctx), cur_orphan) else {
                    break;
                };
                let (oexts, _) =
                    self.get_extents_or_blocks(ctx, &oinode, &format!("<orphan:#{cur_orphan}>"));
                let odata = self.read_inode_data(&oinode, &oexts, 1024 * 1024);
                let sha = if odata.is_empty() {
                    None
                } else {
                    Some(sha256_hex(&odata))
                };

                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(cur_orphan));
                ev.insert("i_size".to_string(), Value::from(oinode.size));
                ev.insert("i_blocks".to_string(), Value::from(oinode.blocks_512));
                ev.insert("i_links_count".to_string(), Value::from(oinode.links_count));
                ev.insert(
                    "physical_blocks".to_string(),
                    Value::Array(oexts.iter().take(16).map(|e| Value::from(e.1)).collect()),
                );
                ev.insert(
                    "has_elf_magic".to_string(),
                    Value::from(odata.starts_with(b"\x7fELF")),
                );
                ev.insert("sha256".to_string(), sha.clone().map_or(Value::Null, Value::from));
                ev.insert(
                    "preview".to_string(),
                    Value::from(if odata.is_empty() {
                        String::new()
                    } else {
                        sanitize_text_preview(&odata, 96)
                    }),
                );
                ctx.add_finding(
                    "EXT4_ORPHAN_INODE_ACTIVE",
                    Severity::High,
                    "ext4",
                    format!(
                        "Active orphan inode #{cur_orphan} in s_last_orphan list (size={}B) on {}",
                        oinode.size, self.label
                    ),
                    ev,
                    &["EXT4_ORPHAN_OR_DETACHED_INODE"],
                    None,
                );
                if let Some(sha_str) = sha {
                    let first_off = oexts.first().and_then(|e| {
                        e.1.checked_mul(self.block_size)
                            .map(|o| self.pslice.base_offset().saturating_add(o))
                    });
                    ctx.add_carved_payload(
                        CarvedSource::Ext4OrphanInode,
                        format!("ext4_orphan_ino_{cur_orphan}"),
                        Some(&self.label),
                        first_off,
                        Some(cur_orphan),
                        sha_str,
                        &odata,
                    );
                }

                let nxt_orphan = oinode.dtime_raw;
                if nxt_orphan == 0 || nxt_orphan > self.inodes_count {
                    break;
                }
                cur_orphan = nxt_orphan;
            }
        }

        // 4. Inode Bitmap vs Reachable Tree Reconciliation (normal >= 11 AND reserved 1..10 e.g. #5)
        let has_journal_feat = (self.feature_compat & 0x0004) != 0;
        let has_resize_feat = (self.feature_compat & 0x0010) != 0;
        let j_ino_skip: Option<u32> = if has_journal_feat {
            Some(if self.journal_inum >= 1 {
                self.journal_inum
            } else {
                8
            })
        } else {
            None
        };

        let num_groups = self.groups.len();
        for g_idx in 0..num_groups {
            let bmap = if let Some(cached) = self.inode_bitmaps.get(&g_idx) {
                cached.clone()
            } else {
                let bmp_blk = self.groups.get(g_idx).map_or(0, |g| g.inode_bitmap);
                let loaded = self.read_block(bmp_blk).unwrap_or_default();
                self.inode_bitmaps.insert(g_idx, loaded.clone());
                loaded
            };
            if bmap.is_empty() {
                continue;
            }

            let max_bits = usize::try_from(self.inodes_per_group)
                .unwrap_or(0)
                .min(bmap.len().saturating_mul(8));
            let byte_limit = max_bits.saturating_add(7) / 8;

            for byte_i in 0..byte_limit {
                let val = read_u8(&bmap, byte_i).unwrap_or(0);
                if val == 0 {
                    continue;
                }
                for bit in 0..8usize {
                    if (val & (1u8 << bit)) == 0 {
                        continue;
                    }
                    let local_idx = byte_i.saturating_mul(8).saturating_add(bit);
                    if local_idx >= max_bits {
                        break;
                    }
                    let Some(ino_u64) = (g_idx as u64)
                        .checked_mul(u64::from(self.inodes_per_group))
                        .and_then(|v| v.checked_add(local_idx as u64))
                        .and_then(|v| v.checked_add(1))
                    else {
                        continue;
                    };
                    let Ok(ino) = u32::try_from(ino_u64) else {
                        continue;
                    };
                    if ino < 1 || ino > self.inodes_count {
                        continue;
                    }
                    if reachable_inodes.contains(u64::from(ino)) || reported_orphans.contains(&ino) {
                        continue;
                    }
                    if j_ino_skip == Some(ino) {
                        continue;
                    }

                    let Some(dinode) = self.read_inode(Some(ctx), ino) else {
                        continue;
                    };
                    if dinode.mode == 0 {
                        continue;
                    }
                    // Exempt legitimate ext4 online resize_inode (#7) using legacy indirect blocks
                    if ino == 7 && has_resize_feat && (dinode.flags & 0x0008_0000) == 0 {
                        continue;
                    }

                    let is_reserved = ino < self.first_ino.max(11);
                    if dinode.size > 0
                        || dinode.blocks_512 > 0
                        || (!is_reserved && dinode.links_count == 0)
                    {
                        let (dexts, _) = self.get_extents_or_blocks(
                            ctx,
                            &dinode,
                            &format!("<detached:#{ino}>"),
                        );
                        let ddata = self.read_inode_data(&dinode, &dexts, 1024 * 1024);
                        let sha = if ddata.is_empty() {
                            None
                        } else {
                            Some(sha256_hex(&ddata))
                        };
                        let is_exec_magic =
                            ddata.starts_with(b"\x7fELF") || ddata.starts_with(b"#!");
                        let severity = if is_exec_magic || is_reserved {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        let mut aliases: Vec<&str> = vec!["EXT4_ORPHAN_OR_DETACHED_INODE"];
                        if is_exec_magic {
                            aliases.push("CV_ORPHAN_INODE_EXEC");
                        }

                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("inode".to_string(), Value::from(ino));
                        ev.insert("reserved_inode".to_string(), Value::from(is_reserved));
                        ev.insert("i_size".to_string(), Value::from(dinode.size));
                        ev.insert("i_blocks".to_string(), Value::from(dinode.blocks_512));
                        ev.insert("i_links_count".to_string(), Value::from(dinode.links_count));
                        ev.insert("i_mode".to_string(), Value::from(format!("0o{:06o}", dinode.mode)));
                        ev.insert(
                            "physical_blocks".to_string(),
                            Value::Array(dexts.iter().take(16).map(|e| Value::from(e.1)).collect()),
                        );
                        ev.insert(
                            "has_elf_magic".to_string(),
                            Value::from(ddata.starts_with(b"\x7fELF")),
                        );
                        ev.insert("sha256".to_string(), sha.clone().map_or(Value::Null, Value::from));
                        ev.insert(
                            "preview".to_string(),
                            Value::from(if ddata.is_empty() {
                                String::new()
                            } else {
                                sanitize_text_preview(&ddata, 96)
                            }),
                        );
                        let res_tag = if is_reserved { "reserved " } else { "" };
                        ctx.add_finding(
                            "EXT4_UNREACHABLE_ALLOCATED_INODE",
                            severity,
                            "ext4",
                            format!(
                                "Detached/unreachable allocated {res_tag}inode #{ino} (size={}B, links={}) on {}",
                                dinode.size, dinode.links_count, self.label
                            ),
                            ev,
                            &aliases,
                            None,
                        );
                        if let Some(sha_str) = sha {
                            let first_off = dexts.first().and_then(|e| {
                                e.1.checked_mul(self.block_size)
                                    .map(|o| self.pslice.base_offset().saturating_add(o))
                            });
                            ctx.add_carved_payload(
                                CarvedSource::Ext4DetachedInode,
                                format!("ext4_detached_ino_{ino}"),
                                Some(&self.label),
                                first_off,
                                Some(ino),
                                sha_str,
                                &ddata,
                            );
                        }
                    }
                }
            }
        }
    }

    /// Build a complete zero-mount in-memory snapshot of all files, metadata, SHA-256 digests,
    /// and xattrs in this Ext4 partition (for Phase 3B `hearthboot-guardian`).
    pub fn build_snapshot(&mut self, hash_max_bytes: usize) -> Option<Ext4Snapshot> {
        let mut ctx = ScanContext::new(&self.label, self.pslice.size());
        if !self.load_superblock(&mut ctx) {
            return None;
        }

        let ino_universe = u64::from(self.inodes_count).saturating_add(1);
        let mut visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        let mut queued_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        queued_dirs.insert(2);
        let mut queue: VecDeque<(u32, String, usize)> = VecDeque::new();
        queue.push_back((2, String::new(), 0));
        let mut files: Vec<Ext4FileEntry> = Vec::new();
        let mut sha_cache: HashMap<u32, Option<String>> = HashMap::new();
        let mut total_entries = 0usize;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
            if depth > MAX_DIR_DEPTH || !visited_dirs.insert(u64::from(dir_ino)) {
                continue;
            }
            let Some(dir_inode) = self.read_inode(None, dir_ino) else {
                continue;
            };
            if dir_inode.file_type != 0x4000 {
                continue;
            }
            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let dir_display = if dir_path.is_empty() { "/" } else { &dir_path };
            let (dir_exts, _) = self.get_extents_or_blocks(&mut ctx, &dir_inode, dir_display);

            for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }

                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);
                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            break;
                        }
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }
                        if e_ino != 0 && e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            if raw_name != b"." && raw_name != b".." {
                                total_entries = total_entries.saturating_add(1);
                                if total_entries > MAX_ENTRIES_PER_VOL {
                                    break;
                                }
                                let safe_name = sanitize_bytes_name(raw_name).text;
                                let full_path = if dir_path.is_empty() {
                                    format!("/{safe_name}")
                                } else {
                                    format!("{dir_path}/{safe_name}")
                                };
                                if full_path.len() <= MAX_PATH_LENGTH {
                                    if let Some(child_inode) = self.read_inode(None, e_ino) {
                                        let xattrs = self.extract_xattrs(None, &child_inode);
                                        let mut sha256_opt = None;
                                        let mut symlink_target = None;

                                        if child_inode.file_type == 0x4000 {
                                            if queued_dirs.insert(u64::from(e_ino)) {
                                                queue.push_back((
                                                    e_ino,
                                                    full_path.clone(),
                                                    depth.saturating_add(1),
                                                ));
                                            }
                                        } else if child_inode.file_type == 0x8000 {
                                            sha256_opt = if let Some(cached) = sha_cache.get(&e_ino) {
                                                cached.clone()
                                            } else {
                                                let digest = if child_inode.size <= (hash_max_bytes as u64)
                                                {
                                                    let (exts, _) = self.get_extents_or_blocks(
                                                        &mut ctx,
                                                        &child_inode,
                                                        &full_path,
                                                    );
                                                    let bytes = self.read_inode_data(
                                                        &child_inode,
                                                        &exts,
                                                        hash_max_bytes,
                                                    );
                                                    Some(sha256_hex(&bytes))
                                                } else {
                                                    None
                                                };
                                                sha_cache.insert(e_ino, digest.clone());
                                                digest
                                            };
                                        } else if child_inode.file_type == 0xA000 {
                                            let raw_t =
                                                self.read_symlink_target(&mut ctx, &child_inode, &full_path);
                                            symlink_target = Some(sanitize_bytes_name(&raw_t).text);
                                        }

                                        files.push(Ext4FileEntry {
                                            path: full_path,
                                            inode: e_ino,
                                            size: child_inode.size,
                                            mode: child_inode.mode,
                                            uid: child_inode.uid,
                                            gid: child_inode.gid,
                                            ctime_s: child_inode.ctime_s,
                                            ctime_ns: child_inode.ctime_ns,
                                            mtime_s: child_inode.mtime_s,
                                            mtime_ns: child_inode.mtime_ns,
                                            crtime_s: child_inode.crtime_s,
                                            crtime_ns: child_inode.crtime_ns,
                                            sha256: sha256_opt,
                                            xattrs,
                                            symlink_target,
                                        });
                                    }
                                }
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }
        }

        Some(Ext4Snapshot {
            partition_label: self.label.clone(),
            partition_offset: self.pslice.base_offset(),
            partition_size: self.pslice.size(),
            uuid: self.uuid.clone(),
            block_size: self.block_size,
            mkfs_time: self.mkfs_time,
            files,
            gaps: ctx.gaps,
        })
    }

    /// Resolve an absolute path inside this ext4 partition (without following symlinks) and
    /// return up to `max_bytes` of its file content directly in memory.
    pub fn read_path_bytes(&mut self, target_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let mut ctx = ScanContext::new(&self.label, self.pslice.size());
        if !self.valid && !self.load_superblock(&mut ctx) {
            return None;
        }
        let components: Vec<&str> = target_path
            .trim()
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        if components.is_empty() {
            return None;
        }

        let mut cur_ino = 2u32;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        for (depth, &comp) in components.iter().enumerate() {
            if depth > MAX_DIR_DEPTH {
                return None;
            }
            let dir_inode = self.read_inode(None, cur_ino)?;
            if dir_inode.file_type != 0x4000 {
                return None;
            }
            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let (dir_exts, _) = self.get_extents_or_blocks(&mut ctx, &dir_inode, target_path);

            let mut found_ino: Option<u32> = None;
            'search: for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }
                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);
                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            break;
                        }
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }
                        if e_ino != 0 && e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            if raw_name == comp.as_bytes() {
                                found_ino = Some(e_ino);
                                break 'search;
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }
            cur_ino = found_ino?;
        }

        let target_inode = self.read_inode(None, cur_ino)?;
        if target_inode.file_type != 0x8000 {
            return None;
        }
        let (exts, _) = self.get_extents_or_blocks(&mut ctx, &target_inode, target_path);
        Some(self.read_inode_data(&target_inode, &exts, max_bytes))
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

// SPDX-License-Identifier: GPL-2.0-only
//! Zero-unsafe, zero-mount XFS v4/v5 read-only forensic filesystem parser.
//!
//! Implements:
//! - Big-endian XFS v4/v5 superblock decoding + v5 Castagnoli CRC-32C (`sb_crc` at `0xE0`).
//! - AGF (`"XAGF"`) and AGI (`"XAGI"`) header validation + `agi_unlinked[64]` orphan-inode
//!   forensic detection (`XFS_ORPHAN_UNLINKED_INODE`).
//! - v1/v2/v3 inode decoder (v3 CRC-32C at `0x64`, `di_ino` verification, nanosecond MACB +
//!   v3 `di_crtime` fed into [`analyze_directory_macb_and_inodes`]).
//! - Shortform (`di_format == 1`) & block (`di_format == 2`, `XD2B`/`XDB3`/`XD2D`/`XDD3`)
//!   directory decoding.
//! - BMBT 128-bit packed extents (`di_format == 2`) & cycle-proof (`VisitedBitSet`,
//!   depth `<= 8`) B+tree walker (`di_format == 3`, `BMAP`/`BMA3`).
//! - Shortform & leaf extended attributes (`xattr`) inspection and [`XfsVolume::read_path_bytes`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::bootcfg::dispatch_boot_artifact;
use crate::macb::{analyze_directory_macb_and_inodes, MacbRecord};
use crate::reader::{
    crc32c_with_zeroed_field, read_i32_be, read_u16_be, read_u32_be, read_u32_le, read_u64_be,
    read_u8, PartitionSlice, VisitedBitSet,
};
use crate::types::{
    format_uuid, sanitize_bytes_name, sanitize_str, ScanContext, Severity, MAX_DIR_DEPTH,
    MAX_ENTRIES_PER_VOL, MAX_FILE_READ_BYTES,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const XFS_SB_MAGIC: &[u8; 4] = b"XFSB";
const XFS_AGF_MAGIC: &[u8; 4] = b"XAGF";
const XFS_AGI_MAGIC: &[u8; 4] = b"XAGI";
const XFS_DINODE_MAGIC: &[u8; 2] = b"IN";

const XFS_SB_CRC_OFF: usize = 0xE0;
const XFS_AGF_CRC_OFF: usize = 0xD8;
const XFS_AGI_CRC_OFF: usize = 0x138;
const XFS_DINODE_CRC_OFF: usize = 0x64;
const XFS_AGI_UNLINKED_OFF: usize = 0x28;
const XFS_AGI_UNLINKED_BUCKETS: usize = 64;
const XFS_NULLAGINO: u32 = 0xFFFF_FFFF;

const XFS_DINODE_FMT_LOCAL: u8 = 1;
const XFS_DINODE_FMT_EXTENTS: u8 = 2;
const XFS_DINODE_FMT_BTREE: u8 = 3;

const XFS_SB_VERSION2_FTYPE: u32 = 0x0000_0200;
const XFS_DIFLAG2_BIGTIME: u64 = 1 << 3;
const XFS_BIGTIME_EPOCH_OFFSET: i64 = -(1i64 << 31);
const XFS_DINODE_FLAGS2_OFF: usize = 0x78;

const XFS_ATTR_LEAF_MAGIC: u16 = 0xFBEE;
const XFS_ATTR3_LEAF_MAGIC: u16 = 0x3BEE;
const XFS_ATTR_LOCAL: u8 = 0x01;
const XFS_ATTR_ROOT: u8 = 0x02;
const XFS_ATTR_SECURE: u8 = 0x04;

const XFS_MAX_BMBT_DEPTH: u16 = 8;
const XFS_MAX_BMBT_NODES: usize = 8_192;
const XFS_MAX_AG_SCAN: u32 = 256;

/// Parsed XFS superblock metadata.
#[derive(Debug, Clone)]
pub struct XfsSuperblock {
    pub blocksize: u32,
    pub dblocks: u64,
    pub uuid: String,
    pub rootino: u64,
    pub agblocks: u32,
    pub agcount: u32,
    pub version: u8,
    pub sectsize: u16,
    pub inodesize: u16,
    pub inopblock: u16,
    pub label: String,
    pub blocklog: u8,
    pub inopblog: u8,
    pub agblklog: u8,
    pub has_ftype: bool,
    pub crc_valid: bool,
}

#[derive(Debug, Clone)]
struct XfsExtent {
    startoff: u64,
    startblock: u64,
    blockcount: u64,
    unwritten: bool,
}

#[derive(Debug, Clone)]
struct XfsInode {
    ino: u64,
    mode: u16,
    version: u8,
    format: u8,
    aformat: u8,
    size: u64,
    nextents: u32,
    forkoff_bytes: usize,
    core_size: usize,
    atime_s: i64,
    atime_ns: u32,
    mtime_s: i64,
    mtime_ns: u32,
    ctime_s: i64,
    ctime_ns: u32,
    crtime_s: i64,
    crtime_ns: u32,
    has_crtime: bool,
    crc_valid: bool,
    ino_match: bool,
    raw: Vec<u8>,
}

#[derive(Debug, Clone)]
struct XfsDirEntry {
    ino: u64,
    raw_name: Vec<u8>,
}

#[derive(Debug, Clone)]
struct XfsXattr {
    name: String,
    value: Vec<u8>,
}

fn unpack_bmbt_extent(buf: &[u8], off: usize) -> Option<XfsExtent> {
    let l0 = read_u64_be(buf, off)?;
    let l1 = read_u64_be(buf, off.checked_add(8)?)?;
    let unwritten = (l0 >> 63) != 0;
    let startoff = (l0 >> 9) & ((1u64 << 54) - 1);
    let startblock = ((l0 & 0x1FF) << 43) | (l1 >> 21);
    let blockcount = l1 & 0x1F_FFFF;
    Some(XfsExtent {
        startoff,
        startblock,
        blockcount,
        unwritten,
    })
}

fn decode_xfs_timestamp(buf: &[u8], off: usize, bigtime: bool) -> (i64, u32) {
    if bigtime {
        let raw_ns = read_u64_be(buf, off).unwrap_or(0);
        let sec_u64 = raw_ns / 1_000_000_000;
        let nsec = u32::try_from(raw_ns % 1_000_000_000).unwrap_or(0);
        let sec = i64::try_from(sec_u64)
            .unwrap_or(i64::MAX)
            .saturating_add(XFS_BIGTIME_EPOCH_OFFSET);
        return (sec, nsec);
    }
    let sec = i64::from(read_i32_be(buf, off).unwrap_or(0));
    let nsec = read_u32_be(buf, off.saturating_add(4)).unwrap_or(0) % 1_000_000_000;
    (sec, nsec)
}

fn parse_superblock(pslice: &PartitionSlice<'_>) -> Option<XfsSuperblock> {
    let head = pslice.pread(0, 512);
    if head.len() < 256 || head.get(0..4) != Some(XFS_SB_MAGIC.as_slice()) {
        return None;
    }
    let blocksize = read_u32_be(&head, 0x04)?;
    let dblocks = read_u64_be(&head, 0x08)?;
    let uuid = format_uuid(head.get(0x20..0x30).unwrap_or_default());
    let rootino = read_u64_be(&head, 0x38)?;
    let agblocks = read_u32_be(&head, 0x54)?;
    let agcount = read_u32_be(&head, 0x58)?;
    let versionnum = read_u16_be(&head, 0x64)?;
    let version = (versionnum & 0x000F) as u8;
    let sectsize = read_u16_be(&head, 0x66)?;
    let inodesize = read_u16_be(&head, 0x68)?;
    let inopblock = read_u16_be(&head, 0x6A)?;
    let fname_raw = head.get(0x6C..0x78).unwrap_or_default();
    let fname_end = fname_raw.iter().position(|&b| b == 0).unwrap_or(fname_raw.len());
    let label = sanitize_str(&String::from_utf8_lossy(
        fname_raw.get(..fname_end).unwrap_or_default(),
    ));
    let blocklog = read_u8(&head, 0x78)?;
    let inopblog = read_u8(&head, 0x7B)?;
    let agblklog = read_u8(&head, 0x7C)?;
    let features2 = read_u32_be(&head, 0xC8).unwrap_or(0);

    if !(512..=65536).contains(&blocksize)
        || !blocksize.is_power_of_two()
        || !(512..=32768).contains(&sectsize)
        || !sectsize.is_power_of_two()
        || !(256..=2048).contains(&inodesize)
        || !inodesize.is_power_of_two()
        || agblocks == 0
        || agcount == 0
        || agblklog > 32
        || inopblog > 16
    {
        return None;
    }

    let crc_valid = if version >= 5 {
        let sb_full = pslice.pread(0, usize::from(sectsize));
        if sb_full.len() == usize::from(sectsize) && sb_full.len() >= XFS_SB_CRC_OFF + 4 {
            let stored = read_u32_le(&sb_full, XFS_SB_CRC_OFF).unwrap_or(0);
            let computed = crc32c_with_zeroed_field(&sb_full, XFS_SB_CRC_OFF, 4);
            stored == computed
        } else {
            false
        }
    } else {
        true
    };

    let has_ftype = version >= 5 || (features2 & XFS_SB_VERSION2_FTYPE) != 0;

    Some(XfsSuperblock {
        blocksize,
        dblocks,
        uuid,
        rootino,
        agblocks,
        agcount,
        version,
        sectsize,
        inodesize,
        inopblock,
        label,
        blocklog,
        inopblog,
        agblklog,
        has_ftype,
        crc_valid,
    })
}

/// Zero-mount read-only XFS volume parser.
pub struct XfsVolume<'a> {
    pslice: PartitionSlice<'a>,
    label: String,
    pub sb: XfsSuperblock,
    pub btree_cycle_detected: bool,
    pub bmbt_nodes_visited: usize,
}

impl<'a> XfsVolume<'a> {
    /// Open and parse an XFS volume from a partition slice.
    pub fn open(pslice: PartitionSlice<'a>, label: &str) -> Option<Self> {
        let sb = parse_superblock(&pslice)?;
        Some(Self {
            pslice,
            label: label.to_string(),
            sb,
            btree_cycle_detected: false,
            bmbt_nodes_visited: 0,
        })
    }

    fn fsbno_to_byte_offset(&self, fsbno: u64) -> Option<u64> {
        let agno = fsbno >> u32::from(self.sb.agblklog);
        let agbno = fsbno & ((1u64 << u32::from(self.sb.agblklog)).saturating_sub(1));
        if agno >= u64::from(self.sb.agcount) || agbno >= u64::from(self.sb.agblocks) {
            return None;
        }
        let linear_blk = agno
            .checked_mul(u64::from(self.sb.agblocks))?
            .checked_add(agbno)?;
        linear_blk.checked_mul(u64::from(self.sb.blocksize))
    }

    fn ino_to_byte_offset(&self, ino: u64) -> Option<u64> {
        let shift = u32::from(self.sb.agblklog).saturating_add(u32::from(self.sb.inopblog));
        if shift >= 64 {
            return None;
        }
        let agno = ino >> shift;
        let agbno = (ino >> u32::from(self.sb.inopblog))
            & ((1u64 << u32::from(self.sb.agblklog)).saturating_sub(1));
        let ino_in_blk = ino & ((1u64 << u32::from(self.sb.inopblog)).saturating_sub(1));
        if agno >= u64::from(self.sb.agcount) || agbno >= u64::from(self.sb.agblocks) {
            return None;
        }
        let linear_blk = agno
            .checked_mul(u64::from(self.sb.agblocks))?
            .checked_add(agbno)?;
        linear_blk
            .checked_mul(u64::from(self.sb.blocksize))?
            .checked_add(ino_in_blk.checked_mul(u64::from(self.sb.inodesize))?)
    }

    fn read_inode(&self, ino: u64) -> Option<XfsInode> {
        let off = self.ino_to_byte_offset(ino)?;
        let isz = usize::from(self.sb.inodesize);
        let raw = self.pslice.pread(off, isz);
        if raw.len() < 96 || raw.get(0..2) != Some(XFS_DINODE_MAGIC.as_slice()) {
            return None;
        }
        let mode = read_u16_be(&raw, 0x02)?;
        let version = read_u8(&raw, 0x04)?;
        let format = read_u8(&raw, 0x05)?;
        let core_size = if version >= 3 { 176 } else { 96 };
        if raw.len() < core_size {
            return None;
        }
        let di_flags2 = if version >= 3 {
            read_u64_be(&raw, XFS_DINODE_FLAGS2_OFF).unwrap_or(0)
        } else {
            0
        };
        let is_bigtime = version >= 3 && (di_flags2 & XFS_DIFLAG2_BIGTIME) != 0;
        let (atime_s, atime_ns) = decode_xfs_timestamp(&raw, 0x20, is_bigtime);
        let (mtime_s, mtime_ns) = decode_xfs_timestamp(&raw, 0x28, is_bigtime);
        let (ctime_s, ctime_ns) = decode_xfs_timestamp(&raw, 0x30, is_bigtime);
        let size = read_u64_be(&raw, 0x38)?;
        let nextents = read_u32_be(&raw, 0x4C)?;
        let forkoff = usize::from(read_u8(&raw, 0x52)?).saturating_mul(8);
        let aformat = read_u8(&raw, 0x53)?;

        let (crtime_s, crtime_ns, has_crtime, crc_valid, ino_match) = if version >= 3 {
            let (cs, cns) = decode_xfs_timestamp(&raw, 0x90, is_bigtime);
            let stored_crc = read_u32_le(&raw, XFS_DINODE_CRC_OFF).unwrap_or(0);
            let comp_crc = crc32c_with_zeroed_field(&raw, XFS_DINODE_CRC_OFF, 4);
            let di_ino = read_u64_be(&raw, 0x98).unwrap_or(0);
            (cs, cns, true, stored_crc == comp_crc, di_ino == ino)
        } else {
            (0, 0, false, true, true)
        };

        Some(XfsInode {
            ino,
            mode,
            version,
            format,
            aformat,
            size,
            nextents,
            forkoff_bytes: forkoff,
            core_size,
            atime_s,
            atime_ns,
            mtime_s,
            mtime_ns,
            ctime_s,
            ctime_ns,
            crtime_s,
            crtime_ns,
            has_crtime,
            crc_valid,
            ino_match,
            raw,
        })
    }

    fn data_fork<'b>(&self, inode: &'b XfsInode) -> &'b [u8] {
        let end = if inode.forkoff_bytes > 0 {
            inode
                .core_size
                .saturating_add(inode.forkoff_bytes)
                .min(inode.raw.len())
        } else {
            inode.raw.len()
        };
        inode.raw.get(inode.core_size..end).unwrap_or_default()
    }

    fn attr_fork<'b>(&self, inode: &'b XfsInode) -> Option<&'b [u8]> {
        if inode.forkoff_bytes == 0 {
            return None;
        }
        let start = inode.core_size.saturating_add(inode.forkoff_bytes);
        inode.raw.get(start..)
    }

    fn read_bmbt_extents(&mut self, inode: &XfsInode) -> Vec<XfsExtent> {
        let dfork = self.data_fork(inode);
        if inode.format == XFS_DINODE_FMT_EXTENTS {
            let max_fit = dfork.len() / 16;
            let count = usize::try_from(inode.nextents).unwrap_or(0).min(max_fit);
            let mut exts = Vec::with_capacity(count);
            for i in 0..count {
                if let Some(ext) = unpack_bmbt_extent(dfork, i.saturating_mul(16)) {
                    exts.push(ext);
                }
            }
            return exts;
        }
        if inode.format != XFS_DINODE_FMT_BTREE || dfork.len() < 4 {
            return Vec::new();
        }

        let root_level = read_u16_be(dfork, 0).unwrap_or(0);
        let root_numrecs = usize::from(read_u16_be(dfork, 2).unwrap_or(0));
        if root_level == 0 || root_level > XFS_MAX_BMBT_DEPTH {
            return Vec::new();
        }
        let max_root_recs = dfork.len().saturating_sub(4) / 16;
        let ptr_base = 4usize.saturating_add(max_root_recs.saturating_mul(8));
        let mut stack: Vec<(u64, u16)> = Vec::new();
        let mut visited = VisitedBitSet::with_capacity_bits(0);
        for i in (0..root_numrecs.min(max_root_recs)).rev() {
            if let Some(ptr) = read_u64_be(dfork, ptr_base.saturating_add(i.saturating_mul(8))) {
                stack.push((ptr, 1));
            }
        }

        let mut exts = Vec::new();
        let bsz = usize::try_from(self.sb.blocksize).unwrap_or(4096);
        while let Some((fsbno, depth)) = stack.pop() {
            if depth > XFS_MAX_BMBT_DEPTH || self.bmbt_nodes_visited >= XFS_MAX_BMBT_NODES {
                break;
            }
            if !visited.insert(fsbno) {
                self.btree_cycle_detected = true;
                continue;
            }
            self.bmbt_nodes_visited = self.bmbt_nodes_visited.saturating_add(1);
            let Some(off) = self.fsbno_to_byte_offset(fsbno) else {
                continue;
            };
            let blk = self.pslice.pread(off, bsz);
            let hdr_len = if blk.get(0..4) == Some(b"BMA3".as_slice()) {
                72usize
            } else if blk.get(0..4) == Some(b"BMAP".as_slice()) {
                24usize
            } else {
                continue;
            };
            if blk.len() < hdr_len {
                continue;
            }
            let level = read_u16_be(&blk, 4).unwrap_or(0);
            let numrecs = usize::from(read_u16_be(&blk, 6).unwrap_or(0));
            if level == 0 {
                let max_recs = blk.len().saturating_sub(hdr_len) / 16;
                for i in 0..numrecs.min(max_recs) {
                    if let Some(ext) = unpack_bmbt_extent(&blk, hdr_len.saturating_add(i.saturating_mul(16))) {
                        exts.push(ext);
                    }
                }
            } else {
                let max_recs = blk.len().saturating_sub(hdr_len) / 16;
                let pbase = hdr_len.saturating_add(max_recs.saturating_mul(8));
                for i in (0..numrecs.min(max_recs)).rev() {
                    if let Some(child) = read_u64_be(&blk, pbase.saturating_add(i.saturating_mul(8))) {
                        if visited.contains(child) {
                            self.btree_cycle_detected = true;
                        } else {
                            stack.push((child, depth.saturating_add(1)));
                        }
                    }
                }
            }
        }
        exts
    }

    fn read_file_data(&mut self, inode: &XfsInode, max_bytes: usize) -> Vec<u8> {
        let target_len = usize::try_from(inode.size).unwrap_or(max_bytes).min(max_bytes);
        if target_len == 0 {
            return Vec::new();
        }
        if inode.format == XFS_DINODE_FMT_LOCAL {
            let dfork = self.data_fork(inode);
            let take = target_len.min(dfork.len());
            return dfork.get(..take).unwrap_or_default().to_vec();
        }
        let exts = self.read_bmbt_extents(inode);
        let bsz = u64::from(self.sb.blocksize);
        let mut out = vec![0u8; target_len];
        for ext in exts {
            if ext.unwritten || ext.blockcount == 0 {
                continue;
            }
            let Some(file_off) = ext.startoff.checked_mul(bsz) else {
                continue;
            };
            let start = usize::try_from(file_off).unwrap_or(usize::MAX);
            if start >= target_len {
                continue;
            }
            let Some(ext_bytes_u64) = ext.blockcount.checked_mul(bsz) else {
                continue;
            };
            let want = usize::try_from(ext_bytes_u64)
                .unwrap_or(target_len)
                .min(target_len.saturating_sub(start));
            let Some(phys_off) = self.fsbno_to_byte_offset(ext.startblock) else {
                continue;
            };
            let raw = self.pslice.pread(phys_off, want);
            let copy_len = raw.len().min(want);
            if let (Some(dst), Some(src)) = (
                out.get_mut(start..start.saturating_add(copy_len)),
                raw.get(..copy_len),
            ) {
                dst.copy_from_slice(src);
            }
        }
        out
    }

    fn parse_shortform_dir(&self, inode: &XfsInode) -> Vec<XfsDirEntry> {
        let dfork = self.data_fork(inode);
        if dfork.len() < 6 {
            return Vec::new();
        }
        let count = read_u8(dfork, 0).unwrap_or(0);
        let i8count = read_u8(dfork, 1).unwrap_or(0);
        if i8count > count {
            return Vec::new();
        }
        let use_64bit = i8count > 0;
        let ino_len = if use_64bit { 8usize } else { 4usize };
        let total = usize::from(count);
        let ftype_len = usize::from(self.sb.has_ftype);

        let mut pos = 2usize.saturating_add(ino_len);
        if pos > dfork.len() {
            return Vec::new();
        }
        let mut entries = Vec::with_capacity(total);
        for _ in 0..total {
            if pos.saturating_add(3) > dfork.len() {
                break;
            }
            let namelen = usize::from(read_u8(dfork, pos).unwrap_or(0));
            pos = pos.saturating_add(3); // namelen(1) + offset(2)
            let name_end = pos.saturating_add(namelen);
            let ino_start = name_end.saturating_add(ftype_len);
            let ino_end = ino_start.saturating_add(ino_len);
            if ino_end > dfork.len() {
                break;
            }
            let raw_name = dfork.get(pos..name_end).unwrap_or_default().to_vec();
            let ino = if ino_len == 8 {
                read_u64_be(dfork, ino_start).unwrap_or(0)
            } else {
                u64::from(read_u32_be(dfork, ino_start).unwrap_or(0))
            };
            if ino != 0 && !raw_name.is_empty() && raw_name != b"." && raw_name != b".." {
                entries.push(XfsDirEntry { ino, raw_name });
            }
            pos = ino_end;
        }
        entries
    }

    fn parse_block_dir(&mut self, inode: &XfsInode) -> Vec<XfsDirEntry> {
        let exts = self.read_bmbt_extents(inode);
        let bsz = usize::try_from(self.sb.blocksize).unwrap_or(4096);
        let ftype_len = usize::from(self.sb.has_ftype);
        let mut entries = Vec::new();

        for ext in exts {
            if ext.unwritten || ext.blockcount == 0 {
                continue;
            }
            // Only data extents (offset < 32 GiB directory leaf boundary)
            if ext.startoff >= (32u64 * 1024 * 1024 * 1024) / u64::from(self.sb.blocksize) {
                continue;
            }
            for blk_i in 0..ext.blockcount.min(64) {
                let Some(off) = self.fsbno_to_byte_offset(ext.startblock.saturating_add(blk_i)) else {
                    break;
                };
                let blk = self.pslice.pread(off, bsz);
                let magic = blk.get(0..4);
                let hdr_len = if magic == Some(b"XDB3".as_slice()) || magic == Some(b"XDD3".as_slice()) {
                    64usize
                } else if magic == Some(b"XD2B".as_slice()) || magic == Some(b"XD2D".as_slice()) {
                    16usize
                } else {
                    continue;
                };
                // For single-block dir (`XD2B`/`XDB3`), tail holds leaf/tail metadata:
                // tail at end of block is 8 bytes: `count: u32 BE`, `stale: u32 BE`
                let data_end = if magic == Some(b"XDB3".as_slice()) || magic == Some(b"XD2B".as_slice()) {
                    let count = read_u32_be(&blk, blk.len().saturating_sub(8)).unwrap_or(0);
                    let tail_bytes = 8usize.saturating_add(usize::try_from(count).unwrap_or(0).saturating_mul(8));
                    blk.len().saturating_sub(tail_bytes)
                } else {
                    blk.len()
                };

                let mut pos = hdr_len;
                while pos.saturating_add(4) <= data_end && entries.len() < MAX_ENTRIES_PER_VOL {
                    let tag = read_u16_be(&blk, pos).unwrap_or(0);
                    if tag == 0xFFFF {
                        let skip = usize::from(read_u16_be(&blk, pos.saturating_add(2)).unwrap_or(0));
                        if skip < 4 {
                            break;
                        }
                        pos = pos.saturating_add(skip);
                        continue;
                    }
                    if pos.saturating_add(11) > data_end {
                        break;
                    }
                    let ino = read_u64_be(&blk, pos).unwrap_or(0);
                    let namelen = usize::from(read_u8(&blk, pos.saturating_add(8)).unwrap_or(0));
                    let name_start = pos.saturating_add(9);
                    let name_end = name_start.saturating_add(namelen);
                    if name_end > data_end {
                        break;
                    }
                    let raw_name = blk.get(name_start..name_end).unwrap_or_default().to_vec();
                    if ino != 0 && !raw_name.is_empty() && raw_name != b"." && raw_name != b".." {
                        entries.push(XfsDirEntry { ino, raw_name });
                    }
                    // Entry size is rounded up to 8 bytes: 8(ino) + 1(namelen) + namelen + ftype + 2(tag)
                    let unaligned = 9usize
                        .saturating_add(namelen)
                        .saturating_add(ftype_len)
                        .saturating_add(2);
                    let aligned = (unaligned.saturating_add(7)) & !7usize;
                    if aligned == 0 {
                        break;
                    }
                    pos = pos.saturating_add(aligned);
                }
            }
        }
        entries
    }

    fn read_dir_entries(&mut self, inode: &XfsInode) -> Vec<XfsDirEntry> {
        match inode.format {
            XFS_DINODE_FMT_LOCAL => self.parse_shortform_dir(inode),
            XFS_DINODE_FMT_EXTENTS | XFS_DINODE_FMT_BTREE => self.parse_block_dir(inode),
            _ => Vec::new(),
        }
    }

    fn read_xattrs(&self, inode: &XfsInode) -> Vec<XfsXattr> {
        let Some(afork) = self.attr_fork(inode) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let format_prefix = |flags: u8| -> &'static str {
            if (flags & XFS_ATTR_SECURE) != 0 {
                "security."
            } else if (flags & XFS_ATTR_ROOT) != 0 {
                "trusted."
            } else {
                "user."
            }
        };

        if inode.aformat == XFS_DINODE_FMT_LOCAL {
            if afork.len() < 4 {
                return out;
            }
            let count = usize::from(read_u8(afork, 2).unwrap_or(0));
            let mut pos = 4usize;
            for _ in 0..count {
                if pos.saturating_add(3) > afork.len() {
                    break;
                }
                let nlen = usize::from(read_u8(afork, pos).unwrap_or(0));
                let vlen = usize::from(read_u8(afork, pos.saturating_add(1)).unwrap_or(0));
                let flags = read_u8(afork, pos.saturating_add(2)).unwrap_or(0);
                let nstart = pos.saturating_add(3);
                let nend = nstart.saturating_add(nlen);
                let vend = nend.saturating_add(vlen);
                if vend > afork.len() {
                    break;
                }
                let raw_name = afork.get(nstart..nend).unwrap_or_default();
                let val = afork.get(nend..vend).unwrap_or_default().to_vec();
                out.push(XfsXattr {
                    name: format!("{}{}", format_prefix(flags), sanitize_bytes_name(raw_name).text),
                    value: val,
                });
                pos = vend;
            }
        } else if inode.aformat == XFS_DINODE_FMT_EXTENTS && afork.len() >= 16 {
            if let Some(ext) = unpack_bmbt_extent(afork, 0) {
                if let Some(off) = self.fsbno_to_byte_offset(ext.startblock) {
                    let bsz = usize::try_from(self.sb.blocksize).unwrap_or(4096);
                    let blk = self.pslice.pread(off, bsz);
                    let magic = read_u16_be(&blk, 8).unwrap_or(0);
                    let (hdr_len, count_off) = if magic == XFS_ATTR3_LEAF_MAGIC {
                        (80usize, 56usize)
                    } else if magic == XFS_ATTR_LEAF_MAGIC {
                        (32usize, 12usize)
                    } else {
                        return out;
                    };
                    let count = usize::from(read_u16_be(&blk, count_off).unwrap_or(0));
                    for i in 0..count {
                        let eoff = hdr_len.saturating_add(i.saturating_mul(8));
                        if eoff.saturating_add(8) > blk.len() {
                            break;
                        }
                        let nameidx = usize::from(read_u16_be(&blk, eoff.saturating_add(4)).unwrap_or(0));
                        let flags = read_u8(&blk, eoff.saturating_add(6)).unwrap_or(0);
                        if (flags & XFS_ATTR_LOCAL) == 0 || nameidx.saturating_add(3) > blk.len() {
                            continue;
                        }
                        let vlen = usize::from(read_u16_be(&blk, nameidx).unwrap_or(0));
                        let nlen = usize::from(read_u8(&blk, nameidx.saturating_add(2)).unwrap_or(0));
                        let nstart = nameidx.saturating_add(3);
                        let nend = nstart.saturating_add(nlen);
                        let vend = nend.saturating_add(vlen);
                        if vend <= blk.len() {
                            let raw_name = blk.get(nstart..nend).unwrap_or_default();
                            let val = blk.get(nend..vend).unwrap_or_default().to_vec();
                            out.push(XfsXattr {
                                name: format!(
                                    "{}{}",
                                    format_prefix(flags),
                                    sanitize_bytes_name(raw_name).text
                                ),
                                value: val,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// Read a regular file by POSIX path from this XFS volume.
    pub fn read_path_bytes(&mut self, target_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let comps: Vec<&str> = target_path
            .trim_matches('/')
            .split('/')
            .filter(|c| !c.is_empty())
            .collect();
        if comps.is_empty() {
            return None;
        }
        let mut cur_ino = self.sb.rootino;
        for comp in comps {
            let dir = self.read_inode(cur_ino)?;
            if (dir.mode & 0o170000) != 0o040000 {
                return None;
            }
            let entries = self.read_dir_entries(&dir);
            let next = entries.iter().find(|e| e.raw_name.as_slice() == comp.as_bytes())?;
            cur_ino = next.ino;
        }
        let target = self.read_inode(cur_ino)?;
        Some(self.read_file_data(&target, max_bytes))
    }

    fn inspect_allocation_groups(&self, ctx: &mut ScanContext) {
        let label = &self.label;
        let sect = u64::from(self.sb.sectsize);
        let ag_bytes = u64::from(self.sb.agblocks).saturating_mul(u64::from(self.sb.blocksize));
        let ag_limit = self.sb.agcount.min(XFS_MAX_AG_SCAN);
        let mut seen_orphans = VisitedBitSet::with_capacity_bits(0);

        for agno in 0..ag_limit {
            let Some(ag_base) = u64::from(agno).checked_mul(ag_bytes) else {
                break;
            };
            if ag_base.saturating_add(sect.saturating_mul(3)) > self.pslice.size() {
                break;
            }
            // AGF at ag_base + sectsize
            let agf = self.pslice.pread(ag_base.saturating_add(sect), usize::from(self.sb.sectsize));
            if agf.get(0..4) == Some(XFS_AGF_MAGIC.as_slice()) && self.sb.version >= 5 && agf.len() >= XFS_AGF_CRC_OFF + 4 {
                let stored = read_u32_le(&agf, XFS_AGF_CRC_OFF).unwrap_or(0);
                let computed = crc32c_with_zeroed_field(&agf, XFS_AGF_CRC_OFF, 4);
                if stored != computed {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::String(label.clone()));
                    ev.insert("agno".to_string(), Value::from(agno));
                    ctx.add_finding(
                        "XFS_AGF_CRC_MISMATCH",
                        Severity::High,
                        "xfs",
                        format!("XFS AGF CRC-32C mismatch in AG {agno} on {label}"),
                        ev,
                        &[],
                        Some(&format!("xfs:agf_crc:{label}:{agno}")),
                    );
                }
            }

            // AGI at ag_base + 2 * sectsize
            let agi = self.pslice.pread(
                ag_base.saturating_add(sect.saturating_mul(2)),
                usize::from(self.sb.sectsize),
            );
            if agi.get(0..4) == Some(XFS_AGI_MAGIC.as_slice()) {
                if self.sb.version >= 5 && agi.len() >= XFS_AGI_CRC_OFF + 4 {
                    let stored = read_u32_le(&agi, XFS_AGI_CRC_OFF).unwrap_or(0);
                    let computed = crc32c_with_zeroed_field(&agi, XFS_AGI_CRC_OFF, 4);
                    if stored != computed {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::String(label.clone()));
                        ev.insert("agno".to_string(), Value::from(agno));
                        ctx.add_finding(
                            "XFS_AGI_CRC_MISMATCH",
                            Severity::High,
                            "xfs",
                            format!("XFS AGI CRC-32C mismatch in AG {agno} on {label}"),
                            ev,
                            &[],
                            Some(&format!("xfs:agi_crc:{label}:{agno}")),
                        );
                    }
                }

                // Forensic check: `agi_unlinked[64]` orphan inode buckets
                for bucket in 0..XFS_AGI_UNLINKED_BUCKETS {
                    let off = XFS_AGI_UNLINKED_OFF.saturating_add(bucket.saturating_mul(4));
                    let agino = read_u32_be(&agi, off).unwrap_or(XFS_NULLAGINO);
                    if agino != XFS_NULLAGINO {
                        let full_ino = (u64::from(agno)
                            << (u32::from(self.sb.agblklog).saturating_add(u32::from(self.sb.inopblog))))
                            | u64::from(agino);
                        if !seen_orphans.insert(full_ino) {
                            continue;
                        }
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::String(label.clone()));
                        ev.insert("agno".to_string(), Value::from(agno));
                        ev.insert("bucket".to_string(), Value::from(bucket as u64));
                        ev.insert("agino".to_string(), Value::from(agino));
                        ev.insert("inode".to_string(), Value::from(full_ino));
                        ctx.add_finding(
                            "XFS_ORPHAN_UNLINKED_INODE",
                            Severity::High,
                            "xfs",
                            format!(
                                "Orphan unlinked inode {full_ino} (AG {agno}, bucket {bucket}) found in XFS agi_unlinked table on {label}"
                            ),
                            ev,
                            &[],
                            Some(&format!("xfs:orphan:{label}:{full_ino}")),
                        );
                    }
                }
            }
        }
    }

    /// Audit the XFS partition into `ctx`.
    pub fn scan(&mut self, ctx: &mut ScanContext) {
        let label = self.label.clone();
        ctx.register_fs_uuid("xfs", &self.sb.uuid, &label);

        if !self.sb.crc_valid {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ev.insert("version".to_string(), Value::from(self.sb.version));
            ctx.add_finding(
                "XFS_SUPERBLOCK_CRC_MISMATCH",
                Severity::Critical,
                "xfs",
                format!("XFS v5 superblock CRC-32C checksum mismatch on {label}"),
                ev,
                &[],
                Some(&format!("xfs:sb_crc:{label}")),
            );
        }

        self.inspect_allocation_groups(ctx);

        let mut visited_dirs = VisitedBitSet::with_capacity_bits(0);
        let mut stack: Vec<(u64, String, usize)> = vec![(self.sb.rootino, String::new(), 0)];
        let mut total_entries = 0usize;

        while let Some((dir_ino, dir_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || !visited_dirs.insert(dir_ino) {
                continue;
            }
            let Some(dir_inode) = self.read_inode(dir_ino) else {
                continue;
            };
            ctx.stats.dirs_inspected = ctx.stats.dirs_inspected.saturating_add(1);
            let entries = self.read_dir_entries(&dir_inode);
            let mut macb_records: Vec<MacbRecord> = Vec::new();
            let mut sorted: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
            for de in entries {
                sorted.insert(de.raw_name, de.ino);
            }

            for (raw_name, child_ino) in sorted {
                if total_entries >= MAX_ENTRIES_PER_VOL {
                    ctx.add_gap("RESILIENCE_ENTRY_CAP_EXCEEDED", format!("XFS entry cap ({MAX_ENTRIES_PER_VOL}) reached on {label}"), Map::new(), &[], Some("xfs_cap"));
                    break;
                }
                total_entries = total_entries.saturating_add(1);
                let loc = format!("{label}:{dir_path}");
                let safe_name = ctx.check_name_hygiene(&raw_name, &loc);
                let full_path = if dir_path.is_empty() {
                    format!("/{safe_name}")
                } else {
                    format!("{dir_path}/{safe_name}")
                };

                let Some(ino) = self.read_inode(child_ino) else {
                    continue;
                };
                ctx.stats.inodes_inspected = ctx.stats.inodes_inspected.saturating_add(1);

                if !ino.crc_valid || !ino.ino_match {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::String(label.clone()));
                    ev.insert("path".to_string(), Value::String(full_path.clone()));
                    ev.insert("inode".to_string(), Value::from(ino.ino));
                    ev.insert("crc_valid".to_string(), Value::Bool(ino.crc_valid));
                    ev.insert("ino_match".to_string(), Value::Bool(ino.ino_match));
                    ctx.add_finding(
                        "XFS_INODE_CORRUPT",
                        Severity::High,
                        "xfs",
                        format!("XFS v3 inode {} failed CRC-32C or di_ino check at {full_path}", ino.ino),
                        ev,
                        &[],
                        Some(&format!("xfs:ino_corrupt:{label}:{}", ino.ino)),
                    );
                }

                for x in self.read_xattrs(&ino) {
                    if x.name.starts_with("security.") && x.value.len() > 256 {
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::String(label.clone()));
                        ev.insert("path".to_string(), Value::String(full_path.clone()));
                        ev.insert("xattr".to_string(), Value::String(x.name.clone()));
                        ev.insert("size".to_string(), Value::from(x.value.len() as u64));
                        ctx.add_finding(
                            "XFS_SUSPICIOUS_XATTR",
                            Severity::High,
                            "xfs",
                            format!("Oversized security xattr '{}' ({} bytes) on {full_path}", x.name, x.value.len()),
                            ev,
                            &[],
                            Some(&format!("xfs:xattr:{label}:{}:{full_path}", x.name)),
                        );
                    }
                }

                if let Ok(ino_u32) = u32::try_from(ino.ino) {
                    macb_records.push(MacbRecord {
                        ino: ino_u32,
                        path: full_path.clone(),
                        atime_s: ino.atime_s,
                        atime_ns: ino.atime_ns,
                        mtime_s: ino.mtime_s,
                        mtime_ns: ino.mtime_ns,
                        ctime_s: ino.ctime_s,
                        ctime_ns: ino.ctime_ns,
                        crtime_s: ino.crtime_s,
                        crtime_ns: ino.crtime_ns,
                        has_crtime: ino.has_crtime,
                        has_extra_ts: ino.version >= 2,
                    });
                }

                let ftype = ino.mode & 0o170000;
                if ftype == 0o040000 {
                    stack.push((ino.ino, full_path, depth.saturating_add(1)));
                } else if ftype == 0o100000 {
                    ctx.stats.files_inspected = ctx.stats.files_inspected.saturating_add(1);
                    let low = full_path.to_ascii_lowercase();
                    if low.ends_with(".efi")
                        || low.ends_with("/grub.cfg")
                        || low.ends_with("/grubenv")
                        || low.contains("/loader/")
                    {
                        let bytes = self.read_file_data(&ino, MAX_FILE_READ_BYTES);
                        dispatch_boot_artifact(ctx, &full_path, &bytes);
                    }
                }
            }

            if !macb_records.is_empty() {
                let dpath = if dir_path.is_empty() { "/" } else { dir_path.as_str() };
                analyze_directory_macb_and_inodes(ctx, &label, 0, dpath, &macb_records);
            }
        }

        if self.btree_cycle_detected {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.clone()));
            ctx.add_finding(
                "XFS_BMBT_CYCLE_DETECTED",
                Severity::Critical,
                "xfs",
                format!("Cycle detected in XFS BMBT B+tree on {label}"),
                ev,
                &[],
                Some(&format!("xfs:cycle:{label}")),
            );
        }
    }
}

/// Top-level partition entry point for XFS forensic scanning.
pub fn scan_xfs_partition(ctx: &mut ScanContext, pslice: PartitionSlice<'_>, label: &str) {
    let Some(mut vol) = XfsVolume::open(pslice, label) else {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ctx.add_gap(
            "XFS_SUPERBLOCK_INVALID",
            format!("Unable to parse XFS superblock on partition {label}"),
            ev,
            &[],
            Some(&format!("xfs:bad_sb:{label}")),
        );
        return;
    };
    vol.scan(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_xfs_file_bytes, scan_image};

    fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) {
        if let Some(s) = dst.get_mut(off..off.saturating_add(src.len())) {
            s.copy_from_slice(src);
        }
    }

    fn pack_bmbt_extent(startoff: u64, startblock: u64, blockcount: u64) -> [u8; 16] {
        let l0 = ((startoff & ((1u64 << 54) - 1)) << 9) | ((startblock >> 43) & 0x1FF);
        let l1 = ((startblock & ((1u64 << 43) - 1)) << 21) | (blockcount & 0x1F_FFFF);
        let mut out = [0u8; 16];
        write_bytes(&mut out, 0, &l0.to_be_bytes());
        write_bytes(&mut out, 8, &l1.to_be_bytes());
        out
    }

    fn build_v3_inode(ino: u64, mode: u16, format: u8, size: u64, nextents: u32, dfork: &[u8]) -> Vec<u8> {
        let mut raw = vec![0u8; 512];
        write_bytes(&mut raw, 0x00, XFS_DINODE_MAGIC);
        write_bytes(&mut raw, 0x02, &mode.to_be_bytes());
        if let Some(v) = raw.get_mut(0x04) {
            *v = 3;
        }
        if let Some(f) = raw.get_mut(0x05) {
            *f = format;
        }
        write_bytes(&mut raw, 0x20, &1_700_000_100i32.to_be_bytes());
        write_bytes(&mut raw, 0x24, &12345u32.to_be_bytes());
        write_bytes(&mut raw, 0x28, &1_700_000_100i32.to_be_bytes());
        write_bytes(&mut raw, 0x2C, &12345u32.to_be_bytes());
        write_bytes(&mut raw, 0x30, &1_700_000_100i32.to_be_bytes());
        write_bytes(&mut raw, 0x34, &12345u32.to_be_bytes());
        write_bytes(&mut raw, 0x38, &size.to_be_bytes());
        write_bytes(&mut raw, 0x4C, &nextents.to_be_bytes());
        write_bytes(&mut raw, 0x90, &1_700_000_100i32.to_be_bytes());
        write_bytes(&mut raw, 0x94, &12345u32.to_be_bytes());
        write_bytes(&mut raw, 0x98, &ino.to_be_bytes());
        write_bytes(&mut raw, 176, dfork);
        let crc = crc32c_with_zeroed_field(&raw, XFS_DINODE_CRC_OFF, 4);
        write_bytes(&mut raw, XFS_DINODE_CRC_OFF, &crc.to_le_bytes());
        raw
    }

    fn build_synthetic_xfs(inject_orphan: bool, tamper_sb_crc: bool) -> Vec<u8> {
        let blocksize = 4096usize;
        let sectsize = 512usize;
        let inodesize = 512usize;
        let inopblock = (blocksize / inodesize) as u16; // 8 -> inopblog = 3
        let agblocks = 64u32; // agblklog = 6
        let mut img = vec![0u8; (agblocks as usize) * blocksize];

        // Superblock v5 at offset 0
        let mut sb = vec![0u8; sectsize];
        write_bytes(&mut sb, 0x00, XFS_SB_MAGIC);
        write_bytes(&mut sb, 0x04, &(blocksize as u32).to_be_bytes());
        write_bytes(&mut sb, 0x08, &u64::from(agblocks).to_be_bytes());
        write_bytes(&mut sb, 0x20, &[0xAB; 16]);
        let rootino = 16u64; // block 2, slot 0 (16 >> 3 = 2)
        write_bytes(&mut sb, 0x38, &rootino.to_be_bytes());
        write_bytes(&mut sb, 0x54, &agblocks.to_be_bytes());
        write_bytes(&mut sb, 0x58, &1u32.to_be_bytes());
        write_bytes(&mut sb, 0x64, &0x0005u16.to_be_bytes()); // v5
        write_bytes(&mut sb, 0x66, &(sectsize as u16).to_be_bytes());
        write_bytes(&mut sb, 0x68, &(inodesize as u16).to_be_bytes());
        write_bytes(&mut sb, 0x6A, &inopblock.to_be_bytes());
        write_bytes(&mut sb, 0x6C, b"hearth_xfs");
        if let Some(b) = sb.get_mut(0x78) {
            *b = 12;
        }
        if let Some(b) = sb.get_mut(0x7B) {
            *b = 3; // inopblog
        }
        if let Some(b) = sb.get_mut(0x7C) {
            *b = 6; // agblklog
        }
        let mut sb_crc = crc32c_with_zeroed_field(&sb, XFS_SB_CRC_OFF, 4);
        if tamper_sb_crc {
            sb_crc ^= 1;
        }
        write_bytes(&mut sb, XFS_SB_CRC_OFF, &sb_crc.to_le_bytes());
        write_bytes(&mut img, 0, &sb);

        // AGF at sectsize
        let mut agf = vec![0u8; sectsize];
        write_bytes(&mut agf, 0, XFS_AGF_MAGIC);
        write_bytes(&mut agf, 4, &1u32.to_be_bytes());
        let agf_crc = crc32c_with_zeroed_field(&agf, XFS_AGF_CRC_OFF, 4);
        write_bytes(&mut agf, XFS_AGF_CRC_OFF, &agf_crc.to_le_bytes());
        write_bytes(&mut img, sectsize, &agf);

        // AGI at 2 * sectsize
        let mut agi = vec![0u8; sectsize];
        write_bytes(&mut agi, 0, XFS_AGI_MAGIC);
        write_bytes(&mut agi, 4, &1u32.to_be_bytes());
        for bucket in 0..XFS_AGI_UNLINKED_BUCKETS {
            write_bytes(&mut agi, XFS_AGI_UNLINKED_OFF + bucket * 4, &XFS_NULLAGINO.to_be_bytes());
        }
        if inject_orphan {
            write_bytes(&mut agi, XFS_AGI_UNLINKED_OFF + 4, &21u32.to_be_bytes());
        }
        let agi_crc = crc32c_with_zeroed_field(&agi, XFS_AGI_CRC_OFF, 4);
        write_bytes(&mut agi, XFS_AGI_CRC_OFF, &agi_crc.to_le_bytes());
        write_bytes(&mut img, 2 * sectsize, &agi);

        // Shortform root directory (ino 16) pointing to file "hello.txt" (ino 17)
        let mut sf_dir = Vec::new();
        sf_dir.push(1); // count
        sf_dir.push(0); // i8count (4-byte inos)
        sf_dir.extend_from_slice(&(rootino as u32).to_be_bytes());
        let fname = b"hello.txt";
        sf_dir.push(fname.len() as u8);
        sf_dir.extend_from_slice(&0x60u16.to_be_bytes());
        sf_dir.extend_from_slice(fname);
        sf_dir.push(1); // ftype = regular file (v5 has ftype)
        sf_dir.extend_from_slice(&17u32.to_be_bytes());

        let root_raw = build_v3_inode(rootino, 0o040755, XFS_DINODE_FMT_LOCAL, sf_dir.len() as u64, 0, &sf_dir);
        write_bytes(&mut img, 2 * blocksize, &root_raw);

        // Regular file (ino 17) with BMBT extent pointing to block 5
        let payload = b"hearth xfs forensic payload\n";
        write_bytes(&mut img, 5 * blocksize, payload);
        let ext = pack_bmbt_extent(0, 5, 1);
        let file_raw = build_v3_inode(17, 0o100644, XFS_DINODE_FMT_EXTENTS, payload.len() as u64, 1, &ext);
        write_bytes(&mut img, 2 * blocksize + inodesize, &file_raw);

        img
    }

    #[test]
    fn test_xfs_v5_read_orphan_and_crc_tamper() -> Result<(), Box<dyn std::error::Error>> {
        let clean = build_synthetic_xfs(false, false);
        let p = std::env::temp_dir().join("hearth_rawfs_xfs_clean.img");
        std::fs::write(&p, &clean)?;
        let rep = scan_image(&p)?;
        assert_eq!(rep.image_type, "xfs_partition");
        assert!(rep.findings.is_empty(), "unexpected findings: {:?}", rep.findings);
        assert_eq!(
            read_xfs_file_bytes(&p, "/hello.txt", 4096)?,
            Some(b"hearth xfs forensic payload\n".to_vec())
        );
        let _ = std::fs::remove_file(&p);

        // Orphan unlinked inode in agi_unlinked + tampered superblock CRC
        let bad = build_synthetic_xfs(true, true);
        let p2 = std::env::temp_dir().join("hearth_rawfs_xfs_orphan.img");
        std::fs::write(&p2, &bad)?;
        let rep2 = scan_image(&p2)?;
        let _ = std::fs::remove_file(&p2);
        assert!(rep2.indicators.contains(&"XFS_ORPHAN_UNLINKED_INODE".to_string()));
        assert!(rep2.indicators.contains(&"XFS_SUPERBLOCK_CRC_MISMATCH".to_string()));
        Ok(())
    }

    #[test]
    fn test_xfs_shortform_dir_mixed_32_64bit_inodes() -> Result<(), Box<dyn std::error::Error>> {
        let img = build_synthetic_xfs(false, false);
        let p = std::env::temp_dir().join("hearth_rawfs_xfs_sf_i8count.img");
        std::fs::write(&p, &img)?;
        let reader = crate::reader::RawImageReader::open(&p)?;
        let _ = std::fs::remove_file(&p);
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "xfs_root");
        let vol = XfsVolume::open(pslice, "xfs_root").ok_or("open xfs")?;

        // Construct valid XFS v5 shortform dir with count=4, i8count=1 (1 64-bit inode + 3 32-bit inodes)
        let mut sf_dir = Vec::new();
        sf_dir.push(4); // count = 4 total entries
        sf_dir.push(1); // i8count = 1 entry > u32::MAX (all entries use 8-byte inode width)
        sf_dir.extend_from_slice(&16u64.to_be_bytes()); // 8-byte parent inode
        let expected: [(&[u8], u64); 4] = [
            (b"hi64", (1u64 << 33) + 7),
            (b"a_hidden", 201),
            (b"b_hidden", 202),
            (b"c_hidden", 203),
        ];
        for &(name, ino) in &expected {
            sf_dir.push(name.len() as u8);
            sf_dir.extend_from_slice(&0x60u16.to_be_bytes());
            sf_dir.extend_from_slice(name);
            sf_dir.push(1); // ftype = regular file (v5)
            sf_dir.extend_from_slice(&ino.to_be_bytes());
        }

        let dir_raw = build_v3_inode(16, 0o040755, XFS_DINODE_FMT_LOCAL, sf_dir.len() as u64, 0, &sf_dir);
        let dir_inode = XfsInode {
            ino: 16,
            mode: 0o040755,
            version: 3,
            format: XFS_DINODE_FMT_LOCAL,
            aformat: 0,
            size: sf_dir.len() as u64,
            nextents: 0,
            forkoff_bytes: 0,
            core_size: 176,
            atime_s: 0,
            atime_ns: 0,
            mtime_s: 0,
            mtime_ns: 0,
            ctime_s: 0,
            ctime_ns: 0,
            crtime_s: 0,
            crtime_ns: 0,
            has_crtime: true,
            crc_valid: true,
            ino_match: true,
            raw: dir_raw,
        };

        let parsed = vol.parse_shortform_dir(&dir_inode);
        assert_eq!(parsed.len(), 4, "expected all 4 mixed-inode shortform entries, got {:?}", parsed);
        for ((exp_name, exp_ino), got) in expected.iter().zip(parsed.iter()) {
            assert_eq!(got.raw_name.as_slice(), *exp_name);
            assert_eq!(got.ino, *exp_ino);
        }

        // Invalid header with i8count > count must be rejected cleanly
        let mut bad_sf = sf_dir;
        if let Some(c) = bad_sf.first_mut() {
            *c = 1;
        }
        if let Some(i8c) = bad_sf.get_mut(1) {
            *i8c = 5;
        }
        let bad_raw = build_v3_inode(16, 0o040755, XFS_DINODE_FMT_LOCAL, bad_sf.len() as u64, 0, &bad_sf);
        let bad_inode = XfsInode { raw: bad_raw, ..dir_inode };
        assert!(vol.parse_shortform_dir(&bad_inode).is_empty());
        Ok(())
    }

    #[test]
    fn test_xfs_v5_bigtime_timestamp_decoding() -> Result<(), Box<dyn std::error::Error>> {
        let mut img = build_synthetic_xfs(false, false);
        let blocksize = 4096usize;
        let inodesize = 512usize;

        // Build a v3 inode with XFS_DIFLAG2_BIGTIME set and post-2038 timestamps.
        let encode_bigtime = |unix_sec: i64, nsec: u32| -> u64 {
            let off_sec = (unix_sec - XFS_BIGTIME_EPOCH_OFFSET) as u64;
            off_sec * 1_000_000_000 + u64::from(nsec)
        };
        let target_atime = (2_208_988_800i64, 123_456_789u32); // 2040-01-01T00:00:00.123456789Z
        let target_mtime = (2_524_608_000i64, 987_654_321u32); // 2050-01-01T00:00:00.987654321Z
        let target_ctime = (0i64, 42u32); // 1970-01-01T00:00:00.000000042Z
        let target_crtime = (-86_400i64, 555u32); // 1969-12-31T00:00:00.000000555Z

        let ext = pack_bmbt_extent(0, 5, 1);
        let mut raw = build_v3_inode(17, 0o100644, XFS_DINODE_FMT_EXTENTS, 28, 1, &ext);
        write_bytes(&mut raw, XFS_DINODE_FLAGS2_OFF, &XFS_DIFLAG2_BIGTIME.to_be_bytes());
        write_bytes(&mut raw, 0x20, &encode_bigtime(target_atime.0, target_atime.1).to_be_bytes());
        write_bytes(&mut raw, 0x28, &encode_bigtime(target_mtime.0, target_mtime.1).to_be_bytes());
        write_bytes(&mut raw, 0x30, &encode_bigtime(target_ctime.0, target_ctime.1).to_be_bytes());
        write_bytes(&mut raw, 0x90, &encode_bigtime(target_crtime.0, target_crtime.1).to_be_bytes());
        let crc = crc32c_with_zeroed_field(&raw, XFS_DINODE_CRC_OFF, 4);
        write_bytes(&mut raw, XFS_DINODE_CRC_OFF, &crc.to_le_bytes());

        write_bytes(&mut img, 2 * blocksize + inodesize, &raw);
        let p = std::env::temp_dir().join("hearth_rawfs_xfs_bigtime.img");
        std::fs::write(&p, &img)?;
        let reader = crate::reader::RawImageReader::open(&p)?;
        let _ = std::fs::remove_file(&p);
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "xfs_root");
        let vol = XfsVolume::open(pslice, "xfs_root").ok_or("open xfs")?;
        let ino = vol.read_inode(17).ok_or("read inode 17")?;
        assert!(ino.crc_valid);
        assert_eq!((ino.atime_s, ino.atime_ns), target_atime);
        assert_eq!((ino.mtime_s, ino.mtime_ns), target_mtime);
        assert_eq!((ino.ctime_s, ino.ctime_ns), target_ctime);
        assert_eq!((ino.crtime_s, ino.crtime_ns), target_crtime);
        Ok(())
    }
}

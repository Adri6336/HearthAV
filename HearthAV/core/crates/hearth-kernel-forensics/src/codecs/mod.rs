//! Pure-Rust, zero-unsafe, strictly bounded decompression codecs with exact end-of-frame
//! byte offset tracking for multi-segment initramfs and compressed LKM / eBPF artifacts:
//!   - GZIP (RFC 1952 header + flate2 pure-Rust deflate + 8-byte trailer)
//!   - ZLIB (flate2 pure-Rust zlib stream, for embedded eBPF carving)
//!   - XZ / LZMA2 (+ optional x86 BCJ filter + exact Index/Footer end-of-stream)
//!   - Zstandard (RFC 8878 single-frame boundary pre-scan + Raw/RLE/FSE+Huffman blocks + skippable)
//!   - LZ4 Frame (`0x184D2204`) & LZ4 Legacy (`0x184C2102`)
//!   - BZip2 (`BZh1..9`)

use crate::types::{
    round2, DECOMP_CHUNK_SIZE, MAX_RATIO, RATIO_CHECK_MIN_IN, RATIO_CHECK_MIN_OUT,
};
use flate2::{Decompress, FlushDecompress, Status};
use thiserror::Error;


mod bzip2;
mod xz;
mod zstd;

pub use zstd::parse_zstd_frame_boundary;
use bzip2::*;
use xz::*;
use zstd::*;

pub const MAGIC_CPIO_NEWC: &[u8; 6] = b"070701";
pub const MAGIC_CPIO_CRC: &[u8; 6] = b"070702";
pub const MAGIC_GZIP: &[u8; 2] = b"\x1f\x8b";
pub const MAGIC_XZ: &[u8; 6] = b"\xfd7zXZ\x00";
pub const MAGIC_ZSTD: &[u8; 4] = b"\x28\xb5\x2f\xfd";
pub const MAGIC_LZ4_FRAME: &[u8; 4] = b"\x04\x22\x4d\x18";
pub const MAGIC_LZ4_LEGACY: &[u8; 4] = b"\x02\x21\x4c\x18";
pub const MAGIC_BZIP2: &[u8; 3] = b"BZh";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCodec {
    CpioRaw,
    Gzip,
    Xz,
    Zstd,
    ZstdSkippable,
    Lz4Frame,
    Lz4Legacy,
    Bzip2,
}

impl StreamCodec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpioRaw => "cpio_raw",
            Self::Gzip => "gzip",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
            Self::ZstdSkippable => "zstd_skippable",
            Self::Lz4Frame => "lz4",
            Self::Lz4Legacy => "lz4_legacy",
            Self::Bzip2 => "bzip2",
        }
    }
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("decompression bomb ({codec}): {reason}")]
    Bomb {
        codec: String,
        compressed_bytes: usize,
        decompressed_bytes: usize,
        ratio: f64,
        reason: String,
    },
    #[error("corrupt {codec} stream: {reason}")]
    Corrupt { codec: String, reason: String },
}

#[inline]
fn r_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn r_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

#[inline]
fn r_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn r_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Detect CPIO or compressed stream codec at `offset`.
pub fn detect_stream_codec(data: &[u8], offset: usize) -> Option<StreamCodec> {
    let slice = data.get(offset..)?;
    if let Some(head6) = slice.get(..6) {
        if head6 == MAGIC_CPIO_NEWC || head6 == MAGIC_CPIO_CRC {
            return Some(StreamCodec::CpioRaw);
        }
        if head6 == MAGIC_XZ {
            return Some(StreamCodec::Xz);
        }
    }
    if let Some(head4) = slice.get(..4) {
        if head4 == MAGIC_ZSTD {
            return Some(StreamCodec::Zstd);
        }
        if let Some(m32) = r_u32_le(slice, 0) {
            if (m32 & 0xFFFF_FFF0) == 0x184D_2A50 {
                return Some(StreamCodec::ZstdSkippable);
            }
        }
        if head4 == MAGIC_LZ4_FRAME {
            return Some(StreamCodec::Lz4Frame);
        }
        if head4 == MAGIC_LZ4_LEGACY {
            return Some(StreamCodec::Lz4Legacy);
        }
        if let (Some(h3), Some(&lvl)) = (head4.get(..3), head4.get(3)) {
            if h3 == MAGIC_BZIP2 && (b'1'..=b'9').contains(&lvl) {
                return Some(StreamCodec::Bzip2);
            }
        }
    }
    if let Some(head2) = slice.get(..2) {
        if head2 == MAGIC_GZIP {
            return Some(StreamCodec::Gzip);
        }
    }
    None
}

/// Enforce strict byte budget and compression ratio bomb limits.
pub fn check_bomb_budget(
    codec: &str,
    in_bytes: usize,
    out_bytes: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<(), CodecError> {
    let total_out = total_out_so_far.saturating_add(out_bytes);
    if total_out > max_total_bytes {
        let ratio = round2(total_out as f64 / in_bytes.max(1) as f64);
        return Err(CodecError::Bomb {
            codec: codec.to_string(),
            compressed_bytes: in_bytes,
            decompressed_bytes: total_out,
            ratio,
            reason: format!("{codec} output exceeded max byte budget ({max_total_bytes} bytes)"),
        });
    }
    if out_bytes > RATIO_CHECK_MIN_OUT {
        let denom = in_bytes.max(RATIO_CHECK_MIN_IN) as f64;
        let ratio = out_bytes as f64 / denom;
        if ratio > max_ratio {
            return Err(CodecError::Bomb {
                codec: codec.to_string(),
                compressed_bytes: in_bytes,
                decompressed_bytes: out_bytes,
                ratio: round2(ratio),
                reason: format!(
                    "{codec} expansion ratio {ratio:.1}:1 exceeded {max_ratio:.1}:1 cap"
                ),
            });
        }
    }
    Ok(())
}

/// Overlap-safe fast match copy into `out` from `out.len() - offset` for `len` bytes.
#[inline]
fn copy_match_overlap(out: &mut Vec<u8>, offset: usize, len: usize) -> bool {
    if offset == 0 || offset > out.len() {
        return false;
    }
    if len == 0 {
        return true;
    }
    if offset == 1 {
        let Some(&b) = out.last() else {
            return false;
        };
        out.resize(out.len().saturating_add(len), b);
        return true;
    }
    if offset >= len {
        let start = out.len() - offset;
        let end = start + len;
        out.extend_from_within(start..end);
        return true;
    }
    out.reserve(len);
    let mut rem = len;
    while rem > 0 {
        let start = out.len() - offset;
        let step = rem.min(offset);
        out.extend_from_within(start..start + step);
        rem -= step;
    }
    true
}

// ---------------------------------------------------------------------------
// 1. GZIP (RFC 1952) & ZLIB Bounded Streaming Decoders (via flate2 rust_backend)
// ---------------------------------------------------------------------------

fn parse_gzip_header(data: &[u8], start: usize) -> Result<usize, CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "gzip".to_string(),
        reason: msg.to_string(),
    };
    let hdr = data.get(start..start.saturating_add(10)).ok_or_else(|| err("truncated gzip header"))?;
    if hdr.get(..2) != Some(MAGIC_GZIP.as_slice()) {
        return Err(err("invalid gzip magic"));
    }
    if hdr.get(2).copied() != Some(8) {
        return Err(err("unsupported gzip compression method"));
    }
    let flg = hdr.get(3).copied().unwrap_or(0);
    if (flg & 0xE0) != 0 {
        return Err(err("gzip reserved flag bits set"));
    }
    let mut pos = start + 10;

    // FEXTRA
    if (flg & 0x04) != 0 {
        let xlen = r_u16_le(data, pos).ok_or_else(|| err("truncated gzip FEXTRA"))? as usize;
        pos = pos.checked_add(2).and_then(|p| p.checked_add(xlen)).ok_or_else(|| err("gzip FEXTRA overflow"))?;
        if pos > data.len() {
            return Err(err("gzip FEXTRA out of bounds"));
        }
    }
    // FNAME
    if (flg & 0x08) != 0 {
        let rest = data.get(pos..).ok_or_else(|| err("truncated gzip FNAME"))?;
        let nul = memchr::memchr(0, rest).ok_or_else(|| err("unterminated gzip FNAME"))?;
        pos = pos.saturating_add(nul + 1);
    }
    // FCOMMENT
    if (flg & 0x10) != 0 {
        let rest = data.get(pos..).ok_or_else(|| err("truncated gzip FCOMMENT"))?;
        let nul = memchr::memchr(0, rest).ok_or_else(|| err("unterminated gzip FCOMMENT"))?;
        pos = pos.saturating_add(nul + 1);
    }
    // FHCRC
    if (flg & 0x02) != 0 {
        pos = pos.checked_add(2).ok_or_else(|| err("gzip FHCRC overflow"))?;
        if pos > data.len() {
            return Err(err("truncated gzip FHCRC"));
        }
    }
    Ok(pos)
}

fn stream_decompress_gzip(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let deflate_start = parse_gzip_header(data, start)?;
    let hdr_len = deflate_start.saturating_sub(start);
    let mut decomp = Decompress::new(false);
    let mut in_pos = deflate_start;
    let mut out_buf = vec![0u8; DECOMP_CHUNK_SIZE];
    let mut out_bytes = 0usize;
    let mut stream_end = false;

    loop {
        let rem_in = data.get(in_pos..).unwrap_or(&[]);
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let flush = if rem_in.is_empty() {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decomp
            .decompress(rem_in, &mut out_buf, flush)
            .map_err(|e| CodecError::Corrupt {
                codec: "gzip".to_string(),
                reason: format!("deflate error: {e}"),
            })?;
        let consumed = (decomp.total_in().saturating_sub(before_in)) as usize;
        let produced = (decomp.total_out().saturating_sub(before_out)) as usize;
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            out_bytes = out_bytes.saturating_add(produced);
            let in_consumed = hdr_len.saturating_add(decomp.total_in() as usize);
            check_bomb_budget(
                "gzip",
                in_consumed,
                out_bytes,
                total_out_so_far,
                max_total_bytes,
                max_ratio,
            )?;
            if let Some(chunk) = out_buf.get(..produced) {
                on_chunk(chunk);
            }
        }

        match status {
            Status::StreamEnd => {
                stream_end = true;
                break;
            }
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    break;
                }
            }
        }
    }

    if !stream_end && out_bytes == 0 {
        return Err(CodecError::Corrupt {
            codec: "gzip".to_string(),
            reason: "truncated gzip stream".to_string(),
        });
    }

    // Consume 8-byte RFC 1952 trailer (CRC32 + ISIZE) if stream reached StreamEnd
    let exact_end = if stream_end {
        in_pos.saturating_add(8).min(data.len())
    } else {
        in_pos
    };
    Ok((exact_end, out_bytes))
}

/// Bounded zlib (RFC 1950) single-stream decompressor for embedded eBPF carving.
pub fn decompress_zlib_bounded(
    data: &[u8],
    max_bytes: usize,
    max_ratio: f64,
) -> Result<Vec<u8>, CodecError> {
    if data.len() < 6 {
        return Err(CodecError::Corrupt {
            codec: "zlib".to_string(),
            reason: "truncated zlib stream".to_string(),
        });
    }
    let mut decomp = Decompress::new(true);
    let mut in_pos = 0usize;
    let mut chunk_buf = vec![0u8; DECOMP_CHUNK_SIZE];
    let mut out = Vec::new();
    let mut stream_end = false;

    loop {
        let rem_in = data.get(in_pos..).unwrap_or(&[]);
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let flush = if rem_in.is_empty() {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decomp
            .decompress(rem_in, &mut chunk_buf, flush)
            .map_err(|e| CodecError::Corrupt {
                codec: "zlib".to_string(),
                reason: format!("zlib error: {e}"),
            })?;
        let consumed = (decomp.total_in().saturating_sub(before_in)) as usize;
        let produced = (decomp.total_out().saturating_sub(before_out)) as usize;
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            check_bomb_budget(
                "zlib",
                decomp.total_in() as usize,
                out.len().saturating_add(produced),
                0,
                max_bytes,
                max_ratio,
            )?;
            if let Some(chunk) = chunk_buf.get(..produced) {
                out.extend_from_slice(chunk);
            }
        }
        match status {
            Status::StreamEnd => {
                stream_end = true;
                break;
            }
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    break;
                }
            }
        }
    }

    if !stream_end && out.is_empty() {
        return Err(CodecError::Corrupt {
            codec: "zlib".to_string(),
            reason: "empty or truncated zlib stream".to_string(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust LZ4 Frame (0x184D2204) & LZ4 Legacy (0x184C2102) Decoders
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn decode_lz4_block(
    block: &[u8],
    out: &mut Vec<u8>,
    block_max_out: usize,
    codec: &str,
    in_bytes: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<(), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: codec.to_string(),
        reason: msg.to_string(),
    };
    let start_out = out.len();
    let mut pos = 0usize;
    let n = block.len();

    while pos < n {
        let &token = block.get(pos).ok_or_else(|| err("truncated lz4 token"))?;
        pos += 1;

        // Literal length
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let &ext = block.get(pos).ok_or_else(|| err("truncated lz4 lit_len"))?;
                pos += 1;
                lit_len = lit_len.saturating_add(ext as usize);
                if lit_len > block_max_out {
                    return Err(err("lz4 literal length exceeds block max"));
                }
                if ext != 255 {
                    break;
                }
            }
        }

        let lit_end = pos
            .checked_add(lit_len)
            .ok_or_else(|| err("lz4 lit_len overflow"))?;
        let lit_slice = block
            .get(pos..lit_end)
            .ok_or_else(|| err("lz4 literals out of bounds"))?;
        pos = lit_end;

        let next_out = out.len().saturating_add(lit_slice.len());
        if next_out.saturating_sub(start_out) > block_max_out {
            return Err(err("lz4 block output exceeds max"));
        }
        check_bomb_budget(
            codec,
            in_bytes,
            next_out,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(lit_slice);

        // Last sequence has no match
        if pos >= n {
            break;
        }

        // Match offset (2-byte LE)
        let offset = r_u16_le(block, pos).ok_or_else(|| err("truncated lz4 offset"))? as usize;
        pos += 2;
        if offset == 0 || offset > out.len() {
            return Err(err("lz4 match offset out of bounds"));
        }

        // Match length
        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let &ext = block.get(pos).ok_or_else(|| err("truncated lz4 match_len"))?;
                pos += 1;
                match_len = match_len.saturating_add(ext as usize);
                if match_len > block_max_out {
                    return Err(err("lz4 match length exceeds block max"));
                }
                if ext != 255 {
                    break;
                }
            }
        }

        let after_match = out.len().saturating_add(match_len);
        if after_match.saturating_sub(start_out) > block_max_out {
            return Err(err("lz4 match output exceeds block max"));
        }
        check_bomb_budget(
            codec,
            in_bytes,
            after_match,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        if !copy_match_overlap(out, offset, match_len) {
            return Err(err("lz4 match copy failed"));
        }
    }

    Ok(())
}

fn stream_decompress_lz4_frame(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "lz4".to_string(),
        reason: msg.to_string(),
    };
    if data.get(start..start.saturating_add(4)) != Some(MAGIC_LZ4_FRAME.as_slice()) {
        return Err(err("invalid lz4 frame magic"));
    }
    let &flg = data.get(start + 4).ok_or_else(|| err("truncated lz4 FLG"))?;
    let &bd = data.get(start + 5).ok_or_else(|| err("truncated lz4 BD"))?;
    if ((flg >> 6) & 3) != 1 {
        return Err(err("unsupported lz4 frame version"));
    }
    if (flg & 0x02) != 0 {
        return Err(err("lz4 reserved FLG bit set"));
    }
    let b_indep = (flg & 0x20) != 0;
    let b_checksum = (flg & 0x10) != 0;
    let has_c_size = (flg & 0x08) != 0;
    let c_checksum = (flg & 0x04) != 0;
    let has_dict_id = (flg & 0x01) != 0;

    let block_max_size: usize = match (bd >> 4) & 0x07 {
        4 => 64 * 1024,
        5 => 256 * 1024,
        6 => 1024 * 1024,
        7 => 4 * 1024 * 1024,
        _ => return Err(err("invalid lz4 BD block max size")),
    };

    let mut pos = start + 6;
    if has_c_size {
        let c_size = r_u64_le(data, pos).ok_or_else(|| err("truncated lz4 content size"))?;
        pos += 8;
        if c_size > max_total_bytes as u64 {
            return Err(CodecError::Bomb {
                codec: "lz4".to_string(),
                compressed_bytes: data.len().saturating_sub(start),
                decompressed_bytes: c_size.min(usize::MAX as u64) as usize,
                ratio: round2(c_size as f64 / data.len().saturating_sub(start).max(1) as f64),
                reason: format!("lz4 declared content size ({c_size}) exceeds budget"),
            });
        }
    }
    if has_dict_id {
        if pos.saturating_add(4) > data.len() {
            return Err(err("truncated lz4 dict id"));
        }
        pos += 4;
    }
    // 1-byte Header Checksum
    if data.get(pos).is_none() {
        return Err(err("truncated lz4 HC"));
    }
    pos += 1;

    let mut out = Vec::new();
    let mut blocks = 0usize;
    let mut end_mark_seen = false;

    while blocks < 1_000_000 {
        blocks += 1;
        let blk_hdr = r_u32_le(data, pos).ok_or_else(|| err("truncated lz4 block header"))?;
        pos += 4;
        if blk_hdr == 0 {
            end_mark_seen = true;
            break;
        }
        let is_uncompressed = (blk_hdr & 0x8000_0000) != 0;
        let blk_len = (blk_hdr & 0x7FFF_FFFF) as usize;
        if blk_len > block_max_size {
            return Err(err("lz4 block exceeds max block size"));
        }
        let blk_end = pos
            .checked_add(blk_len)
            .ok_or_else(|| err("lz4 block len overflow"))?;
        let blk_slice = data
            .get(pos..blk_end)
            .ok_or_else(|| err("lz4 block payload out of bounds"))?;
        pos = blk_end;
        if b_checksum {
            if pos.saturating_add(4) > data.len() {
                return Err(err("truncated lz4 block checksum"));
            }
            pos += 4;
        }

        let prev_len = out.len();
        if is_uncompressed {
            check_bomb_budget(
                "lz4",
                pos.saturating_sub(start),
                out.len().saturating_add(blk_slice.len()),
                total_out_so_far,
                max_total_bytes,
                max_ratio,
            )?;
            out.extend_from_slice(blk_slice);
        } else {
            // For independent blocks we only need history within this block,
            // for dependent blocks we keep full output history (bounded by max_total_bytes).
            let _ = b_indep;
            decode_lz4_block(
                blk_slice,
                &mut out,
                block_max_size,
                "lz4",
                pos.saturating_sub(start),
                total_out_so_far,
                max_total_bytes,
                max_ratio,
            )?;
        }

        if let Some(produced) = out.get(prev_len..) {
            if !produced.is_empty() {
                on_chunk(produced);
            }
        }
    }

    if !end_mark_seen {
        return Err(err("lz4 frame missing EndMark"));
    }
    if c_checksum {
        if pos.saturating_add(4) > data.len() {
            return Err(err("truncated lz4 content checksum"));
        }
        pos += 4;
    }

    Ok((pos, out.len()))
}

fn stream_decompress_lz4_legacy(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "lz4_legacy".to_string(),
        reason: msg.to_string(),
    };
    if data.get(start..start.saturating_add(4)) != Some(MAGIC_LZ4_LEGACY.as_slice()) {
        return Err(err("invalid lz4 legacy magic"));
    }
    let mut pos = start + 4;
    let mut total_seg_out = 0usize;
    let mut block_buf = Vec::new();
    let max_legacy_block = 8 * 1024 * 1024;

    while pos.saturating_add(4) <= data.len() {
        let Some(blk_sz) = r_u32_le(data, pos).map(|v| v as usize) else {
            break;
        };
        if blk_sz == 0 || blk_sz > max_legacy_block {
            break;
        }
        let Some(blk_end) = pos.checked_add(4).and_then(|p| p.checked_add(blk_sz)) else {
            break;
        };
        if blk_end > data.len() {
            break;
        }
        let Some(blk_slice) = data.get(pos + 4..blk_end) else {
            break;
        };
        pos = blk_end;

        block_buf.clear();
        decode_lz4_block(
            blk_slice,
            &mut block_buf,
            max_legacy_block,
            "lz4_legacy",
            pos.saturating_sub(start),
            total_out_so_far.saturating_add(total_seg_out),
            max_total_bytes,
            max_ratio,
        )?;
        total_seg_out = total_seg_out.saturating_add(block_buf.len());
        if !block_buf.is_empty() {
            on_chunk(&block_buf);
        }
        if pos < data.len() && detect_stream_codec(data, pos).is_some() {
            break;
        }
    }

    Ok((pos, total_seg_out))
}


// ---------------------------------------------------------------------------
// Unified Multi-Codec Segment & Single-Blob Entry Points
// ---------------------------------------------------------------------------

/// Stream-decompress exactly ONE compressed stream starting at `start` in `data`,
/// enforcing strict byte and ratio bomb caps. Returns `(exact_end_offset, decompressed_bytes)`.
pub fn stream_decompress_segment(
    data: &[u8],
    start: usize,
    codec: StreamCodec,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    match codec {
        StreamCodec::Gzip => stream_decompress_gzip(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::Xz => stream_decompress_xz(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::Zstd => stream_decompress_zstd(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::ZstdSkippable => {
            let (end, _, _) = parse_zstd_frame_boundary(data, start)?;
            Ok((end, 0))
        }
        StreamCodec::Lz4Frame => stream_decompress_lz4_frame(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::Lz4Legacy => stream_decompress_lz4_legacy(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::Bzip2 => stream_decompress_bzip2(
            data,
            start,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
            on_chunk,
        ),
        StreamCodec::CpioRaw => Err(CodecError::Corrupt {
            codec: "cpio_raw".to_string(),
            reason: "cpio_raw is uncompressed".to_string(),
        }),
    }
}

/// Transparently decompress a single compressed file (e.g., `.ko.zst`/`.ko.xz`/`.ko.gz`).
/// Returns `(decompressed_bytes, Some(codec))` or `(original_bytes, None)` if uncompressed.
pub fn decompress_single_blob(
    data: &[u8],
    max_bytes: usize,
    max_ratio: f64,
) -> Result<(Vec<u8>, Option<StreamCodec>), CodecError> {
    let Some(codec) = detect_stream_codec(data, 0) else {
        return Ok((data.to_vec(), None));
    };
    if matches!(codec, StreamCodec::CpioRaw | StreamCodec::ZstdSkippable) {
        return Ok((data.to_vec(), None));
    }
    let mut out = Vec::new();
    stream_decompress_segment(data, 0, codec, 0, max_bytes, max_ratio, &mut |chunk| {
        out.extend_from_slice(chunk);
    })?;
    Ok((out, Some(codec)))
}

/// Convenience helper using default `MAX_RATIO`.
pub fn decompress_single_blob_default(
    data: &[u8],
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<StreamCodec>), CodecError> {
    decompress_single_blob(data, max_bytes, MAX_RATIO)
}

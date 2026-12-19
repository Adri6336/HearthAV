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
// 3. Pure-Rust XZ / LZMA2 (+ x86 BCJ filter) Exact-End-of-Stream Decoder
// ---------------------------------------------------------------------------

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let [0, b1, b2, b3, b4, ..] = *data else {
            return None;
        };
        Some(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code: u32::from_be_bytes([b1, b2, b3, b4]),
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            self.range <<= 8;
            let b = self.data.get(self.pos).copied().unwrap_or(0) as u32;
            if self.pos < self.data.len() {
                self.pos += 1;
            }
            self.code = (self.code << 8) | b;
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> u32 {
        self.normalize();
        let bound = (self.range >> 11).wrapping_mul(*prob as u32);
        if self.code < bound {
            self.range = bound;
            *prob = prob.wrapping_add((2048u16.wrapping_sub(*prob)) >> 5);
            0
        } else {
            self.range = self.range.wrapping_sub(bound);
            self.code = self.code.wrapping_sub(bound);
            *prob = prob.wrapping_sub(*prob >> 5);
            1
        }
    }

    fn decode_direct_bits(&mut self, count: usize) -> u32 {
        let mut res = 0u32;
        for _ in 0..count {
            self.normalize();
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            res = (res << 1) | (t.wrapping_add(1));
        }
        res
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let Some(p) = probs.get_mut(m) else {
                return 0;
            };
            let bit = self.decode_bit(p) as usize;
            m = (m << 1) | bit;
        }
        m.wrapping_sub(1usize << num_bits) as u32
    }

    fn decode_bit_tree_rev(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..num_bits {
            let Some(p) = probs.get_mut(m) else {
                return sym;
            };
            let bit = self.decode_bit(p);
            m = (m << 1) | (bit as usize);
            sym |= bit << i;
        }
        sym
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: 1024,
            choice2: 1024,
            low: [[1024; 8]; 16],
            mid: [[1024; 8]; 16],
            high: [1024; 256],
        }
    }

    fn reset(&mut self) {
        self.choice = 1024;
        self.choice2 = 1024;
        self.low = [[1024; 8]; 16];
        self.mid = [[1024; 8]; 16];
        self.high = [1024; 256];
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        if rc.decode_bit(&mut self.choice) == 0 {
            let Some(probs) = self.low.get_mut(pos_state & 15) else {
                return 0;
            };
            rc.decode_bit_tree(probs, 3) as usize
        } else if rc.decode_bit(&mut self.choice2) == 0 {
            let Some(probs) = self.mid.get_mut(pos_state & 15) else {
                return 8;
            };
            8 + rc.decode_bit_tree(probs, 3) as usize
        } else {
            16 + rc.decode_bit_tree(&mut self.high, 8) as usize
        }
    }
}

struct Lzma1State {
    lc: usize,
    lp: usize,
    pb: usize,
    is_match: [[u16; 16]; 12],
    is_rep: [u16; 12],
    is_rep_g0: [u16; 12],
    is_rep_g1: [u16; 12],
    is_rep_g2: [u16; 12],
    is_rep0_long: [[u16; 16]; 12],
    pos_slot: [[u16; 64]; 4],
    pos_decoders: [u16; 115],
    align_decoder: [u16; 16],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
    lit_probs: Vec<u16>,
    state: usize,
    rep0: usize,
    rep1: usize,
    rep2: usize,
    rep3: usize,
    initialized_props: bool,
}

impl Lzma1State {
    fn new() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            is_match: [[1024u16; 16]; 12],
            is_rep: [1024u16; 12],
            is_rep_g0: [1024u16; 12],
            is_rep_g1: [1024u16; 12],
            is_rep_g2: [1024u16; 12],
            is_rep0_long: [[1024u16; 16]; 12],
            pos_slot: [[1024u16; 64]; 4],
            pos_decoders: [1024u16; 115],
            align_decoder: [1024u16; 16],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
            lit_probs: Vec::new(),
            state: 0,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
            initialized_props: false,
        }
    }

    fn set_props(&mut self, props_byte: u8) -> bool {
        if props_byte >= 225 {
            return false;
        }
        let lc = (props_byte % 9) as usize;
        let rem = props_byte / 9;
        let lp = (rem % 5) as usize;
        let pb = (rem / 5) as usize;
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 8 {
            return false;
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.initialized_props = true;
        self.reset_state();
        true
    }

    fn reset_state(&mut self) {
        self.is_match = [[1024u16; 16]; 12];
        self.is_rep = [1024u16; 12];
        self.is_rep_g0 = [1024u16; 12];
        self.is_rep_g1 = [1024u16; 12];
        self.is_rep_g2 = [1024u16; 12];
        self.is_rep0_long = [[1024u16; 16]; 12];
        self.pos_slot = [[1024u16; 64]; 4];
        self.pos_decoders = [1024u16; 115];
        self.align_decoder = [1024u16; 16];
        self.len_dec.reset();
        self.rep_len_dec.reset();
        let needed = 0x300usize << (self.lc + self.lp);
        self.lit_probs.clear();
        self.lit_probs.resize(needed, 1024u16);
        self.state = 0;
        self.rep0 = 0;
        self.rep1 = 0;
        self.rep2 = 0;
        self.rep3 = 0;
    }

    fn decode_chunk(
        &mut self,
        stream: &[u8],
        out: &mut Vec<u8>,
        target_len: usize,
        dict_size: usize,
        dict_start: usize,
        has_exact_size: bool,
    ) -> bool {
        if !self.initialized_props {
            return false;
        }
        let Some(mut rc) = RangeDecoder::new(stream) else {
            return false;
        };
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        let to_produce = target_len.saturating_sub(out.len());
        let max_steps = to_produce.saturating_mul(2).max(4096);
        let mut steps = 0usize;

        while out.len() < target_len && steps < max_steps {
            steps += 1;
            let dict_pos = out.len().saturating_sub(dict_start);
            let pos_state = dict_pos & pos_mask;

            let Some(is_match_prob) = self
                .is_match
                .get_mut(self.state)
                .and_then(|row| row.get_mut(pos_state))
            else {
                return false;
            };
            if rc.decode_bit(is_match_prob) == 0 {
                let prev_byte = if dict_pos == 0 {
                    0usize
                } else {
                    out.last().copied().unwrap_or(0) as usize
                };
                let lit_state = ((dict_pos & lp_mask) << self.lc) + (prev_byte >> (8 - self.lc));
                let base = lit_state * 0x300;
                let mut sym = 1usize;
                if self.state >= 7 {
                    let Some(rel_idx) = dict_pos.checked_sub(self.rep0 + 1) else {
                        return false;
                    };
                    let Some(&mb) = out.get(dict_start + rel_idx) else {
                        return false;
                    };
                    let mut match_byte = mb as usize;
                    while sym < 0x100 {
                        let match_bit = (match_byte >> 7) & 1;
                        match_byte <<= 1;
                        let idx = base + ((1 + match_bit) << 8) + sym;
                        let Some(prob) = self.lit_probs.get_mut(idx) else {
                            return false;
                        };
                        let bit = rc.decode_bit(prob) as usize;
                        sym = (sym << 1) | bit;
                        if match_bit != bit {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    let Some(prob) = self.lit_probs.get_mut(base + sym) else {
                        return false;
                    };
                    let bit = rc.decode_bit(prob) as usize;
                    sym = (sym << 1) | bit;
                }
                out.push((sym & 0xFF) as u8);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
            } else {
                let len: usize;
                let Some(is_rep_prob) = self.is_rep.get_mut(self.state) else {
                    return false;
                };
                if rc.decode_bit(is_rep_prob) == 1 {
                    let Some(is_rep_g0_prob) = self.is_rep_g0.get_mut(self.state) else {
                        return false;
                    };
                    if rc.decode_bit(is_rep_g0_prob) == 0 {
                        let Some(is_rep0_long_prob) = self
                            .is_rep0_long
                            .get_mut(self.state)
                            .and_then(|row| row.get_mut(pos_state))
                        else {
                            return false;
                        };
                        if rc.decode_bit(is_rep0_long_prob) == 0 {
                            self.state = if self.state < 7 { 9 } else { 11 };
                            let Some(rel_idx) = dict_pos.checked_sub(self.rep0 + 1) else {
                                return false;
                            };
                            let Some(&b) = out.get(dict_start + rel_idx) else {
                                return false;
                            };
                            out.push(b);
                            continue;
                        }
                    } else {
                        let Some(is_rep_g1_prob) = self.is_rep_g1.get_mut(self.state) else {
                            return false;
                        };
                        let dist = if rc.decode_bit(is_rep_g1_prob) == 0 {
                            self.rep1
                        } else {
                            let Some(is_rep_g2_prob) = self.is_rep_g2.get_mut(self.state) else {
                                return false;
                            };
                            let d = if rc.decode_bit(is_rep_g2_prob) == 0 {
                                self.rep2
                            } else {
                                let tmp = self.rep3;
                                self.rep3 = self.rep2;
                                tmp
                            };
                            self.rep2 = self.rep1;
                            d
                        };
                        self.rep1 = self.rep0;
                        self.rep0 = dist;
                    }
                    len = self.rep_len_dec.decode(&mut rc, pos_state) + 2;
                    self.state = if self.state < 7 { 8 } else { 11 };
                } else {
                    self.rep3 = self.rep2;
                    self.rep2 = self.rep1;
                    self.rep1 = self.rep0;
                    len = self.len_dec.decode(&mut rc, pos_state) + 2;
                    self.state = if self.state < 7 { 7 } else { 10 };
                    let len_to_pos = (len - 2).min(3);
                    let Some(pos_slot_row) = self.pos_slot.get_mut(len_to_pos) else {
                        return false;
                    };
                    let ps = rc.decode_bit_tree(pos_slot_row, 6) as usize;
                    if ps >= 4 {
                        let num_direct = (ps >> 1) - 1;
                        let mut dist = (2 | (ps & 1)) << num_direct;
                        if ps < 14 {
                            let start = dist.saturating_sub(ps);
                            let Some(sub) = self.pos_decoders.get_mut(start..) else {
                                return false;
                            };
                            dist += rc.decode_bit_tree_rev(sub, num_direct) as usize;
                        } else {
                            dist += (rc.decode_direct_bits(num_direct - 4) as usize) << 4;
                            dist += rc.decode_bit_tree_rev(&mut self.align_decoder, 4) as usize;
                            if dist == 0xFFFF_FFFF {
                                break;
                            }
                        }
                        self.rep0 = dist;
                    } else {
                        self.rep0 = ps;
                    }
                }
                if self.rep0 >= dict_size || self.rep0 >= dict_pos {
                    if !has_exact_size && !out.is_empty() {
                        break;
                    }
                    return false;
                }
                let copy_len = len.min(target_len.saturating_sub(out.len()));
                if !copy_match_overlap(out, self.rep0 + 1, copy_len) {
                    return false;
                }
            }
        }
        true
    }
}

fn read_xz_vli(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut num = 0u64;
    for i in 0..9usize {
        let &b = data.get(*pos)?;
        *pos += 1;
        num |= ((b & 0x7F) as u64) << (i * 7);
        if (b & 0x80) == 0 {
            return Some(num);
        }
    }
    None
}

/// Optional x86 BCJ inverse filter (XZ filter ID 0x04) for x86 ELF `.ko.xz` payloads.
fn apply_x86_bcj_decode(buf: &mut [u8], start_offset: u32) {
    let n = buf.len();
    if n < 5 {
        return;
    }
    let mut prev_mask: u32 = 0;
    let mut prev_pos: usize = 0;
    let mut i: usize = 0;
    let limit = n - 4;
    while i < limit {
        let b = buf.get(i).copied().unwrap_or(0);
        if b != 0xE8 && b != 0xE9 {
            i += 1;
            continue;
        }
        let delta = i.saturating_sub(prev_pos);
        if delta > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << delta) & 7;
        }
        if prev_mask != 0 {
            let mask_byte = match prev_mask {
                1 | 2 | 4 => buf.get(i + 4 - (prev_mask.trailing_zeros() as usize)).copied().unwrap_or(0),
                _ => 0,
            };
            if mask_byte == 0x00 || mask_byte == 0xFF {
                prev_pos = i;
                prev_mask = ((prev_mask << 1) | 1) & 7;
                i += 1;
                continue;
            }
        }
        let Some(b4) = buf.get(i + 4).copied() else {
            break;
        };
        if b4 == 0x00 || b4 == 0xFF {
            let b1 = buf.get(i + 1).copied().unwrap_or(0);
            let b2 = buf.get(i + 2).copied().unwrap_or(0);
            let b3 = buf.get(i + 3).copied().unwrap_or(0);
            let src = u32::from_le_bytes([b1, b2, b3, b4]);
            let ip = start_offset.wrapping_add(i as u32).wrapping_add(5);
            let mut dest = src.wrapping_sub(ip);
            if prev_mask != 0 {
                let shift = (3u32.saturating_sub(prev_mask.trailing_zeros())) * 8;
                let high = (dest >> shift) & 0xFF;
                if high == 0x00 || high == 0xFF {
                    dest = src ^ ((1u32 << (32 - shift)) - 1);
                    dest = dest.wrapping_sub(ip);
                }
            }
            let out_bytes = dest.to_le_bytes();
            if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                dst.copy_from_slice(&out_bytes);
            }
            prev_pos = i;
            prev_mask = 0;
            i += 5;
        } else {
            prev_pos = i;
            prev_mask = ((prev_mask << 1) | 1) & 7;
            i += 1;
        }
    }
}

fn decode_lzma2_block(
    stream: &[u8],
    dict_size: usize,
    out: &mut Vec<u8>,
    stream_in_base: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<usize, CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "xz".to_string(),
        reason: msg.to_string(),
    };
    let mut pos = 0usize;
    let mut lzma = Lzma1State::new();
    let mut dict_start = out.len();
    let mut chunks = 0usize;

    while pos < stream.len() && chunks < 1_000_000 {
        chunks += 1;
        let Some(&ctrl) = stream.get(pos) else {
            break;
        };
        pos += 1;
        if ctrl == 0x00 {
            return Ok(pos);
        }

        if ctrl == 0x01 || ctrl == 0x02 {
            if ctrl == 0x01 {
                dict_start = out.len();
                lzma.reset_state();
            }
            let u_minus_1 = r_u16_be(stream, pos).ok_or_else(|| err("truncated lzma2 uncomp"))?;
            pos += 2;
            let u_len = (u_minus_1 as usize) + 1;
            let raw = stream
                .get(pos..pos.saturating_add(u_len))
                .ok_or_else(|| err("truncated lzma2 uncomp body"))?;
            pos += u_len;

            check_bomb_budget(
                "xz",
                stream_in_base.saturating_add(pos),
                out.len().saturating_add(raw.len()),
                total_out_so_far,
                max_total_bytes,
                max_ratio,
            )?;
            out.extend_from_slice(raw);
            continue;
        }

        if (ctrl & 0x80) == 0 {
            return Err(err("invalid lzma2 control byte"));
        }

        let reset_mode = (ctrl >> 5) & 3;
        let u_lo = r_u16_be(stream, pos).ok_or_else(|| err("truncated lzma2 hdr"))?;
        let c_lo = r_u16_be(stream, pos + 2).ok_or_else(|| err("truncated lzma2 hdr"))?;
        pos += 4;
        let uncomp_len = ((((ctrl & 0x1F) as usize) << 16) | (u_lo as usize)) + 1;
        let comp_len = (c_lo as usize) + 1;

        if reset_mode == 3 {
            dict_start = out.len();
        }
        if reset_mode >= 2 {
            let &pbyte = stream.get(pos).ok_or_else(|| err("truncated lzma2 props"))?;
            pos += 1;
            if !lzma.set_props(pbyte) {
                return Err(err("invalid lzma2 props"));
            }
        } else if reset_mode == 1 {
            if !lzma.initialized_props {
                return Err(err("missing lzma2 props"));
            }
            lzma.reset_state();
        }

        let comp_slice = stream
            .get(pos..pos.saturating_add(comp_len))
            .ok_or_else(|| err("truncated lzma2 comp chunk"))?;
        pos += comp_len;

        let expected_after = out.len().saturating_add(uncomp_len);
        check_bomb_budget(
            "xz",
            stream_in_base.saturating_add(pos),
            expected_after,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;

        if !lzma.decode_chunk(comp_slice, out, expected_after, dict_size, dict_start, true) {
            return Err(err("lzma2 chunk decode failed"));
        }
    }
    Err(err("lzma2 block missing terminator"))
}

fn stream_decompress_xz(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "xz".to_string(),
        reason: msg.to_string(),
    };
    if data.get(start..start.saturating_add(6)) != Some(MAGIC_XZ.as_slice()) {
        return Err(err("invalid xz magic"));
    }
    if start.saturating_add(24) > data.len() {
        return Err(err("truncated xz stream"));
    }
    let check_type = data.get(start + 7).copied().unwrap_or(0xFF) & 0x0F;
    let check_size: usize = match check_type {
        0 => 0,
        1 => 4,
        4 => 8,
        10 => 32,
        _ => return Err(err("unsupported xz check type")),
    };

    let mut pos = start + 12;
    let mut out = Vec::new();
    let mut blocks = 0usize;

    while pos < data.len() && blocks < 4096 {
        blocks += 1;
        let Some(&hdr_size_byte) = data.get(pos) else {
            return Err(err("truncated xz block header"));
        };
        if hdr_size_byte == 0x00 {
            // Stream Index reached! Parse exact Index + Footer for seg_end.
            let index_start = pos;
            pos += 1;
            let num_records = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index records"))?;
            if num_records > 100_000 {
                return Err(err("excessive xz index records"));
            }
            for _ in 0..num_records {
                let _unpadded = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index entry"))?;
                let _uncomp = read_xz_vli(data, &mut pos).ok_or_else(|| err("truncated xz index entry"))?;
            }
            // Index padding (0..3 NUL bytes to 4-byte boundary from index_start)
            while !(pos.saturating_sub(index_start)).is_multiple_of(4) {
                let &pad = data.get(pos).ok_or_else(|| err("truncated xz index pad"))?;
                if pad != 0 {
                    return Err(err("non-zero xz index padding"));
                }
                pos += 1;
            }
            // 4-byte Index CRC32 + 12-byte Stream Footer
            let footer_end = pos
                .checked_add(16)
                .ok_or_else(|| err("xz footer overflow"))?;
            if footer_end > data.len() {
                return Err(err("truncated xz stream footer"));
            }
            let footer_magic = data.get(footer_end - 2..footer_end);
            if footer_magic != Some(b"YZ".as_slice()) {
                return Err(err("invalid xz footer magic"));
            }
            pos = footer_end;
            break;
        }

        let hdr_size = (hdr_size_byte as usize + 1) * 4;
        if hdr_size < 8 || pos.saturating_add(hdr_size) > data.len() {
            return Err(err("xz block header out of bounds"));
        }
        let &block_flags = data.get(pos + 1).ok_or_else(|| err("truncated xz block flags"))?;
        let num_filters = ((block_flags & 0x03) as usize) + 1;
        let mut hpos = pos + 2;
        let hdr_end = pos + hdr_size - 4;

        if (block_flags & 0x40) != 0 && read_xz_vli(data, &mut hpos).is_none() {
            return Err(err("truncated xz block comp_size"));
        }
        if (block_flags & 0x80) != 0 {
            let u_sz = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz block uncomp_size"))?;
            let rem = data.len().saturating_sub(start);
            check_bomb_budget(
                "xz",
                rem,
                u_sz.min(usize::MAX as u64) as usize,
                total_out_so_far.saturating_add(out.len()),
                max_total_bytes,
                max_ratio,
            )?;
        }

        let mut lzma2_dict_size: Option<usize> = None;
        let mut x86_bcj_start: Option<u32> = None;
        for _ in 0..num_filters {
            if hpos >= hdr_end {
                return Err(err("truncated xz filter chain"));
            }
            let fid = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz filter id"))?;
            let plen = read_xz_vli(data, &mut hpos).ok_or_else(|| err("truncated xz filter plen"))? as usize;
            if hpos.saturating_add(plen) > hdr_end {
                return Err(err("xz filter props out of bounds"));
            }
            if fid == 0x21 && plen == 1 {
                if let Some(&prop) = data.get(hpos) {
                    let bits = prop & 0x3F;
                    let ds = if bits >= 40 {
                        64 * 1024 * 1024
                    } else {
                        ((2usize | ((bits & 1) as usize)) << ((bits / 2) + 11))
                            .clamp(4096, 64 * 1024 * 1024)
                    };
                    lzma2_dict_size = Some(ds);
                }
            } else if fid == 0x04 {
                let off = if plen == 4 {
                    r_u32_le(data, hpos).unwrap_or(0)
                } else {
                    0
                };
                x86_bcj_start = Some(off);
            }
            hpos += plen;
        }

        let dict_size = lzma2_dict_size.ok_or_else(|| err("xz block missing LZMA2 filter"))?;
        let body_start = pos + hdr_size;
        let block_body = data.get(body_start..).ok_or_else(|| err("truncated xz block body"))?;
        let block_out_start = out.len();

        let consumed = decode_lzma2_block(
            block_body,
            dict_size,
            &mut out,
            body_start.saturating_sub(start),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;

        if let Some(bcj_off) = x86_bcj_start {
            if let Some(blk_slice) = out.get_mut(block_out_start..) {
                apply_x86_bcj_decode(blk_slice, bcj_off);
            }
        }

        if let Some(produced) = out.get(block_out_start..) {
            for chunk in produced.chunks(DECOMP_CHUNK_SIZE) {
                on_chunk(chunk);
            }
        }

        let padded = (consumed.saturating_add(3)) & !3;
        let next = body_start
            .checked_add(padded)
            .and_then(|p| p.checked_add(check_size))
            .ok_or_else(|| err("xz block next offset overflow"))?;
        if next <= pos || next > data.len() {
            return Err(err("xz block end out of bounds"));
        }
        pos = next;
    }

    Ok((pos, out.len()))
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust Zstandard (RFC 8878) Single-Frame Boundary + Decoder
// ---------------------------------------------------------------------------

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

const ZSTD_LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1,
    1, -1, -1, -1, -1,
];
const ZSTD_OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const ZSTD_ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const ZSTD_LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const ZSTD_LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ZSTD_ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ZSTD_ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

/// Pre-scan a single RFC 8878 Zstandard frame (or skippable frame) to find exact end offset,
/// declared content size, and total RLE expansion before allocating decompression buffers.
pub fn parse_zstd_frame_boundary(
    data: &[u8],
    start: usize,
) -> Result<(usize, Option<u64>, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let magic = r_u32_le(data, start).ok_or_else(|| err("truncated zstd magic"))?;
    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
        let skip_sz = r_u32_le(data, start + 4).ok_or_else(|| err("truncated zstd skippable"))? as usize;
        let end = start
            .checked_add(8)
            .and_then(|p| p.checked_add(skip_sz))
            .ok_or_else(|| err("zstd skippable overflow"))?;
        if end > data.len() {
            return Err(err("zstd skippable exceeds buffer"));
        }
        return Ok((end, Some(0), 0));
    }
    if magic != ZSTD_MAGIC {
        return Err(err("unexpected zstd magic"));
    }
    let &fhd = data.get(start + 4).ok_or_else(|| err("truncated zstd FHD"))?;
    let fcs_flag = (fhd >> 6) & 3;
    let single_seg = ((fhd >> 5) & 1) != 0;
    let reserved = (fhd >> 3) & 1;
    let has_checksum = ((fhd >> 2) & 1) != 0;
    let dict_id_flag = fhd & 3;
    if reserved != 0 {
        return Err(err("zstd reserved header bit set"));
    }
    let mut pos = start + 5;
    if !single_seg {
        pos += 1;
    }
    let dict_id_len: usize = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 0,
    };
    pos = pos.saturating_add(dict_id_len);
    let fcs_size: usize = match (fcs_flag, single_seg) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => 0,
    };
    if pos.saturating_add(fcs_size) > data.len() {
        return Err(err("truncated zstd frame header"));
    }
    let declared_fcs: Option<u64> = match fcs_size {
        0 => None,
        1 => data.get(pos).map(|&b| b as u64),
        2 => r_u16_le(data, pos).map(|v| (v as u64) + 256),
        4 => r_u32_le(data, pos).map(|v| v as u64),
        8 => r_u64_le(data, pos),
        _ => None,
    };
    pos += fcs_size;

    let mut rle_expanded = 0usize;
    let mut blocks = 0usize;
    loop {
        blocks += 1;
        if blocks > 1_000_000 {
            return Err(err("zstd block count limit exceeded"));
        }
        let (Some(&h0), Some(&h1), Some(&h2)) =
            (data.get(pos), data.get(pos + 1), data.get(pos + 2))
        else {
            return Err(err("truncated zstd block header"));
        };
        pos += 3;
        let bh = (h0 as u32) | ((h1 as u32) << 8) | ((h2 as u32) << 16);
        let last_block = (bh & 1) != 0;
        let block_type = (bh >> 1) & 3;
        let block_size = (bh >> 3) as usize;
        let payload_len = match block_type {
            0 | 2 => block_size,
            1 => {
                rle_expanded = rle_expanded.saturating_add(block_size);
                1
            }
            _ => return Err(err("reserved zstd block type 3")),
        };
        pos = pos
            .checked_add(payload_len)
            .ok_or_else(|| err("zstd block overflow"))?;
        if pos > data.len() {
            return Err(err("zstd block payload exceeds buffer"));
        }
        if last_block {
            break;
        }
    }

    if has_checksum {
        pos = pos
            .checked_add(4)
            .ok_or_else(|| err("zstd checksum overflow"))?;
        if pos > data.len() {
            return Err(err("truncated zstd content checksum"));
        }
    }
    Ok((pos, declared_fcs, rle_expanded))
}

#[derive(Clone, Copy, Default)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

#[derive(Clone)]
struct FseTable {
    acc_log: u8,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn from_rle(sym: u8) -> Self {
        Self {
            acc_log: 0,
            entries: vec![FseEntry {
                symbol: sym,
                num_bits: 0,
                baseline: 0,
            }],
        }
    }

    fn build(acc_log: u8, norm: &[i16]) -> Option<Self> {
        if acc_log > 9 || norm.is_empty() || norm.len() > 256 {
            return None;
        }
        let sz = 1usize << (acc_log as usize);
        let mask = sz - 1;
        let step = (sz >> 1) + (sz >> 3) + 3;

        let mut table_sym = vec![0u8; sz];
        let mut sym_next = vec![0u16; norm.len()];
        let mut high_thresh = sz;

        for (s, &p) in norm.iter().enumerate() {
            if p == -1 {
                high_thresh = high_thresh.checked_sub(1)?;
                if let Some(slot) = table_sym.get_mut(high_thresh) {
                    *slot = s as u8;
                }
                if let Some(sn) = sym_next.get_mut(s) {
                    *sn = 1;
                }
            }
        }

        let mut pos = 0usize;
        for (s, &p) in norm.iter().enumerate() {
            if p > 0 {
                if let Some(sn) = sym_next.get_mut(s) {
                    *sn = p as u16;
                }
                for _ in 0..(p as usize) {
                    if let Some(slot) = table_sym.get_mut(pos) {
                        *slot = s as u8;
                    }
                    let mut guard = 0usize;
                    loop {
                        pos = (pos + step) & mask;
                        guard += 1;
                        if pos < high_thresh || guard > sz {
                            break;
                        }
                    }
                    if guard > sz {
                        return None;
                    }
                }
            }
        }
        if pos != 0 {
            return None;
        }

        let mut entries = Vec::with_capacity(sz);
        for &sym in &table_sym {
            let s_idx = sym as usize;
            let next_st = *sym_next.get(s_idx)?;
            if next_st == 0 {
                return None;
            }
            if let Some(sn) = sym_next.get_mut(s_idx) {
                *sn = next_st.wrapping_add(1);
            }
            let high_bit = 15u32.saturating_sub(next_st.leading_zeros());
            if high_bit > acc_log as u32 {
                return None;
            }
            let nb_bits = (acc_log as u32) - high_bit;
            let baseline = ((next_st as usize) << nb_bits).checked_sub(sz)?;
            entries.push(FseEntry {
                symbol: sym,
                num_bits: nb_bits as u8,
                baseline: baseline as u16,
            });
        }
        Some(Self { acc_log, entries })
    }

    fn read_from_stream(data: &[u8], max_sym: usize, max_log: u8) -> Option<(Self, usize)> {
        if data.is_empty() {
            return None;
        }
        let mut bit_pos: usize = 0;
        let total_bits = data.len().saturating_mul(8);

        let peek_bits = |bp: usize, n: usize| -> u32 {
            if n == 0 {
                return 0;
            }
            let byte_idx = bp >> 3;
            let bit_off = bp & 7;
            let mut raw = 0u64;
            for k in 0..4usize {
                if let Some(&b) = data.get(byte_idx + k) {
                    raw |= (b as u64) << (k * 8);
                }
            }
            let mask = if n >= 32 {
                u32::MAX as u64
            } else {
                (1u64 << n) - 1
            };
            ((raw >> bit_off) & mask) as u32
        };

        if total_bits < 4 {
            return None;
        }
        let acc_log = (peek_bits(bit_pos, 4) as u8) + 5;
        bit_pos += 4;
        if acc_log > max_log {
            return None;
        }

        let mut remaining: i32 = (1i32 << (acc_log as u32)) + 1;
        let mut threshold: i32 = 1i32 << (acc_log as u32);
        let mut nb_bits: usize = (acc_log as usize) + 1;
        let mut norm = vec![0i16; max_sym + 1];
        let mut sym: usize = 0;
        let mut prev_zero = false;

        while remaining > 1 && sym <= max_sym {
            if prev_zero {
                loop {
                    if bit_pos + 2 > total_bits {
                        return None;
                    }
                    let rep = peek_bits(bit_pos, 2) as usize;
                    bit_pos += 2;
                    sym = sym.saturating_add(rep);
                    if sym > max_sym {
                        return None;
                    }
                    if rep < 3 {
                        break;
                    }
                }
                prev_zero = false;
            }

            if bit_pos + nb_bits.saturating_sub(1) > total_bits {
                return None;
            }
            let max_v = 2 * threshold - 1 - remaining;
            let low = peek_bits(bit_pos, nb_bits - 1) as i32;
            let count = if low < max_v {
                bit_pos += nb_bits - 1;
                low
            } else {
                if bit_pos + nb_bits > total_bits {
                    return None;
                }
                let mut full = peek_bits(bit_pos, nb_bits) as i32;
                bit_pos += nb_bits;
                if full >= threshold {
                    full -= max_v;
                }
                full
            };

            let prob = count - 1;
            if let Some(slot) = norm.get_mut(sym) {
                *slot = prob as i16;
            }
            sym += 1;

            if prob == 0 {
                prev_zero = true;
            } else if prob == -1 {
                remaining -= 1;
            } else {
                remaining -= prob;
            }
            if remaining < 1 {
                return None;
            }
            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return None;
        }
        let consumed = bit_pos.div_ceil(8);
        if consumed > data.len() {
            return None;
        }
        let tbl = Self::build(acc_log, norm.get(..sym)?)?;
        Some((tbl, consumed))
    }
}

struct ZstdRevBits<'a> {
    data: &'a [u8],
    bits_left: usize,
}

impl<'a> ZstdRevBits<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let &last = data.last()?;
        if last == 0 {
            return None;
        }
        let top_bit = 7 - (last.leading_zeros() as usize);
        let bits_left = (data.len() - 1) * 8 + top_bit;
        Some(Self { data, bits_left })
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.bits_left
    }

    #[inline]
    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if n > 32 || n > self.bits_left {
            return None;
        }
        let start_bit = self.bits_left - n;
        self.bits_left = start_bit;
        let byte_idx = start_bit >> 3;
        let bit_off = start_bit & 7;
        let mut raw = 0u64;
        for k in 0..5usize {
            if let Some(&b) = self.data.get(byte_idx + k) {
                raw |= (b as u64) << (k * 8);
            }
        }
        let mask = if n == 32 {
            u32::MAX as u64
        } else {
            (1u64 << n) - 1
        };
        Some(((raw >> bit_off) & mask) as u32)
    }

    #[inline]
    fn peek_padded(&self, n: usize) -> usize {
        if n == 0 || self.bits_left == 0 {
            return 0;
        }
        let avail = n.min(self.bits_left);
        let start_bit = self.bits_left - avail;
        let byte_idx = start_bit >> 3;
        let bit_off = start_bit & 7;
        let mut raw = 0u64;
        for k in 0..4usize {
            if let Some(&b) = self.data.get(byte_idx + k) {
                raw |= (b as u64) << (k * 8);
            }
        }
        let mask = (1u64 << avail) - 1;
        let val = ((raw >> bit_off) & mask) as usize;
        val << (n - avail)
    }

    #[inline]
    fn consume(&mut self, n: usize) -> bool {
        if n > self.bits_left {
            return false;
        }
        self.bits_left -= n;
        true
    }
}

#[derive(Clone)]
struct ZstdHuffTable {
    max_bits: usize,
    table: Vec<(u8, u8)>,
}

impl ZstdHuffTable {
    fn from_weights(raw_weights: &[u8]) -> Option<Self> {
        if raw_weights.is_empty() || raw_weights.len() > 255 {
            return None;
        }
        let mut weight_sum: u32 = 0;
        for &w in raw_weights {
            if w > 11 {
                return None;
            }
            if w > 0 {
                weight_sum = weight_sum.checked_add(1u32 << (w - 1))?;
            }
        }
        if weight_sum == 0 {
            return None;
        }
        let max_bits = (32 - weight_sum.leading_zeros()) as usize;
        if max_bits == 0 || max_bits > 11 {
            return None;
        }
        let total_space = 1u32 << max_bits;
        let leftover = total_space.checked_sub(weight_sum)?;
        if leftover == 0 || !leftover.is_power_of_two() {
            return None;
        }
        let last_weight = (leftover.trailing_zeros() as u8) + 1;

        let mut weights = Vec::with_capacity(raw_weights.len() + 1);
        weights.extend_from_slice(raw_weights);
        weights.push(last_weight);

        let mut rank_count = [0usize; 13];
        for &w in &weights {
            if let Some(rc) = rank_count.get_mut(w as usize) {
                *rc += 1;
            }
        }

        let mut rank_idx = [0usize; 13];
        let mut cur = 0usize;
        for w in 1..=max_bits {
            if let Some(ri) = rank_idx.get_mut(w) {
                *ri = cur;
            }
            let cnt = rank_count.get(w).copied().unwrap_or(0);
            cur = cur.saturating_add(cnt << (w - 1));
        }
        if cur != (1usize << max_bits) {
            return None;
        }

        let mut table = vec![(0u8, 0u8); 1usize << max_bits];
        for (sym, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let wu = w as usize;
            let nbits = (max_bits + 1).checked_sub(wu)? as u8;
            let span = 1usize << (wu - 1);
            let start = rank_idx.get(wu).copied()?;
            let end = start.checked_add(span)?;
            if let Some(slice) = table.get_mut(start..end) {
                for slot in slice {
                    *slot = (sym as u8, nbits);
                }
            } else {
                return None;
            }
            if let Some(ri) = rank_idx.get_mut(wu) {
                *ri = end;
            }
        }
        Some(Self { max_bits, table })
    }

    fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let &hdr = data.first()?;
        if hdr >= 128 {
            let num_w = (hdr - 127) as usize;
            let nbytes = num_w.div_ceil(2);
            let body = data.get(1..1 + nbytes)?;
            let mut weights = Vec::with_capacity(num_w);
            for &b in body {
                weights.push(b >> 4);
                if weights.len() < num_w {
                    weights.push(b & 0x0F);
                }
            }
            let tbl = Self::from_weights(&weights)?;
            Some((tbl, 1 + nbytes))
        } else {
            let comp_sz = hdr as usize;
            let stream = data.get(1..1 + comp_sz)?;
            let (fse, hdr_sz) = FseTable::read_from_stream(stream, 12, 6)?;
            let bit_slice = stream.get(hdr_sz..)?;
            let mut rbr = ZstdRevBits::new(bit_slice)?;
            let mut st1 = rbr.read_bits(fse.acc_log as usize)? as usize;
            let mut st2 = rbr.read_bits(fse.acc_log as usize)? as usize;
            let mut weights = Vec::with_capacity(256);

            loop {
                if weights.len() >= 255 {
                    return None;
                }
                let e1 = *fse.entries.get(st1)?;
                weights.push(e1.symbol);
                if rbr.remaining() < e1.num_bits as usize {
                    let e2 = *fse.entries.get(st2)?;
                    weights.push(e2.symbol);
                    break;
                }
                let b1 = rbr.read_bits(e1.num_bits as usize)? as usize;
                st1 = (e1.baseline as usize) + b1;

                if weights.len() >= 255 {
                    return None;
                }
                let e2 = *fse.entries.get(st2)?;
                weights.push(e2.symbol);
                if rbr.remaining() < e2.num_bits as usize {
                    let e1_fin = *fse.entries.get(st1)?;
                    weights.push(e1_fin.symbol);
                    break;
                }
                let b2 = rbr.read_bits(e2.num_bits as usize)? as usize;
                st2 = (e2.baseline as usize) + b2;
            }
            let tbl = Self::from_weights(&weights)?;
            Some((tbl, 1 + comp_sz))
        }
    }

    fn decode_stream(&self, stream: &[u8], out: &mut Vec<u8>, max_emit: usize) -> bool {
        let Some(mut rbr) = ZstdRevBits::new(stream) else {
            return false;
        };
        let mut produced = 0usize;
        while rbr.remaining() > 0 && produced < max_emit {
            let idx = rbr.peek_padded(self.max_bits);
            let Some(&(sym, nbits)) = self.table.get(idx) else {
                return false;
            };
            if nbits == 0 || !rbr.consume(nbits as usize) {
                return false;
            }
            out.push(sym);
            produced += 1;
        }
        rbr.remaining() == 0
    }
}

struct ZstdFrameState {
    huff: Option<ZstdHuffTable>,
    ll_tbl: Option<FseTable>,
    of_tbl: Option<FseTable>,
    ml_tbl: Option<FseTable>,
    rep0: usize,
    rep1: usize,
    rep2: usize,
}

impl ZstdFrameState {
    fn new() -> Self {
        Self {
            huff: None,
            ll_tbl: None,
            of_tbl: None,
            ml_tbl: None,
            rep0: 1,
            rep1: 4,
            rep2: 8,
        }
    }
}

struct ZstdSeqTableSpec<'a> {
    default_dist: &'a [i16],
    default_log: u8,
    max_sym: usize,
    max_log: u8,
}

fn zstd_select_seq_table(
    mode: u8,
    prev: &Option<FseTable>,
    spec: &ZstdSeqTableSpec<'_>,
    stream: &[u8],
    pos: &mut usize,
) -> Option<FseTable> {
    match mode {
        0 => FseTable::build(spec.default_log, spec.default_dist),
        1 => {
            let &sym = stream.get(*pos)?;
            *pos += 1;
            if (sym as usize) > spec.max_sym {
                return None;
            }
            Some(FseTable::from_rle(sym))
        }
        2 => {
            let slice = stream.get(*pos..)?;
            let (tbl, consumed) = FseTable::read_from_stream(slice, spec.max_sym, spec.max_log)?;
            *pos += consumed;
            Some(tbl)
        }
        3 => prev.clone(),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn zstd_decode_compressed_block(
    block: &[u8],
    state: &mut ZstdFrameState,
    out: &mut Vec<u8>,
    frame_comp_len: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
) -> Result<(), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let &b0 = block.first().ok_or_else(|| err("empty zstd block"))?;
    let lit_type = b0 & 3;
    let size_fmt = (b0 >> 2) & 3;
    let mut pos: usize;
    let mut literals: Vec<u8> = Vec::new();

    match lit_type {
        0 | 1 => {
            let regen_size: usize = match size_fmt {
                0 | 2 => {
                    pos = 1;
                    (b0 >> 3) as usize
                }
                1 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_lit"))?;
                    pos = 2;
                    ((u16::from_le_bytes([b0, b1]) >> 4) & 0x0FFF) as usize
                }
                3 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_lit"))?;
                    let b2 = *block.get(2).ok_or_else(|| err("trunc_lit"))?;
                    pos = 3;
                    (((b0 as usize) | ((b1 as usize) << 8) | ((b2 as usize) << 16)) >> 4) & 0xFFFFF
                }
                _ => return Err(err("bad_lit_fmt")),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(err("lit_too_large"));
            }
            if lit_type == 0 {
                let slice = block
                    .get(pos..pos.saturating_add(regen_size))
                    .ok_or_else(|| err("trunc_raw_lit"))?;
                literals.extend_from_slice(slice);
                pos += regen_size;
            } else {
                let &fill = block.get(pos).ok_or_else(|| err("trunc_rle_lit"))?;
                pos += 1;
                literals.resize(regen_size, fill);
            }
        }
        2 | 3 => {
            let (num_streams, regen_size, comp_size) = match size_fmt {
                0 | 1 => {
                    let b1 = *block.get(1).ok_or_else(|| err("trunc_huff_hdr"))? as u32;
                    let b2 = *block.get(2).ok_or_else(|| err("trunc_huff_hdr"))? as u32;
                    pos = 3;
                    let v = ((b0 as u32) | (b1 << 8) | (b2 << 16)) >> 4;
                    let rs = (v & 0x3FF) as usize;
                    let cs = ((v >> 10) & 0x3FF) as usize;
                    (if size_fmt == 0 { 1usize } else { 4usize }, rs, cs)
                }
                2 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| err("trunc_huff_hdr"))?;
                    pos = 4;
                    let v = raw >> 4;
                    let rs = (v & 0x3FFF) as usize;
                    let cs = ((v >> 14) & 0x3FFF) as usize;
                    (4usize, rs, cs)
                }
                3 => {
                    let raw = r_u32_le(block, 0).ok_or_else(|| err("trunc_huff_hdr"))? as u64;
                    let b4 = *block.get(4).ok_or_else(|| err("trunc_huff_hdr"))? as u64;
                    pos = 5;
                    let v = (raw | (b4 << 32)) >> 4;
                    let rs = (v & 0x3FFFF) as usize;
                    let cs = ((v >> 18) & 0x3FFFF) as usize;
                    (4usize, rs, cs)
                }
                _ => return Err(err("bad_huff_fmt")),
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(err("lit_too_large"));
            }
            let comp_end = pos.checked_add(comp_size).ok_or_else(|| err("lit_ovf"))?;
            let comp_slice = block
                .get(pos..comp_end)
                .ok_or_else(|| err("trunc_comp_lit"))?;
            pos = comp_end;

            let data_start = if lit_type == 2 {
                let (tbl, used) = ZstdHuffTable::parse(comp_slice).ok_or_else(|| err("bad_huff_tbl"))?;
                state.huff = Some(tbl);
                used
            } else {
                0
            };
            let huff = state.huff.as_ref().ok_or_else(|| err("missing_huff_tbl"))?;
            let streams_buf = comp_slice
                .get(data_start..)
                .ok_or_else(|| err("trunc_huff_streams"))?;

            literals.reserve(regen_size);
            if num_streams == 1 {
                if !huff.decode_stream(streams_buf, &mut literals, regen_size)
                    || literals.len() != regen_size
                {
                    return Err(err("huff_1s_fail"));
                }
            } else {
                let s1 = r_u16_le(streams_buf, 0).ok_or_else(|| err("trunc_jt"))? as usize;
                let s2 = r_u16_le(streams_buf, 2).ok_or_else(|| err("trunc_jt"))? as usize;
                let s3 = r_u16_le(streams_buf, 4).ok_or_else(|| err("trunc_jt"))? as usize;
                let o1 = 6usize;
                let o2 = o1.checked_add(s1).ok_or_else(|| err("jt_ovf"))?;
                let o3 = o2.checked_add(s2).ok_or_else(|| err("jt_ovf"))?;
                let o4 = o3.checked_add(s3).ok_or_else(|| err("jt_ovf"))?;
                if o4 > streams_buf.len() {
                    return Err(err("jt_oob"));
                }
                let q = regen_size.div_ceil(4);
                let s4_max = regen_size.saturating_sub(q.saturating_mul(3));
                let parts = [
                    (streams_buf.get(o1..o2), q),
                    (streams_buf.get(o2..o3), q),
                    (streams_buf.get(o3..o4), q),
                    (streams_buf.get(o4..), s4_max),
                ];
                for (sl_opt, lim) in parts {
                    let sl = sl_opt.ok_or_else(|| err("jt_slice"))?;
                    if !huff.decode_stream(sl, &mut literals, lim) {
                        return Err(err("huff_4s_fail"));
                    }
                }
                if literals.len() != regen_size {
                    return Err(err("huff_4s_len"));
                }
            }
        }
        _ => return Err(err("bad_lit_type")),
    }

    let &s0 = block.get(pos).ok_or_else(|| err("trunc_seq_cnt"))?;
    pos += 1;
    let num_seq: usize = if s0 == 0 {
        0
    } else if s0 < 128 {
        s0 as usize
    } else if s0 < 255 {
        let &s1 = block.get(pos).ok_or_else(|| err("trunc_seq_cnt"))?;
        pos += 1;
        (((s0 as usize) - 128) << 8) + (s1 as usize)
    } else {
        let lo = r_u16_le(block, pos).ok_or_else(|| err("trunc_seq_cnt"))? as usize;
        pos += 2;
        lo + 0x7F00
    };

    if num_seq == 0 {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            out.len().saturating_add(literals.len()),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(&literals);
        return Ok(());
    }

    let &modes = block.get(pos).ok_or_else(|| err("trunc_modes"))?;
    pos += 1;
    if (modes & 3) != 0 {
        return Err(err("bad_mode_reserved"));
    }
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let ll_tbl = zstd_select_seq_table(
        ll_mode,
        &state.ll_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_LL_DEFAULT_DIST,
            default_log: 6,
            max_sym: 35,
            max_log: 9,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| err("bad_ll_tbl"))?;
    let of_tbl = zstd_select_seq_table(
        of_mode,
        &state.of_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_OF_DEFAULT_DIST,
            default_log: 5,
            max_sym: 31,
            max_log: 8,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| err("bad_of_tbl"))?;
    let ml_tbl = zstd_select_seq_table(
        ml_mode,
        &state.ml_tbl,
        &ZstdSeqTableSpec {
            default_dist: &ZSTD_ML_DEFAULT_DIST,
            default_log: 6,
            max_sym: 52,
            max_log: 9,
        },
        block,
        &mut pos,
    )
    .ok_or_else(|| err("bad_ml_tbl"))?;

    state.ll_tbl = Some(ll_tbl);
    state.of_tbl = Some(of_tbl);
    state.ml_tbl = Some(ml_tbl);

    let ll_ref = state.ll_tbl.as_ref().ok_or_else(|| err("no_ll"))?;
    let of_ref = state.of_tbl.as_ref().ok_or_else(|| err("no_of"))?;
    let ml_ref = state.ml_tbl.as_ref().ok_or_else(|| err("no_ml"))?;

    let seq_bits = block.get(pos..).ok_or_else(|| err("trunc_seq_bits"))?;
    let mut rbr = ZstdRevBits::new(seq_bits).ok_or_else(|| err("bad_seq_rbr"))?;

    let mut ll_st = rbr.read_bits(ll_ref.acc_log as usize).ok_or_else(|| err("init_ll"))? as usize;
    let mut of_st = rbr.read_bits(of_ref.acc_log as usize).ok_or_else(|| err("init_of"))? as usize;
    let mut ml_st = rbr.read_bits(ml_ref.acc_log as usize).ok_or_else(|| err("init_ml"))? as usize;

    let mut lit_pos = 0usize;

    for i in 0..num_seq {
        let ll_e = *ll_ref.entries.get(ll_st).ok_or_else(|| err("ll_st_oob"))?;
        let of_e = *of_ref.entries.get(of_st).ok_or_else(|| err("of_st_oob"))?;
        let ml_e = *ml_ref.entries.get(ml_st).ok_or_else(|| err("ml_st_oob"))?;

        let of_code = of_e.symbol as usize;
        if of_code > 31 {
            return Err(err("of_code_oob"));
        }
        let of_extra = rbr.read_bits(of_code).ok_or_else(|| err("of_extra"))? as usize;
        let of_val = (1usize << of_code).saturating_add(of_extra);

        let ml_code = ml_e.symbol as usize;
        let ml_base = *ZSTD_ML_BASE.get(ml_code).ok_or_else(|| err("ml_code_oob"))? as usize;
        let ml_nb = *ZSTD_ML_BITS.get(ml_code).ok_or_else(|| err("ml_bits_oob"))? as usize;
        let ml_extra = rbr.read_bits(ml_nb).ok_or_else(|| err("ml_extra"))? as usize;
        let ml = ml_base.saturating_add(ml_extra);

        let ll_code = ll_e.symbol as usize;
        let ll_base = *ZSTD_LL_BASE.get(ll_code).ok_or_else(|| err("ll_code_oob"))? as usize;
        let ll_nb = *ZSTD_LL_BITS.get(ll_code).ok_or_else(|| err("ll_bits_oob"))? as usize;
        let ll_extra = rbr.read_bits(ll_nb).ok_or_else(|| err("ll_extra"))? as usize;
        let ll = ll_base.saturating_add(ll_extra);

        if i + 1 < num_seq {
            let ll_b = rbr.read_bits(ll_e.num_bits as usize).ok_or_else(|| err("ll_upd"))? as usize;
            let ml_b = rbr.read_bits(ml_e.num_bits as usize).ok_or_else(|| err("ml_upd"))? as usize;
            let of_b = rbr.read_bits(of_e.num_bits as usize).ok_or_else(|| err("of_upd"))? as usize;
            ll_st = (ll_e.baseline as usize) + ll_b;
            ml_st = (ml_e.baseline as usize) + ml_b;
            of_st = (of_e.baseline as usize) + of_b;
        }

        let offset = if of_val > 3 {
            let off = of_val - 3;
            state.rep2 = state.rep1;
            state.rep1 = state.rep0;
            state.rep0 = off;
            off
        } else {
            let rep_idx = if ll == 0 { of_val } else { of_val - 1 };
            match rep_idx {
                0 => state.rep0,
                1 => {
                    std::mem::swap(&mut state.rep0, &mut state.rep1);
                    state.rep0
                }
                2 => {
                    let off = state.rep2;
                    state.rep2 = state.rep1;
                    state.rep1 = state.rep0;
                    state.rep0 = off;
                    off
                }
                3 => {
                    let off = state
                        .rep0
                        .checked_sub(1)
                        .filter(|&v| v > 0)
                        .ok_or_else(|| err("rep0_zero"))?;
                    state.rep2 = state.rep1;
                    state.rep1 = state.rep0;
                    state.rep0 = off;
                    off
                }
                _ => return Err(err("rep_idx_oob")),
            }
        };

        let lit_end = lit_pos.checked_add(ll).ok_or_else(|| err("lit_pos_ovf"))?;
        let lit_slice = literals.get(lit_pos..lit_end).ok_or_else(|| err("lit_oob"))?;
        lit_pos = lit_end;

        let after_seq = out.len().saturating_add(ll).saturating_add(ml);
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            after_seq,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(lit_slice);

        if !copy_match_overlap(out, offset, ml) {
            return Err(err("match_off_oob"));
        }
    }

    if lit_pos < literals.len() {
        let tail = literals.get(lit_pos..).unwrap_or(&[]);
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            out.len().saturating_add(tail.len()),
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
        out.extend_from_slice(tail);
    }
    Ok(())
}

fn stream_decompress_zstd(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "zstd".to_string(),
        reason: msg.to_string(),
    };
    let (frame_end, declared_fcs, rle_expanded) = parse_zstd_frame_boundary(data, start)?;
    let frame_comp_len = frame_end.saturating_sub(start);

    // Instant pre-decode bomb check on declared FCS & RLE blocks (< 1 ms)
    if let Some(fcs) = declared_fcs {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            fcs.min(usize::MAX as u64) as usize,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
    }
    if rle_expanded > 0 {
        check_bomb_budget(
            "zstd",
            frame_comp_len,
            rle_expanded,
            total_out_so_far,
            max_total_bytes,
            max_ratio,
        )?;
    }

    let magic = r_u32_le(data, start).ok_or_else(|| err("truncated zstd magic"))?;
    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
        return Ok((frame_end, 0));
    }

    let &fhd = data.get(start + 4).ok_or_else(|| err("truncated zstd FHD"))?;
    let fcs_flag = (fhd >> 6) & 3;
    let single_seg = ((fhd >> 5) & 1) != 0;
    let dict_id_flag = fhd & 3;
    let mut pos = start + 5;
    if !single_seg {
        pos += 1;
    }
    let dict_id_len: usize = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 0,
    };
    if dict_id_len > 0 {
        let did = data.get(pos..pos + dict_id_len).ok_or_else(|| err("trunc dict id"))?;
        if did.iter().any(|&b| b != 0) {
            return Err(err("external zstd dictionary required"));
        }
        pos += dict_id_len;
    }
    let fcs_size: usize = match (fcs_flag, single_seg) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => 0,
    };
    pos += fcs_size;

    let init_cap = declared_fcs
        .map(|f| (f as usize).min(4 * 1024 * 1024))
        .unwrap_or(65_536);
    let mut out = Vec::with_capacity(init_cap);
    let mut fstate = ZstdFrameState::new();

    loop {
        let (Some(&h0), Some(&h1), Some(&h2)) =
            (data.get(pos), data.get(pos + 1), data.get(pos + 2))
        else {
            return Err(err("truncated zstd block header"));
        };
        pos += 3;
        let bhdr = (h0 as u32) | ((h1 as u32) << 8) | ((h2 as u32) << 16);
        let last_block = (bhdr & 1) != 0;
        let block_type = (bhdr >> 1) & 3;
        let block_size = (bhdr >> 3) as usize;
        if block_size > ZSTD_MAX_BLOCK_SIZE {
            return Err(err("zstd block exceeds 128 KiB"));
        }

        let prev_len = out.len();
        match block_type {
            0 => {
                let raw = data
                    .get(pos..pos.saturating_add(block_size))
                    .ok_or_else(|| err("truncated zstd raw block"))?;
                pos += block_size;
                check_bomb_budget(
                    "zstd",
                    frame_comp_len,
                    out.len().saturating_add(raw.len()),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                out.extend_from_slice(raw);
            }
            1 => {
                let &fill = data.get(pos).ok_or_else(|| err("truncated zstd rle block"))?;
                pos += 1;
                check_bomb_budget(
                    "zstd",
                    frame_comp_len,
                    out.len().saturating_add(block_size),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                out.resize(out.len().saturating_add(block_size), fill);
            }
            2 => {
                let cblock = data
                    .get(pos..pos.saturating_add(block_size))
                    .ok_or_else(|| err("truncated zstd compressed block"))?;
                pos += block_size;
                zstd_decode_compressed_block(
                    cblock,
                    &mut fstate,
                    &mut out,
                    frame_comp_len,
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
            }
            _ => return Err(err("reserved zstd block type 3")),
        }

        if let Some(produced) = out.get(prev_len..) {
            for chunk in produced.chunks(DECOMP_CHUNK_SIZE) {
                on_chunk(chunk);
            }
        }

        if last_block {
            break;
        }
    }

    Ok((frame_end, out.len()))
}

// ---------------------------------------------------------------------------
// 5. Pure-Rust BZip2 (`BZh1..9`) Bounded Decoder
// ---------------------------------------------------------------------------

struct Bz2BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> Bz2BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn fill(&mut self, need: u32) -> bool {
        while self.bit_cnt < need {
            let Some(&b) = self.data.get(self.byte_pos) else {
                break;
            };
            self.bit_buf = (self.bit_buf << 8) | (b as u64);
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        self.bit_cnt >= need
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if !self.fill(n) {
            return None;
        }
        self.bit_cnt -= n;
        let mask = if n == 32 {
            u32::MAX as u64
        } else {
            (1u64 << n) - 1
        };
        Some(((self.bit_buf >> self.bit_cnt) & mask) as u32)
    }

    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        self.read_bits(1)
    }

    fn bytes_consumed(&self) -> usize {
        self.byte_pos.saturating_sub((self.bit_cnt / 8) as usize)
    }
}

struct Bz2HuffTable {
    min_len: usize,
    max_len: usize,
    limit: [i32; 22],
    base: [i32; 22],
    perm: [u16; 258],
}

impl Bz2HuffTable {
    fn build(lengths: &[u8]) -> Option<Self> {
        let alpha_size = lengths.len();
        if alpha_size == 0 || alpha_size > 258 {
            return None;
        }
        let mut min_len = 20usize;
        let mut max_len = 1usize;
        for &l in lengths {
            let lu = l as usize;
            if lu == 0 || lu > 20 {
                return None;
            }
            if lu < min_len {
                min_len = lu;
            }
            if lu > max_len {
                max_len = lu;
            }
        }
        let mut perm = [0u16; 258];
        let mut pp = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len {
                    if let Some(slot) = perm.get_mut(pp) {
                        *slot = sym as u16;
                        pp += 1;
                    }
                }
            }
        }
        let mut base = [0i32; 22];
        let mut limit = [0i32; 22];
        for &l in lengths {
            if let Some(slot) = base.get_mut((l as usize) + 1) {
                *slot += 1;
            }
        }
        let mut acc = 0i32;
        for slot in &mut base {
            acc += *slot;
            *slot = acc;
        }
        let mut vec = 0i32;
        for i in min_len..=max_len {
            let b_next = base.get(i + 1).copied().unwrap_or(0);
            let b_cur = base.get(i).copied().unwrap_or(0);
            vec += b_next - b_cur;
            if let Some(slot) = limit.get_mut(i) {
                *slot = vec - 1;
            }
            vec <<= 1;
        }
        for i in (min_len + 1)..=max_len {
            let prev_lim = limit.get(i - 1).copied().unwrap_or(0);
            if let Some(slot) = base.get_mut(i) {
                *slot = ((prev_lim + 1) << 1) - *slot;
            }
        }
        Some(Self {
            min_len,
            max_len,
            limit,
            base,
            perm,
        })
    }

    #[inline]
    fn decode(&self, br: &mut Bz2BitReader<'_>) -> Option<usize> {
        let mut zn = self.min_len;
        let mut zvec = br.read_bits(zn as u32)? as i32;
        while zvec > *self.limit.get(zn)? {
            zn += 1;
            if zn > self.max_len {
                return None;
            }
            let b = br.read_bit()? as i32;
            zvec = (zvec << 1) | b;
        }
        let idx = zvec - *self.base.get(zn)?;
        if idx < 0 {
            return None;
        }
        self.perm.get(idx as usize).map(|&v| v as usize)
    }
}

fn stream_decompress_bzip2(
    data: &[u8],
    start: usize,
    total_out_so_far: usize,
    max_total_bytes: usize,
    max_ratio: f64,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(usize, usize), CodecError> {
    let err = |msg: &str| CodecError::Corrupt {
        codec: "bzip2".to_string(),
        reason: msg.to_string(),
    };
    if data.get(start..start.saturating_add(3)) != Some(MAGIC_BZIP2.as_slice()) {
        return Err(err("invalid bzip2 magic"));
    }
    let &lvl = data.get(start + 3).ok_or_else(|| err("truncated bzip2 level"))?;
    if !(b'1'..=b'9').contains(&lvl) {
        return Err(err("invalid bzip2 level"));
    }
    let block_cap = ((lvl - b'0') as usize) * 100_000;
    let body = data.get(start + 4..).ok_or_else(|| err("truncated bzip2 body"))?;
    let mut br = Bz2BitReader::new(body);
    let mut total_seg_out = 0usize;
    let mut blk_out = Vec::new();
    let mut blocks = 0usize;

    while blocks < 4096 {
        blocks += 1;
        let hi = br.read_bits(24).ok_or_else(|| err("truncated bzip2 block magic"))?;
        let lo = br.read_bits(24).ok_or_else(|| err("truncated bzip2 block magic"))?;
        let magic = ((hi as u64) << 24) | (lo as u64);
        if magic == 0x1772_4538_5090 {
            let _ = br.read_bits(32); // combined stream CRC
            break;
        }
        if magic != 0x3141_5926_5359 {
            return Err(err("invalid bzip2 block magic"));
        }
        let _blk_crc = br.read_bits(32).ok_or_else(|| err("trunc bz2 crc"))?;
        let randomized = br.read_bit().ok_or_else(|| err("trunc bz2 rand"))?;
        if randomized != 0 {
            return Err(err("randomized bzip2 unsupported"));
        }
        let orig_ptr = br.read_bits(24).ok_or_else(|| err("trunc bz2 orig_ptr"))? as usize;

        let in_use_16 = br.read_bits(16).ok_or_else(|| err("trunc bz2 in_use"))?;
        let mut seq_to_unseq = Vec::with_capacity(256);
        for i in 0..16u32 {
            if (in_use_16 & (1 << (15 - i))) != 0 {
                let chunk = br.read_bits(16).ok_or_else(|| err("trunc bz2 bitmap"))?;
                for j in 0..16u32 {
                    if (chunk & (1 << (15 - j))) != 0 {
                        seq_to_unseq.push((i * 16 + j) as u8);
                    }
                }
            }
        }
        if seq_to_unseq.is_empty() {
            return Err(err("empty bz2 symbol map"));
        }
        let alpha_size = seq_to_unseq.len() + 2;
        let eob = alpha_size - 1;
        let n_groups = br.read_bits(3).ok_or_else(|| err("trunc bz2 groups"))? as usize;
        let n_selectors = br.read_bits(15).ok_or_else(|| err("trunc bz2 selectors"))? as usize;
        if !(2..=6).contains(&n_groups) || n_selectors == 0 || n_selectors > 32768 {
            return Err(err("invalid bz2 group/selector count"));
        }

        let mut sel_mtf = [0u8; 6];
        for (i, slot) in sel_mtf.iter_mut().enumerate().take(n_groups) {
            *slot = i as u8;
        }
        let mut selectors = Vec::with_capacity(n_selectors);
        for _ in 0..n_selectors {
            let mut j = 0usize;
            while br.read_bit() == Some(1) {
                j += 1;
                if j >= n_groups {
                    return Err(err("invalid bz2 selector MTF"));
                }
            }
            let prefix = sel_mtf.get_mut(..=j).ok_or_else(|| err("sel_mtf oob"))?;
            prefix.rotate_right(1);
            let &tmp = prefix.first().ok_or_else(|| err("sel_mtf empty"))?;
            selectors.push(tmp);
        }

        let mut tables = Vec::with_capacity(n_groups);
        for _ in 0..n_groups {
            let mut curr = br.read_bits(5).ok_or_else(|| err("trunc bz2 huff"))? as i32;
            let mut lens = Vec::with_capacity(alpha_size);
            for _ in 0..alpha_size {
                let mut steps = 0usize;
                while br.read_bit() == Some(1) {
                    steps += 1;
                    if steps > 40 {
                        return Err(err("bz2 huff len runaway"));
                    }
                    let dir = br.read_bit().ok_or_else(|| err("trunc bz2 huff dir"))?;
                    curr += if dir == 0 { 1 } else { -1 };
                    if !(1..=20).contains(&curr) {
                        return Err(err("bz2 huff len out of range"));
                    }
                }
                if !(1..=20).contains(&curr) {
                    return Err(err("bz2 huff len out of range"));
                }
                lens.push(curr as u8);
            }
            let tbl = Bz2HuffTable::build(&lens).ok_or_else(|| err("bz2 huff build fail"))?;
            tables.push(tbl);
        }

        let mut mtf = seq_to_unseq;
        let mut bwt = Vec::new();
        let mut group_idx = 0usize;
        let mut group_pos = 0usize;
        let mut cur_tbl_idx = *selectors.first().ok_or_else(|| err("no selectors"))? as usize;

        let mut next_sym = |br: &mut Bz2BitReader<'_>| -> Option<usize> {
            if group_pos == 0 {
                cur_tbl_idx = *selectors.get(group_idx)? as usize;
                group_idx += 1;
                group_pos = 50;
            }
            group_pos -= 1;
            tables.get(cur_tbl_idx)?.decode(br)
        };

        let mut sym = next_sym(&mut br).ok_or_else(|| err("bz2 eof in symbols"))?;
        while sym != eob {
            if sym == 0 || sym == 1 {
                let mut run = 0usize;
                let mut mult = 1usize;
                while sym == 0 || sym == 1 {
                    let add = if sym == 0 { mult } else { mult.saturating_mul(2) };
                    run = run.saturating_add(add);
                    if run > block_cap {
                        return Err(err("bz2 run exceeds block cap"));
                    }
                    mult = mult.saturating_mul(2);
                    sym = next_sym(&mut br).ok_or_else(|| err("bz2 eof in run"))?;
                }
                let &ch = mtf.first().ok_or_else(|| err("bz2 empty mtf"))?;
                if bwt.len().saturating_add(run) > block_cap {
                    return Err(err("bz2 bwt exceeds block cap"));
                }
                bwt.resize(bwt.len() + run, ch);
            } else {
                let idx = sym - 1;
                let prefix = mtf.get_mut(..=idx).ok_or_else(|| err("bz2 mtf oob"))?;
                prefix.rotate_right(1);
                let &ch = prefix.first().ok_or_else(|| err("bz2 mtf empty"))?;
                if bwt.len() >= block_cap {
                    return Err(err("bz2 bwt exceeds block cap"));
                }
                bwt.push(ch);
                sym = next_sym(&mut br).ok_or_else(|| err("bz2 eof in sym"))?;
            }
        }

        if orig_ptr >= bwt.len() {
            return Err(err("bz2 orig_ptr oob"));
        }

        let n = bwt.len();
        let mut counts = [0u32; 256];
        for &b in &bwt {
            if let Some(c) = counts.get_mut(b as usize) {
                *c += 1;
            }
        }
        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for (cf, &cnt) in cftab.iter_mut().zip(counts.iter()) {
            *cf = sum;
            sum += cnt;
        }
        let mut tt = vec![0u32; n];
        for (i, &b) in bwt.iter().enumerate() {
            let cf = cftab.get_mut(b as usize).ok_or_else(|| err("bz2 cf oob"))?;
            let pos = *cf as usize;
            *cf += 1;
            let slot = tt.get_mut(pos).ok_or_else(|| err("bz2 tt oob"))?;
            *slot = i as u32;
        }

        blk_out.clear();
        let mut tpos = *tt.get(orig_ptr).ok_or_else(|| err("bz2 tpos oob"))? as usize;
        let mut prev_b = 0u8;
        let mut run_len = 0u8;
        for _ in 0..n {
            let &b = bwt.get(tpos).ok_or_else(|| err("bz2 walk oob"))?;
            let &next_tpos = tt.get(tpos).ok_or_else(|| err("bz2 walk oob"))?;
            tpos = next_tpos as usize;
            if run_len == 4 {
                let rep = b as usize;
                check_bomb_budget(
                    "bzip2",
                    4 + br.bytes_consumed(),
                    total_seg_out.saturating_add(blk_out.len()).saturating_add(rep),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                blk_out.resize(blk_out.len().saturating_add(rep), prev_b);
                run_len = 0;
            } else {
                check_bomb_budget(
                    "bzip2",
                    4 + br.bytes_consumed(),
                    total_seg_out.saturating_add(blk_out.len()).saturating_add(1),
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )?;
                blk_out.push(b);
                if run_len == 0 || b != prev_b {
                    prev_b = b;
                    run_len = 1;
                } else {
                    run_len += 1;
                }
            }
        }

        total_seg_out = total_seg_out.saturating_add(blk_out.len());
        for chunk in blk_out.chunks(DECOMP_CHUNK_SIZE) {
            on_chunk(chunk);
        }
    }

    let consumed = 4 + br.bytes_consumed();
    Ok((start.saturating_add(consumed).min(data.len()), total_seg_out))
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

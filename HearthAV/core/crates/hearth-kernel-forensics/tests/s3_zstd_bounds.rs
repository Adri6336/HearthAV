// SPDX-License-Identifier: GPL-2.0-only
//! Regression tests for S3 RFC 8878 Zstandard frame boundary validation.

use hearth_kernel_forensics::codecs::parse_zstd_frame_boundary;

#[test]
fn zstd_boundary_rejects_block_over_128_kib() {
    // Magic (LE 0xFD2FB528), FHD=0x20 (single segment, 1-byte FCS), FCS=0x00,
    // block header: last=1, type=1 (RLE), block_size = 131_073 (> 128 KiB), plus 1 payload byte.
    let mut frame = Vec::new();
    frame.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    frame.push(0x20);
    frame.push(0x00);
    let block_size: u32 = 131_073;
    let bh: u32 = 1 | (1 << 1) | (block_size << 3);
    frame.extend_from_slice(&bh.to_le_bytes()[..3]);
    frame.push(0x41);
    let res = parse_zstd_frame_boundary(&frame, 0);
    assert!(res.is_err(), "oversized Zstd RLE block must be rejected");
}

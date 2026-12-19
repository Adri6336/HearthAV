//! Pure-Rust RFC 1321 MD5 implementation with zero unsafe code and zero indexing.

/// Streaming RFC 1321 MD5 hasher.
#[derive(Debug, Clone)]
pub struct Md5 {
    state: [u32; 4],
    total_len: u64,
    buffer: [u8; 64],
    buf_len: usize,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// Creates a new MD5 hasher initialized with the RFC 1321 IV.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            total_len: 0,
            buffer: [0u8; 64],
            buf_len: 0,
        }
    }

    /// Feeds arbitrary bytes into the MD5 state.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        if self.buf_len > 0 {
            let needed = 64usize.saturating_sub(self.buf_len);
            let take = input.len().min(needed);
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buf_len..self.buf_len + take),
                input.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buf_len += take;
            }
            if let Some(rest) = input.get(take..) {
                input = rest;
            } else {
                input = &[];
            }

            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress_block(&block);
                self.buf_len = 0;
            }
        }

        let mut chunks = input.chunks_exact(64);
        for chunk in &mut chunks {
            if let Ok(block) = <[u8; 64]>::try_from(chunk) {
                self.compress_block(&block);
            }
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            if let Some(dst) = self.buffer.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
                self.buf_len = rem.len();
            }
        }
    }

    /// Finalizes the MD5 computation and returns the 16-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);

        // Append 0x80 delimiter byte.
        if let Some(slot) = self.buffer.get_mut(self.buf_len) {
            *slot = 0x80;
            self.buf_len += 1;
        }

        // If fewer than 8 bytes remain for the length trailer, zero-pad and compress.
        if self.buf_len > 56 {
            if let Some(tail) = self.buffer.get_mut(self.buf_len..) {
                tail.fill(0);
            }
            let block = self.buffer;
            self.compress_block(&block);
            self.buf_len = 0;
        }

        // Zero-pad up to byte 56 and write the 64-bit little-endian bit length.
        if let Some(pad) = self.buffer.get_mut(self.buf_len..56) {
            pad.fill(0);
        }
        if let Some(len_dst) = self.buffer.get_mut(56..64) {
            len_dst.copy_from_slice(&bit_len.to_le_bytes());
        }

        let block = self.buffer;
        self.compress_block(&block);

        let [s0, s1, s2, s3] = self.state;
        let b0 = s0.to_le_bytes();
        let b1 = s1.to_le_bytes();
        let b2 = s2.to_le_bytes();
        let b3 = s3.to_le_bytes();
        [
            b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3],
            b3[0], b3[1], b3[2], b3[3],
        ]
    }

    #[inline]
    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (word, chunk) in m.iter_mut().zip(block.chunks_exact(4)) {
            if let [c0, c1, c2, c3] = *chunk {
                *word = u32::from_le_bytes([c0, c1, c2, c3]);
            }
        }
        let [m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15] = m;

        let [mut a, mut b, mut c, mut d] = self.state;

        #[inline]
        fn r1(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32, k: u32) -> u32 {
            let f = (b & c) | ((!b) & d);
            a.wrapping_add(f)
                .wrapping_add(x)
                .wrapping_add(k)
                .rotate_left(s)
                .wrapping_add(b)
        }

        #[inline]
        fn r2(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32, k: u32) -> u32 {
            let g = (b & d) | (c & (!d));
            a.wrapping_add(g)
                .wrapping_add(x)
                .wrapping_add(k)
                .rotate_left(s)
                .wrapping_add(b)
        }

        #[inline]
        fn r3(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32, k: u32) -> u32 {
            let h = b ^ c ^ d;
            a.wrapping_add(h)
                .wrapping_add(x)
                .wrapping_add(k)
                .rotate_left(s)
                .wrapping_add(b)
        }

        #[inline]
        fn r4(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32, k: u32) -> u32 {
            let i = c ^ (b | (!d));
            a.wrapping_add(i)
                .wrapping_add(x)
                .wrapping_add(k)
                .rotate_left(s)
                .wrapping_add(b)
        }

        // Round 1
        a = r1(a, b, c, d, m0, 7, 0xd76a_a478);
        d = r1(d, a, b, c, m1, 12, 0xe8c7_b756);
        c = r1(c, d, a, b, m2, 17, 0x2420_70db);
        b = r1(b, c, d, a, m3, 22, 0xc1bd_ceee);
        a = r1(a, b, c, d, m4, 7, 0xf57c_0faf);
        d = r1(d, a, b, c, m5, 12, 0x4787_c62a);
        c = r1(c, d, a, b, m6, 17, 0xa830_4613);
        b = r1(b, c, d, a, m7, 22, 0xfd46_9501);
        a = r1(a, b, c, d, m8, 7, 0x6980_98d8);
        d = r1(d, a, b, c, m9, 12, 0x8b44_f7af);
        c = r1(c, d, a, b, m10, 17, 0xffff_5bb1);
        b = r1(b, c, d, a, m11, 22, 0x895c_d7be);
        a = r1(a, b, c, d, m12, 7, 0x6b90_1122);
        d = r1(d, a, b, c, m13, 12, 0xfd98_7193);
        c = r1(c, d, a, b, m14, 17, 0xa679_438e);
        b = r1(b, c, d, a, m15, 22, 0x49b4_0821);

        // Round 2
        a = r2(a, b, c, d, m1, 5, 0xf61e_2562);
        d = r2(d, a, b, c, m6, 9, 0xc040_b340);
        c = r2(c, d, a, b, m11, 14, 0x265e_5a51);
        b = r2(b, c, d, a, m0, 20, 0xe9b6_c7aa);
        a = r2(a, b, c, d, m5, 5, 0xd62f_105d);
        d = r2(d, a, b, c, m10, 9, 0x0244_1453);
        c = r2(c, d, a, b, m15, 14, 0xd8a1_e681);
        b = r2(b, c, d, a, m4, 20, 0xe7d3_fbc8);
        a = r2(a, b, c, d, m9, 5, 0x21e1_cde6);
        d = r2(d, a, b, c, m14, 9, 0xc337_07d6);
        c = r2(c, d, a, b, m3, 14, 0xf4d5_0d87);
        b = r2(b, c, d, a, m8, 20, 0x455a_14ed);
        a = r2(a, b, c, d, m13, 5, 0xa9e3_e905);
        d = r2(d, a, b, c, m2, 9, 0xfcef_a3f8);
        c = r2(c, d, a, b, m7, 14, 0x676f_02d9);
        b = r2(b, c, d, a, m12, 20, 0x8d2a_4c8a);

        // Round 3
        a = r3(a, b, c, d, m5, 4, 0xfffa_3942);
        d = r3(d, a, b, c, m8, 11, 0x8771_f681);
        c = r3(c, d, a, b, m11, 16, 0x6d9d_6122);
        b = r3(b, c, d, a, m14, 23, 0xfde5_380c);
        a = r3(a, b, c, d, m1, 4, 0xa4be_ea44);
        d = r3(d, a, b, c, m4, 11, 0x4bde_cfa9);
        c = r3(c, d, a, b, m7, 16, 0xf6bb_4b60);
        b = r3(b, c, d, a, m10, 23, 0xbebf_bc70);
        a = r3(a, b, c, d, m13, 4, 0x289b_7ec6);
        d = r3(d, a, b, c, m0, 11, 0xeaa1_27fa);
        c = r3(c, d, a, b, m3, 16, 0xd4ef_3085);
        b = r3(b, c, d, a, m6, 23, 0x0488_1d05);
        a = r3(a, b, c, d, m9, 4, 0xd9d4_d039);
        d = r3(d, a, b, c, m12, 11, 0xe6db_99e5);
        c = r3(c, d, a, b, m15, 16, 0x1fa2_7cf8);
        b = r3(b, c, d, a, m2, 23, 0xc4ac_5665);

        // Round 4
        a = r4(a, b, c, d, m0, 6, 0xf429_2244);
        d = r4(d, a, b, c, m7, 10, 0x432a_ff97);
        c = r4(c, d, a, b, m14, 15, 0xab94_23a7);
        b = r4(b, c, d, a, m5, 21, 0xfc93_a039);
        a = r4(a, b, c, d, m12, 6, 0x655b_59c3);
        d = r4(d, a, b, c, m3, 10, 0x8f0c_cc92);
        c = r4(c, d, a, b, m10, 15, 0xffef_f47d);
        b = r4(b, c, d, a, m1, 21, 0x8584_5dd1);
        a = r4(a, b, c, d, m8, 6, 0x6fa8_7e4f);
        d = r4(d, a, b, c, m15, 10, 0xfe2c_e6e0);
        c = r4(c, d, a, b, m6, 15, 0xa301_4314);
        b = r4(b, c, d, a, m13, 21, 0x4e08_11a1);
        a = r4(a, b, c, d, m4, 6, 0xf753_7e82);
        d = r4(d, a, b, c, m11, 10, 0xbd3a_f235);
        c = r4(c, d, a, b, m2, 15, 0x2ad7_d2bb);
        b = r4(b, c, d, a, m9, 21, 0xeb86_d391);

        let [s0, s1, s2, s3] = self.state;
        self.state = [
            s0.wrapping_add(a),
            s1.wrapping_add(b),
            s2.wrapping_add(c),
            s3.wrapping_add(d),
        ];
    }
}

/// Computes the 16-byte RFC 1321 MD5 digest of `data`.
#[must_use]
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize()
}

/// Formats a 16-byte digest as a 32-character lowercase hexadecimal string.
#[must_use]
pub fn format_md5_hex(digest: &[u8; 16]) -> String {
    format_bytes_hex(digest)
}

/// Formats an arbitrary byte slice as lowercase hexadecimal.
#[must_use]
pub fn format_bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&hc), Some(&lc)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(hc));
            out.push(char::from(lc));
        }
    }
    out
}

/// Computes the 32-character lowercase hex MD5 digest of `data`.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    format_md5_hex(&md5_digest(data))
}

/// Parses a 32-byte ASCII hex string into a 16-byte MD5 digest.
#[must_use]
pub fn parse_md5_hex(hex: &[u8]) -> Option<[u8; 16]> {
    let Ok([
        h0, l0, h1, l1, h2, l2, h3, l3, h4, l4, h5, l5, h6, l6, h7, l7, h8, l8, h9, l9, h10, l10,
        h11, l11, h12, l12, h13, l13, h14, l14, h15, l15,
    ]) = <[u8; 32]>::try_from(hex)
    else {
        return None;
    };

    macro_rules! nib {
        ($b:expr) => {
            match $b {
                b'0'..=b'9' => $b - b'0',
                b'a'..=b'f' => $b - b'a' + 10,
                b'A'..=b'F' => $b - b'A' + 10,
                _ => return None,
            }
        };
    }

    Some([
        (nib!(h0) << 4) | nib!(l0),
        (nib!(h1) << 4) | nib!(l1),
        (nib!(h2) << 4) | nib!(l2),
        (nib!(h3) << 4) | nib!(l3),
        (nib!(h4) << 4) | nib!(l4),
        (nib!(h5) << 4) | nib!(l5),
        (nib!(h6) << 4) | nib!(l6),
        (nib!(h7) << 4) | nib!(l7),
        (nib!(h8) << 4) | nib!(l8),
        (nib!(h9) << 4) | nib!(l9),
        (nib!(h10) << 4) | nib!(l10),
        (nib!(h11) << 4) | nib!(l11),
        (nib!(h12) << 4) | nib!(l12),
        (nib!(h13) << 4) | nib!(l13),
        (nib!(h14) << 4) | nib!(l14),
        (nib!(h15) << 4) | nib!(l15),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_official_test_vectors() {
        let vectors: [(&[u8], &str); 7] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];

        for (input, expected) in vectors {
            assert_eq!(md5_hex(input), expected);
            let parsed = parse_md5_hex(expected.as_bytes());
            assert_eq!(parsed, Some(md5_digest(input)));
        }
    }

    #[test]
    fn streaming_chunk_invariance_and_block_boundaries() {
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 257] {
            let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
            let one_shot = md5_digest(&data);

            for chunk_size in [1usize, 3, 7, 16, 63, 64] {
                let mut h = Md5::new();
                for chunk in data.chunks(chunk_size) {
                    h.update(chunk);
                }
                assert_eq!(h.finalize(), one_shot);
            }
        }
    }

    #[test]
    fn parse_md5_hex_rejects_invalid_inputs() {
        assert!(parse_md5_hex(b"").is_none());
        assert!(parse_md5_hex(b"d41d8cd98f00b204e9800998ecf8427").is_none());
        assert!(parse_md5_hex(b"d41d8cd98f00b204e9800998ecf8427eg").is_none());
        assert!(parse_md5_hex(b"z41d8cd98f00b204e9800998ecf8427e").is_none());
        assert!(parse_md5_hex(b"D41D8CD98F00B204E9800998ECF8427E").is_some());
    }
}

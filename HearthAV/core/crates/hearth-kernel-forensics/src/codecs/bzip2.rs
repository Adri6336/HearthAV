// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust bounded BZip2 (`BZh1..9`) decoder.

use super::*;

// ---------------------------------------------------------------------------
// 5. Pure-Rust BZip2 (`BZh1..9`) Bounded Decoder
// ---------------------------------------------------------------------------

pub(super) struct Bz2BitReader<'a> {
    pub(super) data: &'a [u8],
    pub(super) byte_pos: usize,
    pub(super) bit_buf: u64,
    pub(super) bit_cnt: u32,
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

pub(super) struct Bz2HuffTable {
    pub(super) min_len: usize,
    pub(super) max_len: usize,
    pub(super) limit: [i32; 22],
    pub(super) base: [i32; 22],
    pub(super) perm: [u16; 258],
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

pub(super) fn stream_decompress_bzip2(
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

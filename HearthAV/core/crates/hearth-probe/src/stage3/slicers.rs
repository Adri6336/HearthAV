// SPDX-License-Identifier: GPL-2.0-only
//! Stage 3 multi-arch raw-syscall slicers (x86-64, IA32, ARM64) and .rodata XOR recovery.

use super::*;

// ---------------------------------------------------------------------------
// Native-Speed Multi-Arch Raw-Syscall Abstract Slicers
// 1. x86-64 `0f 05` (with SIB LEA + 2-op 0F AF IMUL + 3-op IMUL + ALU + stack)
// 2. IA32 `cd 80` (both EM_386 and cross-ABI EM_X86_64!)
// 3. AArch64 `01 00 00 d4` (`svc #0`, MOVZ/MOVK/MOVN/ADD/SUB/ORR on x8/w8)
// ---------------------------------------------------------------------------
pub(super) fn modrm_extra_len(buf: &[u8], pos: usize) -> Option<usize> {
    let modrm = *buf.get(pos)?;
    let m = (modrm >> 6) & 3;
    let rm = modrm & 7;
    let mut size = 1usize;
    if m == 3 {
        return Some(size);
    }
    if rm == 4 {
        let sib = *buf.get(pos + 1)?;
        let base = sib & 7;
        size += 1;
        if m == 0 && base == 5 {
            size += 4;
        }
    } else if m == 0 && rm == 5 {
        size += 4;
    }
    if m == 1 {
        size += 1;
    } else if m == 2 {
        size += 4;
    }
    if pos.checked_add(size)? > buf.len() {
        return None;
    }
    Some(size)
}

#[inline]
pub(super) fn sign_ext8(v: u8) -> u64 {
    (v as i8) as i64 as u64
}

#[inline]
pub(super) fn sign_ext32(v: u32) -> u64 {
    (v as i32) as i64 as u64
}

pub(super) fn is_known_compressed_or_media_magic(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    // zlib (CMF=0x78 and (CMF*256+FLG)%31==0)
    if let (Some(&b0), Some(&b1)) = (buf.first(), buf.get(1)) {
        if b0 == 0x78 && ((b0 as u16) * 256 + (b1 as u16)).is_multiple_of(31) {
            return true;
        }
    }
    buf.starts_with(b"\x1f\x8b\x08")
        || buf.starts_with(b"\x89PNG")
        || buf.starts_with(b"\xfd7zXZ")
        || buf.starts_with(b"BZh")
        || buf.starts_with(b"\x28\xb5\x2f\xfd")
        || buf.starts_with(b"\xff\xd8\xff")
        || buf.starts_with(b"PK\x03\x04")
        || buf.starts_with(b"\x7fELF")
}

/// O(n) incremental 4 KiB sliding-window (stride 256 B) localized high-entropy
/// and chi-squared uniformity detector. Phase-alignment invariant (handles arbitrary
/// ELF header / padding offsets) and skips blocks starting with benign compressed/media headers.
pub(super) fn localized_high_entropy_blocks(buf: &[u8], min_h: f64, max_chi2: f64) -> (usize, f64) {
    let n = buf.len().min(MAX_ENTROPY_SCAN_BYTES);
    if n < 4096 {
        return (0, 0.0);
    }
    const WIN: usize = 4096;
    const STRIDE: usize = 64;
    let mut counts = [0u32; 256];
    for &b in buf.get(..WIN).unwrap_or(&[]) {
        if let Some(c) = counts.get_mut(b as usize) {
            *c += 1;
        }
    }

    let calc_chi2 = |cnts: &[u32; 256]| -> f64 {
        let mut sum_sq: u64 = 0;
        for &c in cnts {
            let cu = c as u64;
            sum_sq += cu * cu;
        }
        // chi2 = (sum(c^2) / expected) - N, where expected = WIN / 256 = 16.0
        (sum_sq as f64) / 16.0 - (WIN as f64)
    };
    let calc_entropy = |cnts: &[u32; 256]| -> f64 {
        let nf = WIN as f64;
        let mut acc = 0.0f64;
        for &c in cnts {
            if c > 0 {
                let cf = c as f64;
                acc += cf * cf.log2();
            }
        }
        nf.log2() - (acc / nf)
    };

    let mut count = 0usize;
    let mut max_h = 0.0f64;
    let mut last_counted_end = 0usize;
    let mut off = 0usize;

    loop {
        let chi2 = calc_chi2(&counts);
        if chi2 < max_chi2 {
            if let Some(blk) = buf.get(off..off + WIN) {
                if !is_known_compressed_or_media_magic(blk) {
                    let h = calc_entropy(&counts);
                    if h > max_h {
                        max_h = h;
                    }
                    if h > min_h && off >= last_counted_end {
                        count += 1;
                        last_counted_end = off + 3840;
                    }
                }
            }
        }
        let next_off = off + STRIDE;
        if next_off + WIN > n {
            break;
        }
        for &b in buf.get(off..next_off).unwrap_or(&[]) {
            if let Some(c) = counts.get_mut(b as usize) {
                *c -= 1;
            }
        }
        for &b in buf.get(off + WIN..next_off + WIN).unwrap_or(&[]) {
            if let Some(c) = counts.get_mut(b as usize) {
                *c += 1;
            }
        }
        off = next_off;
    }
    (count, max_h)
}

pub(super) fn eval_x64_slice(win: &[u8], start: usize) -> (bool, usize, Option<u64>) {
    eval_x64_slice_reg(win, start, 0)
}

pub(super) fn decode_stack_slot(win: &[u8], pos: usize, rex_b: usize, rex_x: usize) -> Option<(u8, i32)> {
    let modrm = *win.get(pos)?;
    let m = (modrm >> 6) & 3;
    let rm_raw = modrm & 7;
    if m == 3 || rex_b != 0 {
        return None;
    }
    if rm_raw == 4 {
        let sib = *win.get(pos + 1)?;
        if sib != 0x24 || rex_x != 0 {
            return None;
        }
        match m {
            0 => Some((4, 0)),
            1 => Some((4, (*win.get(pos + 2)? as i8) as i32)),
            2 => Some((4, r_i32(win, pos + 2, true)?)),
            _ => None,
        }
    } else if rm_raw == 5 {
        match m {
            1 => Some((5, (*win.get(pos + 1)? as i8) as i32)),
            2 => Some((5, r_i32(win, pos + 1, true)?)),
            _ => None,
        }
    } else {
        None
    }
}

pub(super) fn set_stack_slot(slots: &mut [(u8, i32, u64); 16], len: &mut usize, base: u8, disp: i32, val: u64) {
    for slot in slots.iter_mut().take(*len) {
        if slot.0 == base && slot.1 == disp {
            slot.2 = val;
            return;
        }
    }
    if *len < slots.len() {
        if let Some(slot) = slots.get_mut(*len) {
            *slot = (base, disp, val);
            *len += 1;
        }
    }
}

pub(super) fn get_stack_slot(slots: &[(u8, i32, u64); 16], len: usize, base: u8, disp: i32) -> Option<u64> {
    slots
        .iter()
        .take(len)
        .find(|s| s.0 == base && s.1 == disp)
        .map(|s| s.2)
}

pub(super) fn clear_stack_slot(slots: &mut [(u8, i32, u64); 16], len: &mut usize, base: u8, disp: i32) {
    let mut i = 0;
    while i < *len {
        if slots.get(i).is_some_and(|s| s.0 == base && s.1 == disp) {
            *len -= 1;
            if i < *len {
                if let Some(&last) = slots.get(*len) {
                    if let Some(dst) = slots.get_mut(i) {
                        *dst = last;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

pub(super) fn eval_x64_slice_reg(win: &[u8], start: usize, target_reg: usize) -> (bool, usize, Option<u64>) {
    let n = win.len();
    let mut pos = start;
    let mut regs: [Option<u64>; 16] = [None; 16];
    let mut stack: Vec<Option<u64>> = Vec::with_capacity(8);
    let mut stack_slots: [(u8, i32, u64); 16] = [(0, 0, 0); 16];
    let mut slot_len: usize = 0;
    let mut insns = 0usize;
    let mut cfg = micro_cfg::X64MicroCfg::default();
    let mut path_dead = false;

    while pos < n {
        if insns > 48 {
            return (false, insns, None);
        }
        if !micro_cfg::join_x64_cfg(&mut cfg, &mut pos, &mut regs, &mut stack, &mut stack_slots, &mut slot_len, &mut path_dead) {
            return (false, insns, None);
        }
        if path_dead {
            continue;
        }
        let Some((op, op_override, rex)) = micro_cfg::decode_x64_prefixes(win, &mut pos) else {
            return (false, insns, None);
        };
        let rex_w = (rex & 0x08) != 0;
        let rex_r = if (rex & 0x04) != 0 { 8usize } else { 0usize };
        let rex_x = if (rex & 0x02) != 0 { 8usize } else { 0usize };
        let rex_b = if (rex & 0x01) != 0 { 8usize } else { 0usize };
        let mask: u64 = if rex_w { u64::MAX } else { 0xFFFF_FFFF };
        insns += 1;

        // 1. NOP / XCHG eax, reg
        if (0x90..=0x97).contains(&op) {
            let dst = ((op - 0x90) as usize) | rex_b;
            if op == 0x90 && rex_b == 0 {
                continue;
            }
            regs.swap(0, dst);
            continue;
        }

        // 2. Control-flow / clobber barriers
        if matches!(op, 0xC3 | 0xCB | 0xCC | 0xF4 | 0xCF) {
            regs = [None; 16];
            stack.clear();
            slot_len = 0;
            continue;
        }
        if op == 0xE8 {
            if pos + 4 > n {
                return (false, insns, None);
            }
            pos += 4;
            micro_cfg::clobber_x64_call(&mut regs, &mut stack_slots, &mut slot_len);
            continue;
        }
        if op == 0xE9 || op == 0xEB || (0x70..=0x7F).contains(&op) {
            let disp = if op == 0xE9 {
                let Some(rel_u) = r_u32(win, pos, true) else { return (false, insns, None); };
                pos += 4;
                i64::from(rel_u as i32)
            } else {
                let Some(rel_b) = at(win, pos) else { return (false, insns, None); };
                pos += 1;
                i64::from(rel_b as i8)
            };
            micro_cfg::record_x64_branch(&mut cfg, op == 0xE9 || op == 0xEB, disp, &mut pos, n, &mut regs, &mut stack, stack_slots, &mut slot_len, &mut path_dead);
            continue;
        }

        // 3. PUSH / POP
        if (0x50..=0x57).contains(&op) {
            let src = ((op - 0x50) as usize) | rex_b;
            if stack.len() < 16 {
                stack.push(reg_get(&regs, src));
            }
            continue;
        }
        if (0x58..=0x5F).contains(&op) {
            let dst = ((op - 0x58) as usize) | rex_b;
            reg_set(&mut regs, dst, stack.pop().flatten());
            continue;
        }
        if op == 0x6A {
            let Some(b) = at(win, pos) else {
                return (false, insns, None);
            };
            let imm = sign_ext8(b);
            pos += 1;
            if stack.len() < 16 {
                stack.push(Some(imm));
            }
            continue;
        }
        if op == 0x68 {
            let Some(raw) = r_u32(win, pos, true) else {
                return (false, insns, None);
            };
            pos += 4;
            if stack.len() < 16 {
                stack.push(Some(sign_ext32(raw)));
            }
            continue;
        }

        // 4. MOV r8, imm8
        if (0xB0..=0xB7).contains(&op) {
            let Some(b) = at(win, pos) else {
                return (false, insns, None);
            };
            let imm = b as u64;
            pos += 1;
            let dst = ((op - 0xB0) as usize) | rex_b;
            let next_val = match reg_get(&regs, dst) {
                Some(cur) => Some((cur & !0xFF) | imm),
                None if dst == 0 && pos == n => Some(imm),
                None => None,
            };
            reg_set(&mut regs, dst, next_val);
            continue;
        }

        // 5. MOV r32/r64, imm32/imm64
        if (0xB8..=0xBF).contains(&op) {
            let dst = ((op - 0xB8) as usize) | rex_b;
            if rex_w {
                let Some(v) = r_u64(win, pos, true) else {
                    return (false, insns, None);
                };
                reg_set(&mut regs, dst, Some(v));
                pos += 8;
            } else if op_override {
                let Some(v) = r_u16(win, pos, true) else {
                    return (false, insns, None);
                };
                pos += 2;
                let next_val = Some(match reg_get(&regs, dst) {
                    Some(cur) => (cur & !0xFFFF) | (v as u64),
                    None => v as u64,
                });
                reg_set(&mut regs, dst, next_val);
            } else {
                let Some(v) = r_u32(win, pos, true) else {
                    return (false, insns, None);
                };
                reg_set(&mut regs, dst, Some(v as u64));
                pos += 4;
            }
            continue;
        }

        // 6. Accumulator immediate ALU
        if matches!(op, 0x05 | 0x0D | 0x25 | 0x2D | 0x35 | 0x3D) {
            let imm_len = if op_override && !rex_w { 2 } else { 4 };
            let raw_imm = if imm_len == 2 {
                let Some(v) = r_u16(win, pos, true) else {
                    return (false, insns, None);
                };
                v as u32
            } else {
                let Some(v) = r_u32(win, pos, true) else {
                    return (false, insns, None);
                };
                v
            };
            pos += imm_len;
            if op == 0x3D {
                continue;
            }
            let imm = if rex_w {
                sign_ext32(raw_imm) & mask
            } else {
                (raw_imm as u64) & mask
            };
            if let Some(cur) = regs[0] {
                regs[0] = Some(match op {
                    0x05 => cur.wrapping_add(imm) & mask,
                    0x0D => (cur | imm) & mask,
                    0x25 => (cur & imm) & mask,
                    0x2D => cur.wrapping_sub(imm) & mask,
                    0x35 => (cur ^ imm) & mask,
                    _ => cur,
                });
            }
            continue;
        }

        // 7. Group 1 ALU r/m, imm8 (0x83) and imm32 (0x81)
        if op == 0x81 || op == 0x83 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm_len = if op == 0x83 {
                1
            } else if op_override && !rex_w {
                2
            } else {
                4
            };
            if pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            let imm = if op == 0x83 {
                let Some(imm_b) = at(win, pos + mlen) else {
                    return (false, insns, None);
                };
                sign_ext8(imm_b) & mask
            } else if imm_len == 2 {
                r_u16(win, pos + mlen, true).unwrap_or(0) as u64
            } else {
                let raw_i = r_u32(win, pos + mlen, true).unwrap_or(0);
                if rex_w {
                    sign_ext32(raw_i) & mask
                } else {
                    raw_i as u64
                }
            };
            pos += mlen + imm_len;
            if m == 3 && subop != 7 {
                if rm == 4 && (subop == 0 || subop == 5) {
                    // Track `add $imm, %rsp` / `sub $imm, %rsp` adjustments on stack & stack_slots
                    let delta = (imm & 0xFFFF) as usize;
                    if subop == 0 && delta <= 64 && delta.is_multiple_of(8) {
                        for _ in 0..(delta / 8) {
                            let _ = stack.pop();
                        }
                        for slot in stack_slots.iter_mut().take(slot_len) {
                            if slot.0 == 4 {
                                slot.1 = slot.1.saturating_sub(delta as i32);
                            }
                        }
                    } else if subop == 5 && delta <= 64 && delta.is_multiple_of(8) {
                        for slot in stack_slots.iter_mut().take(slot_len) {
                            if slot.0 == 4 {
                                slot.1 = slot.1.saturating_add(delta as i32);
                            }
                        }
                    }
                }
                let next_val = reg_get(&regs, rm).and_then(|cur| match subop {
                    0 => Some(cur.wrapping_add(imm) & mask),
                    1 => Some((cur | imm) & mask),
                    4 => Some((cur & imm) & mask),
                    5 => Some(cur.wrapping_sub(imm) & mask),
                    6 => Some((cur ^ imm) & mask),
                    _ => None,
                });
                reg_set(&mut regs, rm, next_val);
            }
            continue;
        }

        // 8. MOV r/m, imm32 (0xC7 /0) and MOV r/m8, imm8 (0xC6 /0)
        if op == 0xC6 || op == 0xC7 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm_len = if op == 0xC6 {
                1
            } else if op_override && !rex_w {
                2
            } else {
                4
            };
            if subop != 0 || pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            if op == 0xC6 {
                let Some(imm_b) = at(win, pos + mlen) else {
                    return (false, insns, None);
                };
                let imm = imm_b as u64;
                if m == 3 {
                    let next_val = reg_get(&regs, rm).map(|cur| (cur & !0xFF) | imm);
                    reg_set(&mut regs, rm, next_val);
                } else if let Some((base, disp)) = decode_stack_slot(win, pos, rex_b, rex_x) {
                    clear_stack_slot(&mut stack_slots, &mut slot_len, base, disp);
                }
            } else {
                let raw_i = if imm_len == 2 {
                    r_u16(win, pos + mlen, true).unwrap_or(0) as u32
                } else {
                    r_u32(win, pos + mlen, true).unwrap_or(0)
                };
                let val = if rex_w {
                    sign_ext32(raw_i) & mask
                } else {
                    (raw_i as u64) & mask
                };
                if m == 3 {
                    reg_set(&mut regs, rm, Some(val));
                } else if let Some((base, disp)) = decode_stack_slot(win, pos, rex_b, rex_x) {
                    set_stack_slot(&mut stack_slots, &mut slot_len, base, disp, val);
                }
            }
            pos += mlen + imm_len;
            continue;
        }

        // 9. ALU reg/rm
        if matches!(
            op,
            0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B | 0x31 | 0x33 | 0x39 | 0x3B | 0x85
        ) {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if matches!(op, 0x39 | 0x3B | 0x85) {
                continue;
            }
            let rm_is_dst = matches!(op, 0x01 | 0x09 | 0x21 | 0x29 | 0x31);
            let dst = if rm_is_dst { rm } else { reg };
            let src = if rm_is_dst { reg } else { rm };
            if m != 3 {
                if !rm_is_dst {
                    reg_set(&mut regs, dst, None);
                }
                continue;
            }
            if matches!(op, 0x31 | 0x33 | 0x29 | 0x2B) && dst == src {
                reg_set(&mut regs, dst, Some(0));
            } else if let (Some(vd), Some(vs)) = (reg_get(&regs, dst), reg_get(&regs, src)) {
                reg_set(
                    &mut regs,
                    dst,
                    Some(match op {
                        0x01 | 0x03 => vd.wrapping_add(vs) & mask,
                        0x09 | 0x0B => (vd | vs) & mask,
                        0x21 | 0x23 => (vd & vs) & mask,
                        0x29 | 0x2B => vd.wrapping_sub(vs) & mask,
                        0x31 | 0x33 => (vd ^ vs) & mask,
                        _ => vd,
                    }),
                );
            } else {
                reg_set(&mut regs, dst, None);
            }
            continue;
        }

        // 10. MOV r/m, r (0x89) and MOV r, r/m (0x8B) — with [rsp+disp]/[rbp+disp] stack-slot tracking!
        if op == 0x89 || op == 0x8B {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            let slot_opt = if m != 3 {
                decode_stack_slot(win, pos, rex_b, rex_x)
            } else {
                None
            };
            pos += mlen;
            if op == 0x89 {
                if m == 3 {
                    let next_val = reg_get(&regs, reg).map(|v| v & mask);
                    reg_set(&mut regs, rm, next_val);
                } else if let Some((base, disp)) = slot_opt {
                    if let Some(v) = reg_get(&regs, reg) {
                        set_stack_slot(&mut stack_slots, &mut slot_len, base, disp, v & mask);
                    } else {
                        clear_stack_slot(&mut stack_slots, &mut slot_len, base, disp);
                    }
                }
            } else if m == 3 {
                let next_val = reg_get(&regs, rm).map(|v| v & mask);
                reg_set(&mut regs, reg, next_val);
            } else if let Some((base, disp)) = slot_opt {
                let from_slot = get_stack_slot(&stack_slots, slot_len, base, disp);
                let from_push = if from_slot.is_none() && base == 4 && disp >= 0 && disp % 8 == 0 {
                    let depth = (disp / 8) as usize;
                    stack
                        .len()
                        .checked_sub(1 + depth)
                        .and_then(|idx| stack.get(idx).copied().flatten())
                } else {
                    None
                };
                let next_val = from_slot.or(from_push).map(|v| v & mask);
                reg_set(&mut regs, reg, next_val);
            } else {
                reg_set(&mut regs, reg, None);
            }
            continue;
        }

        // 10b. XCHG r/m, r (0x87) & MOVSXD r64, r/m32 (0x63)
        if op == 0x87 || op == 0x63 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if op == 0x87 {
                if m == 3 {
                    let va = reg_get(&regs, reg).map(|v| v & mask);
                    let vb = reg_get(&regs, rm).map(|v| v & mask);
                    reg_set(&mut regs, reg, vb);
                    reg_set(&mut regs, rm, va);
                } else {
                    reg_set(&mut regs, reg, None);
                }
            } else if m == 3 {
                let next_val = reg_get(&regs, rm).map(|v| {
                    if rex_w {
                        sign_ext32(v as u32)
                    } else {
                        v & 0xFFFF_FFFF
                    }
                });
                reg_set(&mut regs, reg, next_val);
            } else {
                reg_set(&mut regs, reg, None);
            }
            continue;
        }

        // 11. LEA r, m (0x8D) — FULL SIB SUPPORT (Wave 2 #1: [base + index*scale + disp]!)
        if op == 0x8D {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm_raw = modrm & 7;
            if m == 3 {
                return (false, insns, None);
            }
            let computed: Option<u64> = if rm_raw == 4 {
                // SIB byte present!
                let Some(sib) = at(win, pos + 1) else {
                    return (false, insns, None);
                };
                let scale = 1u64 << ((sib >> 6) & 3);
                let idx_raw = (sib >> 3) & 7;
                let base_raw = sib & 7;
                let has_index = !(idx_raw == 4 && rex_x == 0);
                let idx_val = if has_index {
                    reg_get(&regs, (idx_raw as usize) | rex_x)
                } else {
                    Some(0)
                };
                let (base_val, disp): (Option<u64>, u64) = if m == 0 && base_raw == 5 {
                    let d = r_u32(win, pos + 2, true).map(sign_ext32).unwrap_or(0);
                    (Some(0), d)
                } else {
                    let bv = reg_get(&regs, (base_raw as usize) | rex_b);
                    let d = match m {
                        0 => 0,
                        1 => sign_ext8(at(win, pos + 2).unwrap_or(0)),
                        2 => r_u32(win, pos + 2, true).map(sign_ext32).unwrap_or(0),
                        _ => 0,
                    };
                    (bv, d)
                };
                match (base_val, idx_val) {
                    (Some(b), Some(idx)) => Some(
                        b.wrapping_add(idx.wrapping_mul(scale)).wrapping_add(disp) & mask,
                    ),
                    _ => None,
                }
            } else if m == 0 && rm_raw == 5 {
                None // RIP-relative
            } else {
                let base_reg = (rm_raw as usize) | rex_b;
                reg_get(&regs, base_reg).map(|bv| {
                    let d = match m {
                        0 => 0,
                        1 => sign_ext8(at(win, pos + 1).unwrap_or(0)),
                        2 => r_u32(win, pos + 1, true).map(sign_ext32).unwrap_or(0),
                        _ => 0,
                    };
                    bv.wrapping_add(d) & mask
                })
            };
            reg_set(&mut regs, reg, computed);
            pos += mlen;
            continue;
        }

        // 12. Shift / Rotate r/m: imm8 (0xC1), by 1 (0xD1), by CL (0xD3) — ROL/ROR/SHL/SHR/SAR
        if op == 0xC1 || op == 0xD1 || op == 0xD3 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let extra_imm = if op == 0xC1 { 1usize } else { 0usize };
            if pos + mlen + extra_imm > n {
                return (false, insns, None);
            }
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let cnt_opt: Option<u32> = if op == 0xC1 {
                at(win, pos + mlen).map(|b| (b & if rex_w { 63 } else { 31 }) as u32)
            } else if op == 0xD1 {
                Some(1u32)
            } else {
                reg_get(&regs, 1).map(|cl| ((cl as u8) & if rex_w { 63 } else { 31 }) as u32)
            };
            pos += mlen + extra_imm;
            if m == 3 {
                let next_val = cnt_opt.and_then(|cnt| {
                    reg_get(&regs, rm).and_then(|v| match subop {
                        0 => Some(if rex_w {
                            v.rotate_left(cnt)
                        } else {
                            (v as u32).rotate_left(cnt) as u64
                        }),
                        1 => Some(if rex_w {
                            v.rotate_right(cnt)
                        } else {
                            (v as u32).rotate_right(cnt) as u64
                        }),
                        4 => Some(v.wrapping_shl(cnt) & mask),
                        5 => Some(if rex_w {
                            v.wrapping_shr(cnt)
                        } else {
                            (v as u32).wrapping_shr(cnt) as u64
                        }),
                        7 => Some(if rex_w {
                            ((v as i64).wrapping_shr(cnt)) as u64
                        } else {
                            ((v as u32 as i32).wrapping_shr(cnt) as u32) as u64
                        }),
                        _ => None,
                    })
                });
                reg_set(&mut regs, rm, next_val);
            }
            continue;
        }

        // 13. INC/DEC/CALL/JMP indirect (0xFF)
        if op == 0xFF {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if m == 3 && subop == 0 {
                let next_val = reg_get(&regs, rm).map(|v| v.wrapping_add(1) & mask);
                reg_set(&mut regs, rm, next_val);
            } else if m == 3 && subop == 1 {
                let next_val = reg_get(&regs, rm).map(|v| v.wrapping_sub(1) & mask);
                reg_set(&mut regs, rm, next_val);
            } else if subop == 2 {
                // Indirect call clobbers caller-saved registers and negative [rsp-disp] red-zone slots
                for r in [0, 1, 2, 6, 7, 8, 9, 10, 11] {
                    reg_set(&mut regs, r, None);
                }
                let mut si = 0;
                while si < slot_len {
                    if stack_slots.get(si).is_some_and(|s| s.0 == 4 && s.1 < 0) {
                        slot_len -= 1;
                        if si < slot_len {
                            if let Some(&last) = stack_slots.get(slot_len) {
                                if let Some(dst) = stack_slots.get_mut(si) {
                                    *dst = last;
                                }
                            }
                        }
                    } else {
                        si += 1;
                    }
                }
            } else if subop == 4 {
                // Indirect jump soundly invalidates abstract state
                regs = [None; 16];
                stack.clear();
                slot_len = 0;
            }
            continue;
        }

        // 14. Two-byte 0x0F opcodes (syscall, 2-op IMUL 0x0F 0xAF, nop, jcc, movzx/cmov)
        if op == 0x0F {
            let Some(op2) = at(win, pos) else {
                return (false, insns, None);
            };
            pos += 1;
            if op2 == 0x05 {
                if matches!(regs[0], Some(60) | Some(231)) {
                    // Non-returning exit / exit_group barrier: next function cannot inherit registers!
                    regs = [None; 16];
                    stack.clear();
                    slot_len = 0;
                } else {
                    regs[0] = None;
                    regs[1] = None;
                    regs[11] = None;
                }
                continue;
            }
            if op2 == 0x0B {
                regs = [None; 16];
                continue;
            }
            if op2 == 0x1F {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                pos += mlen;
                continue;
            }
            if (0x80..=0x8F).contains(&op2) {
                let Some(rel_u) = r_u32(win, pos, true) else {
                    return (false, insns, None);
                };
                pos += 4;
                micro_cfg::record_x64_branch(&mut cfg, false, i64::from(rel_u as i32), &mut pos, n, &mut regs, &mut stack, stack_slots, &mut slot_len, &mut path_dead);
                continue;
            }
            // Wave 2 #1: 2-operand IMUL r, r/m (`0F AF /r`)!
            if op2 == 0xAF {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let m = (modrm >> 6) & 3;
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                let rm = ((modrm & 7) as usize) | rex_b;
                pos += mlen;
                if m == 3 {
                    let next_val = match (reg_get(&regs, reg), reg_get(&regs, rm)) {
                        (Some(a), Some(b)) => Some(a.wrapping_mul(b) & mask),
                        _ => None,
                    };
                    reg_set(&mut regs, reg, next_val);
                } else {
                    reg_set(&mut regs, reg, None);
                }
                continue;
            }
            // BSWAP r32 / r64 (`0F C8..CF`)
            if (0xC8..=0xCF).contains(&op2) {
                let dst = ((op2 - 0xC8) as usize) | rex_b;
                let next_val = reg_get(&regs, dst).map(|v| {
                    if rex_w {
                        v.swap_bytes()
                    } else {
                        (v as u32).swap_bytes() as u64
                    }
                });
                reg_set(&mut regs, dst, next_val);
                continue;
            }
            if matches!(op2, 0xB6 | 0xB7 | 0xBE | 0xBF) {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let m = (modrm >> 6) & 3;
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                let rm_raw = (modrm & 7) as usize;
                pos += mlen;
                if m == 3 {
                    let src_val = if matches!(op2, 0xB6 | 0xBE) && rex == 0 && rm_raw >= 4 {
                        reg_get(&regs, rm_raw - 4).map(|v| (v >> 8) & 0xFF)
                    } else {
                        reg_get(&regs, rm_raw | rex_b)
                    };
                    let next_val = src_val.map(|v| match op2 {
                        0xB6 => v & 0xFF,
                        0xB7 => v & 0xFFFF,
                        0xBE => sign_ext8(v as u8) & mask,
                        0xBF => ((v as u16 as i16) as i64 as u64) & mask,
                        _ => v,
                    });
                    reg_set(&mut regs, reg, next_val);
                } else {
                    reg_set(&mut regs, reg, None);
                }
                continue;
            }
            if (0x40..=0x4F).contains(&op2) {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                reg_set(&mut regs, reg, None);
                pos += mlen;
                continue;
            }
            return (false, insns, None);
        }

        // 15. 3-operand IMUL (0x69 imm32 / 0x6B imm8) & misc 1-byte / 8-bit ops
        if op == 0x69 || op == 0x6B {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let imm_len = if op == 0x6B { 1 } else { 4 };
            if pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm = if op == 0x6B {
                sign_ext8(at(win, pos + mlen).unwrap_or(0))
            } else {
                sign_ext32(r_u32(win, pos + mlen, true).unwrap_or(0))
            };
            pos += mlen + imm_len;
            let next_val = if m == 3 {
                reg_get(&regs, rm).map(|v| v.wrapping_mul(imm) & mask)
            } else {
                None
            };
            reg_set(&mut regs, reg, next_val);
            continue;
        }
        if op == 0x98 || op == 0x99 {
            if op == 0x99 {
                regs[2] = None;
            }
            continue;
        }
        if matches!(op, 0x88 | 0x8A | 0x84 | 0x38 | 0x3A | 0x30 | 0x32) {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if (op == 0x30 || op == 0x32) && m == 3 && reg == rm {
                let next_val = reg_get(&regs, reg).map(|v| v & !0xFF);
                reg_set(&mut regs, reg, next_val);
            } else if op == 0x8A {
                reg_set(&mut regs, reg, None);
            } else if op == 0x88 && m == 3 {
                reg_set(&mut regs, rm, None);
            }
            continue;
        }
        if op == 0xA8 || op == 0x3C {
            if pos + 1 > n {
                return (false, insns, None);
            }
            pos += 1;
            continue;
        }

        return (false, insns, None);
    }

    if let Some(joined) = cfg.take_target(n) {
        regs = if path_dead { joined.regs } else { std::array::from_fn(|i| if regs.get(i) == joined.regs.get(i) { regs.get(i).copied().flatten() } else { None }) };
        path_dead = false;
    }
    if path_dead {
        return (false, insns, None);
    }
    (pos == n, insns, reg_get(&regs, target_reg & 15))
}

pub(super) fn vaddr_to_file_offset(pt_loads: &[PtLoad], data_len: usize, va: u64) -> Option<(usize, bool)> {
    for seg in pt_loads {
        let end_va = seg.vaddr.saturating_add(seg.filesz as u64);
        if va >= seg.vaddr && va < end_va {
            let off = seg.offset.saturating_add((va - seg.vaddr) as usize);
            if off < data_len {
                return Some((off, seg.is_writable));
            }
        }
    }
    None
}

/// Detect `mov eax/rax, param_reg` trampoline in the 24 bytes before `0f 05`
/// and return `(stub_start_vma, mov_vma, param_reg_idx)`.
pub(super) fn detect_x64_syscall_trampoline(buf: &[u8], sc_idx: usize, base_vma: u64) -> Option<(u64, u64, usize)> {
    let win_start = sc_idx.saturating_sub(24);
    let win = buf.get(win_start..sc_idx)?;
    if win.len() < 2 {
        return None;
    }
    // Look for `89 f8` (mov eax, edi -> reg 7), `89 f0` (esi -> 6), `89 d0` (edx -> 2), `89 c8` (ecx -> 1)
    let mut found: Option<(usize, usize)> = None;
    for i in (0..win.len() - 1).rev() {
        if at(win, i) == Some(0x89) {
            let param_reg = match at(win, i + 1) {
                Some(0xF8) => Some(7usize), // edi/rdi
                Some(0xF0) => Some(6usize), // esi/rsi
                Some(0xD0) => Some(2usize), // edx/rdx
                Some(0xC8) => Some(1usize), // ecx/rcx
                _ => None,
            };
            if let Some(pr) = param_reg {
                // Include optional 0x48 REX.W prefix
                let mov_off = if i > 0 && matches!(at(win, i - 1), Some(0x48 | 0x4C)) {
                    win_start + i - 1
                } else {
                    win_start + i
                };
                found = Some((mov_off, pr));
                break;
            }
        }
    }
    let (mov_off, param_reg) = found?;
    // Scan back up to 16 bytes for `endbr64` (`f3 0f 1e fa`) or a preceding `ret` (`c3`) / `nop` boundary
    let mut stub_start = mov_off;
    let back_lo = mov_off.saturating_sub(16);
    if mov_off >= 4 && buf.get(mov_off - 4..mov_off) == Some(b"\xf3\x0f\x1e\xfa") {
        stub_start = mov_off - 4;
    } else if let Some(rel) = buf
        .get(back_lo..mov_off)
        .and_then(|s| memmem::rfind(s, b"\xf3\x0f\x1e\xfa"))
    {
        stub_start = back_lo + rel;
    } else {
        for p in (back_lo..mov_off).rev() {
            if matches!(at(buf, p), Some(0xC3 | 0xCC)) {
                stub_start = p + 1;
                break;
            }
        }
    }
    Some((
        base_vma.wrapping_add(stub_start as u64),
        base_vma.wrapping_add(mov_off as u64),
        param_reg,
    ))
}

/// Detect RIP-relative `.rodata` syscall lookup table loaded right before `0f 05`:
/// e.g. `lea rax, [rip + disp32]` (`48 8d 05 ...`) + `mov eax, [rax + idx*4]` (`8b 04 ..`) + `syscall`
pub(super) fn extract_rodata_syscall_table(
    buf: &[u8],
    sc_idx: usize,
    base_vma: u64,
    data: &[u8],
    pt_loads: &[PtLoad],
    le: bool,
) -> Vec<u32> {
    let win_start = sc_idx.saturating_sub(24);
    let Some(win) = buf.get(win_start..sc_idx) else {
        return Vec::new();
    };
    if win.len() < 8 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..win.len().saturating_sub(7) {
        let is_rex = matches!(at(win, i), Some(0x48 | 0x4C));
        if is_rex
            && at(win, i + 1) == Some(0x8D)
            && at(win, i + 2).is_some_and(|b| (b & 0xC7) == 0x05)
        {
            let Some(disp_raw) = r_u32(win, i + 3, le) else {
                continue;
            };
            let next_insn_off = win_start + i + 7;
            // Verify an indexed load into eax/rax (`8b` u32 or `0f b7` u16) follows before `0f 05`
            let tail = win.get(i + 7..).unwrap_or(&[]);
            let is_u32_load = tail.contains(&0x8B);
            let is_u16_load = tail.windows(2).any(|w| w == [0x0F, 0xB7]);
            if !is_u32_load && !is_u16_load {
                continue;
            }
            let table_vma = base_vma
                .wrapping_add(next_insn_off as u64)
                .wrapping_add(sign_ext32(disp_raw));
            let Some((file_off, is_writable)) = vaddr_to_file_offset(pt_loads, data.len(), table_vma) else {
                continue;
            };
            if is_writable {
                continue; // must be in read-only segment / .rodata
            }
            let elem_sz = if is_u16_load && !is_u32_load { 2usize } else { 4usize };
            let mut tbl_vals = Vec::new();
            for k in 0..16 {
                let off = file_off + k * elem_sz;
                let v = if elem_sz == 2 {
                    r_u16(data, off, le).map(|x| x as u32)
                } else {
                    r_u32(data, off, le)
                };
                match v {
                    Some(nr) if (1..=460).contains(&nr) => tbl_vals.push(nr),
                    _ => break,
                }
            }
            if tbl_vals.len() >= 2 {
                out.extend(tbl_vals);
                break;
            }
        }
    }
    out
}

pub(super) fn slice_x64_syscalls_ext(
    exec_vma_chunks: &[(u64, &[u8])],
    data: &[u8],
    pt_loads: &[PtLoad],
    le: bool,
    back_win_len: usize,
    max_scan_bytes: usize,
) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;
    let mut trampolines: Vec<(u64, u64, usize)> = Vec::new();

    for &(base_vma, chunk) in exec_vma_chunks {
        if total_bytes >= max_scan_bytes || sites >= MAX_SYSCALL_SITES {
            break;
        }
        let take = chunk.len().min(max_scan_bytes - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < MAX_SYSCALL_SITES {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\x0f\x05"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 2;
            sites += 1;

            let win_start = idx.saturating_sub(back_win_len);
            let win = buf.get(win_start..idx).unwrap_or(&[]);
            if win.is_empty() {
                continue;
            }
            let mut resolved_val: Option<u32> = None;
            for s in 0..win.len() {
                let (ok, _, rax) = eval_x64_slice_reg(win, s, 0);
                if ok {
                    if let Some(v) = rax {
                        if v <= 512 {
                            recovered.insert(v as u32);
                            resolved_val = Some(v as u32);
                            break;
                        }
                    }
                }
            }

            if (resolved_val.is_none() || resolved_val == Some(0)) && trampolines.len() < 16 {
                // Check for indirect syscall trampoline (`mov eax, edi; ...; syscall`)
                if let Some(tramp) = detect_x64_syscall_trampoline(buf, idx, base_vma) {
                    if !trampolines.contains(&tramp) {
                        trampolines.push(tramp);
                    }
                }
                // Check for RIP-relative `.rodata` syscall dispatch table
                let tbl = extract_rodata_syscall_table(buf, idx, base_vma, data, pt_loads, le);
                recovered.extend(tbl);
            }

            if sites >= 32 && has_high_risk_syscall_cluster(&recovered) {
                return recovered;
            }
        }
    }

    // Inter-procedural caller slicing for detected syscall trampolines (ZERO cost when none exist!)
    if !trampolines.is_empty() && !has_high_risk_syscall_cluster(&recovered) {
        let mut call_sites_sliced = 0usize;
        let mut scan_bytes = 0usize;
        for &(base_vma, chunk) in exec_vma_chunks {
            if scan_bytes >= 1024 * 1024 || call_sites_sliced >= 128 {
                break;
            }
            let take = chunk.len().min(1024 * 1024 - scan_bytes);
            let buf = chunk.get(..take).unwrap_or(chunk);
            scan_bytes += buf.len();

            for off in memchr::memchr_iter(0xE8, buf) {
                if off + 5 > buf.len() || call_sites_sliced >= 128 {
                    break;
                }
                let Some(rel32) = r_u32(buf, off + 1, le) else {
                    continue;
                };
                let target_vma = base_vma
                    .wrapping_add((off + 5) as u64)
                    .wrapping_add(sign_ext32(rel32));
                let matched_param = trampolines
                    .iter()
                    .find(|&&(lo, hi, _)| target_vma >= lo && target_vma <= hi)
                    .map(|&(_, _, pr)| pr);
                let Some(param_reg) = matched_param else {
                    continue;
                };
                call_sites_sliced += 1;
                let wstart = off.saturating_sub(32);
                let win = buf.get(wstart..off).unwrap_or(&[]);
                for s in 0..win.len() {
                    let (ok, _, val) = eval_x64_slice_reg(win, s, param_reg);
                    if ok {
                        if let Some(v) = val {
                            if v <= 512 {
                                recovered.insert(v as u32);
                                break;
                            }
                        }
                    }
                }
                if has_high_risk_syscall_cluster(&recovered) {
                    return recovered;
                }
            }
        }
    }

    recovered
}

pub(super) fn has_high_risk_syscall_cluster(syscalls: &HashSet<u32>) -> bool {
    (syscalls.contains(&319) && syscalls.contains(&322))
        || (syscalls.contains(&101) && syscalls.contains(&311))
        || (syscalls.contains(&321) && (syscalls.contains(&175) || syscalls.contains(&313)))
        || (syscalls.contains(&41)
            && syscalls.contains(&42)
            && syscalls.contains(&33)
            && syscalls.contains(&59))
        || (syscalls.contains(&425) && syscalls.contains(&323))
        || (syscalls.contains(&272) && syscalls.contains(&308) && syscalls.contains(&165))
}

pub(super) fn map_ia32_to_x64(nr: u32) -> Option<u32> {
    match nr {
        11 => Some(59),   // execve
        21 => Some(165),  // mount
        26 => Some(101),  // ptrace
        63 => Some(33),   // dup2
        102 => Some(41),  // socketcall
        125 => Some(10),  // mprotect
        128 => Some(175), // init_module
        310 => Some(272), // unshare
        346 => Some(308), // setns
        348 => Some(311), // process_vm_writev
        350 => Some(313), // finit_module
        356 => Some(319), // memfd_create
        357 => Some(321), // bpf
        358 => Some(322), // execveat
        374 => Some(323), // userfaultfd
        425 => Some(425), // io_uring_setup
        _ => None,
    }
}

pub(super) fn slice_ia32_syscalls(exec_chunks: &[&[u8]], max_sites: usize, max_bytes: usize) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;

    for &chunk in exec_chunks {
        if total_bytes >= max_bytes || sites >= max_sites {
            break;
        }
        let take = chunk.len().min(max_bytes - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < max_sites {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\xcd\x80"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 2;
            sites += 1;

            let win_start = idx.saturating_sub(32);
            let win = buf.get(win_start..idx).unwrap_or(&[]);
            if win.is_empty() {
                continue;
            }
            for s in 0..win.len() {
                let (ok, _, eax) = eval_x64_slice(win, s);
                if ok {
                    if let Some(v) = eax {
                        if let Some(mapped) = map_ia32_to_x64(v as u32) {
                            recovered.insert(mapped);
                            break;
                        }
                    }
                }
            }
        }
    }
    recovered
}

pub(super) fn map_arm64_to_x64(nr: u32) -> Option<u32> {
    match nr {
        24 => Some(33),   // dup3
        40 => Some(165),  // mount
        97 => Some(272),  // unshare
        105 => Some(175), // init_module
        117 => Some(101), // ptrace
        198 => Some(41),  // socket
        203 => Some(42),  // connect
        221 => Some(59),  // execve
        226 => Some(10),  // mprotect
        268 => Some(308), // setns
        271 => Some(311), // process_vm_writev
        273 => Some(313), // finit_module
        279 => Some(319), // memfd_create
        280 => Some(321), // bpf
        281 => Some(322), // execveat
        282 => Some(323), // userfaultfd
        425 => Some(425), // io_uring_setup
        _ => None,
    }
}

/// Wave 2 #3: AArch64 (`EM_AARCH64 = 183`) fixed-width 32-bit `svc #0` (`0xD4000001`) slicer.
pub(super) fn slice_arm64_syscalls(exec_chunks: &[&[u8]], le: bool) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;
    let svc_bytes: &[u8] = if le {
        b"\x01\x00\x00\xd4"
    } else {
        b"\xd4\x00\x00\x01"
    };

    for &chunk in exec_chunks {
        if total_bytes >= MAX_EXEC_SCAN_BYTES || sites >= MAX_SYSCALL_SITES {
            break;
        }
        let take = chunk.len().min(MAX_EXEC_SCAN_BYTES - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < MAX_SYSCALL_SITES {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, svc_bytes))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 4;
            if !idx.is_multiple_of(4) {
                continue;
            }
            sites += 1;

            let win_start = idx.saturating_sub(64) & !3;
            let mut regs: [Option<u64>; 32] = [None; 32];
            regs[31] = Some(0); // XZR/WZR
            let mut cfg = micro_cfg::RegArrayMicroCfg::<32>::default();
            let mut path_dead = false;

            let mut off = win_start;
            while off + 4 <= idx {
                if let Some(joined) = cfg.take_target(off) {
                    if path_dead {
                        regs = joined;
                        path_dead = false;
                    } else {
                        for (dst, &src) in regs.iter_mut().zip(joined.iter()) {
                            if *dst != src {
                                *dst = None;
                            }
                        }
                    }
                    regs[31] = Some(0);
                } else if path_dead {
                    if let Some(next_t) = cfg.next_target_from(off) {
                        off = next_t;
                        continue;
                    }
                    break;
                }
                let insn = r_u32(buf, off, le).unwrap_or(0);
                let insn_off = off;
                off += 4;
                if insn == 0xD400_0001 {
                    // Prior svc #0 clears x0 & x8
                    regs[0] = None;
                    regs[8] = None;
                    continue;
                }
                if (insn & 0xFFFF_FC1F) == 0xD65F_0000 || (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
                    // RET / BR indirect jump: sound invalidation
                    regs = [None; 32];
                    regs[31] = Some(0);
                    path_dead = true;
                    continue;
                }
                if (insn >> 26) == 0x25 || (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
                    // BL / BLR clobbers caller-saved x0..=x18
                    for r in 0..19 {
                        reg_set(&mut regs, r, None);
                    }
                    continue;
                }
                if (insn >> 26) == 0x05 {
                    // Unconditional branch B imm26 (forward-jump propagation within window)
                    let imm26 = insn & 0x03FF_FFFF;
                    let simm = (((imm26 as i32) << 6) >> 6) as i64;
                    let disp = simm * 4;
                    if let Some(tgt) = micro_cfg::forward_target(insn_off, disp, idx) {
                        if tgt.is_multiple_of(4) && cfg.record_edge(tgt, insn_off, idx, regs) {
                            path_dead = true;
                            if let Some(next_t) = cfg.next_target_from(off) {
                                off = next_t;
                                continue;
                            }
                        }
                    }
                    regs = [None; 32];
                    regs[31] = Some(0);
                    path_dead = true;
                    continue;
                }
                if (insn & 0xFF00_0010) == 0x5400_0000 {
                    // Conditional branch B.cond imm19
                    let imm19 = (insn >> 5) & 0x0007_FFFF;
                    let simm = (((imm19 as i32) << 13) >> 13) as i64;
                    let disp = simm * 4;
                    if let Some(tgt) = micro_cfg::forward_target(insn_off, disp, idx) {
                        if tgt.is_multiple_of(4) {
                            let _ = cfg.record_edge(tgt, insn_off, idx, regs);
                        }
                    } else if disp < 0 {
                        regs = [None; 32];
                        regs[31] = Some(0);
                    }
                    continue;
                }
                let rd = (insn & 0x1F) as usize;
                let sf = (insn >> 31) & 1;
                let mask = if sf == 1 { u64::MAX } else { 0xFFFF_FFFF };

                // MOVZ: (insn & 0x7F80_0000) == 0x5280_0000
                if (insn & 0x7F80_0000) == 0x5280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 {
                        reg_set(&mut regs, rd, Some((imm16 << (hw * 16)) & mask));
                    }
                }
                // MOVK: (insn & 0x7F80_0000) == 0x7280_0000
                else if (insn & 0x7F80_0000) == 0x7280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 && (sf == 1 || hw < 2) {
                        let shift = hw * 16;
                        let next_val = reg_get(&regs, rd)
                            .map(|cur| ((cur & !(0xFFFFu64 << shift)) | (imm16 << shift)) & mask);
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // MOVN: (insn & 0x7F80_0000) == 0x1280_0000
                else if (insn & 0x7F80_0000) == 0x1280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 && (sf == 1 || hw < 2) {
                        reg_set(&mut regs, rd, Some((!(imm16 << (hw * 16))) & mask));
                    }
                }
                // ADD immediate: (insn & 0x7F00_0000) == 0x1100_0000
                else if (insn & 0x7F00_0000) == 0x1100_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let mut imm12 = ((insn >> 10) & 0xFFF) as u64;
                    if ((insn >> 22) & 1) == 1 {
                        imm12 <<= 12;
                    }
                    if rd < 31 {
                        let next_val = if rn < 31 {
                            reg_get(&regs, rn).map(|v| v.wrapping_add(imm12) & mask)
                        } else {
                            None
                        };
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // SUB immediate: (insn & 0x7F00_0000) == 0x5100_0000
                else if (insn & 0x7F00_0000) == 0x5100_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let mut imm12 = ((insn >> 10) & 0xFFF) as u64;
                    if ((insn >> 22) & 1) == 1 {
                        imm12 <<= 12;
                    }
                    if rd < 31 {
                        let next_val = if rn < 31 {
                            reg_get(&regs, rn).map(|v| v.wrapping_sub(imm12) & mask)
                        } else {
                            None
                        };
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // MOV register (ORR Rd, XZR, Rm): (insn & 0x7FE0_FFE0) == 0x2A00_03E0
                else if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    if rd < 31 {
                        let next_val = reg_get(&regs, rm).map(|v| v & mask);
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // ADD shifted register: (insn & 0x7F20_0000) == 0x0B00_0000
                else if (insn & 0x7F20_0000) == 0x0B00_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    let shift_t = (insn >> 22) & 3;
                    let imm6 = (insn >> 10) & 0x3F;
                    if rd < 31 {
                        let next_val = match (reg_get(&regs, rn), reg_get(&regs, rm)) {
                            (Some(a), Some(b)) if shift_t < 3 && (sf == 1 || imm6 < 32) => {
                                let bm = b & mask;
                                let bs = match shift_t {
                                    0 => bm.wrapping_shl(imm6) & mask,
                                    1 => bm.wrapping_shr(imm6) & mask,
                                    _ if sf == 1 => ((bm as i64) >> imm6) as u64,
                                    _ => (((bm as u32) as i32) >> imm6) as u32 as u64,
                                };
                                Some(a.wrapping_add(bs) & mask)
                            }
                            _ => None,
                        };
                        reg_set(&mut regs, rd, next_val);
                    }
                }
            }

            if let Some(joined) = cfg.take_target(idx) {
                if path_dead {
                    regs = joined;
                    path_dead = false;
                } else {
                    for (dst, &src) in regs.iter_mut().zip(joined.iter()) {
                        if *dst != src {
                            *dst = None;
                        }
                    }
                }
            }
            if !path_dead {
                if let Some(x8) = regs[8] {
                    if x8 <= 512 {
                        if let Some(mapped) = map_arm64_to_x64(x8 as u32) {
                            recovered.insert(mapped);
                        }
                    }
                }
            }
        }
    }
    recovered
}

pub(super) fn map_riscv_to_x64(nr: u32) -> Option<u32> {
    match nr {
        24 => Some(33),          // dup3
        40 => Some(165),         // mount
        97 => Some(272),         // unshare
        105 => Some(175),        // init_module
        117 => Some(101),        // ptrace
        198 => Some(41),         // socket
        203 => Some(42),         // connect
        221 => Some(59),         // execve
        226 => Some(10),         // mprotect
        268 => Some(308),        // setns
        270 | 271 => Some(311),  // process_vm_writev
        273 => Some(313),        // finit_module
        279 => Some(319),        // memfd_create
        280 => Some(321),        // bpf
        281 => Some(322),        // execveat
        282 => Some(323),        // userfaultfd
        425 => Some(425),        // io_uring_setup
        _ => None,
    }
}

#[inline]
fn sign_extend_6(imm: u16) -> i64 {
    if (imm & 0x20) != 0 {
        i64::from(imm | 0xFFC0) as i16 as i64
    } else {
        i64::from(imm & 0x1F)
    }
}

/// Evaluate a single RISC-V64 (RV64GC) mixed 16-bit RVC / 32-bit RV instruction stream
/// from `start` to `site` (guaranteed variable-width boundary aligned to `site`).
fn step_riscv_rvc16(
    hw: u16,
    insn_pc: usize,
    site: usize,
    pc: &mut usize,
    regs: &mut [Option<u64>; 32],
    cfg: &mut micro_cfg::RegArrayMicroCfg<32>,
    path_dead: &mut bool,
) {
    let op = hw & 0x3;
    let funct3 = (hw >> 13) & 0x7;
    if op == 0x1 && funct3 == 5 {
        let imm = (((hw >> 12) & 1) << 11)
            | (((hw >> 11) & 1) << 4)
            | (((hw >> 9) & 3) << 8)
            | (((hw >> 8) & 1) << 10)
            | (((hw >> 7) & 1) << 6)
            | (((hw >> 6) & 1) << 7)
            | (((hw >> 3) & 7) << 1)
            | (((hw >> 2) & 1) << 5);
        let disp = i64::from((((imm as i16) << 4) >> 4) as i32);
        if let Some(tgt) = micro_cfg::forward_target(insn_pc, disp, site) {
            if (tgt & 1) == 0 && cfg.record_edge(tgt, insn_pc, site, *regs) {
                *path_dead = true;
                if let Some(next_t) = cfg.next_target_from(*pc) {
                    *pc = next_t;
                    return;
                }
            }
        }
        *regs = [None; 32];
        regs[0] = Some(0);
        *path_dead = true;
        return;
    }
    if op == 0x1 && matches!(funct3, 6 | 7) {
        *regs = [None; 32];
        regs[0] = Some(0);
        return;
    }
    match op {
        0x0 if matches!(funct3, 0 | 2 | 3) => {
            reg_set(regs, 8 + (((hw >> 2) & 0x7) as usize), None);
        }
        0x1 => {
            let rd = ((hw >> 7) & 0x1F) as usize;
            let imm6_raw = (((hw >> 12) & 1) << 5) | ((hw >> 2) & 0x1F);
            let imm6 = sign_extend_6(imm6_raw);
            match funct3 {
                0 | 1 if rd != 0 => {
                    let next_val = reg_get(regs, rd).map(|v| v.wrapping_add(imm6 as u64) & 0xFFFF_FFFF);
                    reg_set(regs, rd, next_val);
                }
                2 if rd != 0 => reg_set(regs, rd, Some((imm6 as u64) & 0xFFFF_FFFF)),
                3 if rd != 0 && rd != 2 => reg_set(regs, rd, Some(((imm6 as u64) << 12) & 0xFFFF_FFFF)),
                4 => {
                    let rd_p = 8 + (((hw >> 7) & 0x7) as usize);
                    let subop = (hw >> 10) & 0x3;
                    let shamt = u32::from(imm6_raw & 0x3F);
                    match subop {
                        0 => reg_set(regs, rd_p, reg_get(regs, rd_p).map(|v| if shamt >= 32 { 0 } else { (v >> shamt) & 0xFFFF_FFFF })),
                        1 => reg_set(regs, rd_p, reg_get(regs, rd_p).map(|v| if shamt >= 32 { if (v as i32) < 0 { 0xFFFF_FFFF } else { 0 } } else { ((v as u32 as i32) >> shamt) as u32 as u64 })),
                        2 => reg_set(regs, rd_p, reg_get(regs, rd_p).map(|v| (v & (imm6 as u64)) & 0xFFFF_FFFF)),
                        3 => {
                            let rs2_p = 8 + (((hw >> 2) & 0x7) as usize);
                            let (bit12, sub2) = ((hw >> 12) & 1, (hw >> 5) & 0x3);
                            let next_val = match (reg_get(regs, rd_p), reg_get(regs, rs2_p)) {
                                (Some(a), Some(b)) => match (bit12, sub2) {
                                    (0, 0) | (1, 0) => Some(a.wrapping_sub(b) & 0xFFFF_FFFF),
                                    (0, 1) => Some((a ^ b) & 0xFFFF_FFFF),
                                    (0, 2) => Some((a | b) & 0xFFFF_FFFF),
                                    (0, 3) => Some((a & b) & 0xFFFF_FFFF),
                                    (1, 1) => Some(a.wrapping_add(b) & 0xFFFF_FFFF),
                                    _ => None,
                                },
                                _ => None,
                            };
                            reg_set(regs, rd_p, next_val);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        0x2 => {
            let rd = ((hw >> 7) & 0x1F) as usize;
            let rs2 = ((hw >> 2) & 0x1F) as usize;
            let bit12 = (hw >> 12) & 1;
            match funct3 {
                0 if rd != 0 => {
                    let shamt = u32::from((bit12 << 5) | ((hw >> 2) & 0x1F));
                    reg_set(regs, rd, reg_get(regs, rd).map(|v| v.wrapping_shl(shamt) & 0xFFFF_FFFF));
                }
                2 | 3 if rd != 0 => reg_set(regs, rd, None),
                4 => {
                    if bit12 == 0 {
                        if rs2 != 0 && rd != 0 {
                            let val = reg_get(regs, rs2);
                            reg_set(regs, rd, val);
                        } else if rd != 0 && rs2 == 0 {
                            *regs = [None; 32];
                            regs[0] = Some(0);
                            *path_dead = true;
                        }
                    } else if rd == 0 && rs2 == 0 {
                        reg_set(regs, 17, None);
                    } else if rs2 != 0 && rd != 0 {
                        let next_val = match (reg_get(regs, rd), reg_get(regs, rs2)) {
                            (Some(a), Some(b)) => Some(a.wrapping_add(b) & 0xFFFF_FFFF),
                            _ => None,
                        };
                        reg_set(regs, rd, next_val);
                    } else if rd != 0 && rs2 == 0 {
                        *regs = [None; 32];
                        regs[0] = Some(0);
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn eval_riscv_stream(chunk: &[u8], start: usize, site: usize) -> Option<u32> {
    let mut regs: [Option<u64>; 32] = [None; 32];
    regs[0] = Some(0); // x0 (zero)
    let mut cfg = micro_cfg::RegArrayMicroCfg::<32>::default();
    let mut path_dead = false;
    let mut pc = start;
    while pc + 2 <= site {
        if let Some(joined) = cfg.take_target(pc) {
            if path_dead {
                regs = joined;
                path_dead = false;
            } else {
                for (dst, &src) in regs.iter_mut().zip(joined.iter()) {
                    if *dst != src {
                        *dst = None;
                    }
                }
            }
            regs[0] = Some(0);
        } else if path_dead {
            if let Some(next_t) = cfg.next_target_from(pc) {
                pc = next_t;
                continue;
            }
            return None;
        }
        let hw = r_u16(chunk, pc, true).unwrap_or(0);
        if (hw & 0x3) != 0x3 {
            let insn_pc = pc;
            pc += 2;
            step_riscv_rvc16(hw, insn_pc, site, &mut pc, &mut regs, &mut cfg, &mut path_dead);
            continue;
        }

        // Standard 32-bit RV instruction
        if pc + 4 > site {
            break;
        }
        let insn = r_u32(chunk, pc, true).unwrap_or(0);
        let insn_pc = pc;
        pc += 4;
        if insn == 0x0000_0073 || insn == 0x0010_0073 {
            // prior ecall / ebreak clears a7 (x17)
            reg_set(&mut regs, 17, None);
            continue;
        }
        let opcode = insn & 0x7F;
        let rd = ((insn >> 7) & 0x1F) as usize;
        let funct3 = (insn >> 12) & 0x7;
        let rs1 = ((insn >> 15) & 0x1F) as usize;
        let rs2 = ((insn >> 20) & 0x1F) as usize;
        if opcode == 0x6F && rd == 0 {
            // JAL x0, imm (unconditional forward jump skipping junk/trampoline bytes)
            let imm = (((insn >> 31) & 1) << 20)
                | (((insn >> 12) & 0xFF) << 12)
                | (((insn >> 20) & 1) << 11)
                | (((insn >> 21) & 0x3FF) << 1);
            let disp = i64::from(((imm as i32) << 11) >> 11);
            if let Some(tgt) = micro_cfg::forward_target(insn_pc, disp, site) {
                if (tgt & 1) == 0 && cfg.record_edge(tgt, insn_pc, site, regs) {
                    path_dead = true;
                    if let Some(next_t) = cfg.next_target_from(pc) {
                        pc = next_t;
                        continue;
                    }
                }
            }
            regs = [None; 32];
            regs[0] = Some(0);
            path_dead = true;
            continue;
        }
        if opcode == 0x67 && rd == 0 {
            // jalr x0, rs1, imm
            regs = [None; 32];
            regs[0] = Some(0);
            path_dead = true;
            continue;
        }
        if opcode == 0x63 {
            // BRANCH: sound conservative reset
            regs = [None; 32];
            regs[0] = Some(0);
            continue;
        }
        if rd == 0 {
            continue;
        }
        match opcode {
            0x37 => {
                // lui rd, imm
                reg_set(&mut regs, rd, Some(u64::from(insn & 0xFFFF_F000)));
            }
            0x13 | 0x1B => {
                // OP-IMM / OP-IMM-32
                let imm_i = i64::from((insn as i32) >> 20);
                let imm_u = (imm_i as u64) & 0xFFFF_FFFF;
                let shamt = if opcode == 0x1B { (insn >> 20) & 0x1F } else { (insn >> 20) & 0x3F };
                let is_arith = ((insn >> 30) & 1) != 0;
                let next_val = reg_get(&regs, rs1).and_then(|base| match funct3 {
                    0 => Some(base.wrapping_add(imm_i as u64) & 0xFFFF_FFFF), // addi / addiw
                    6 => Some((base | imm_u) & 0xFFFF_FFFF),                  // ori
                    4 => Some((base ^ imm_u) & 0xFFFF_FFFF),                  // xori
                    7 => Some((base & imm_u) & 0xFFFF_FFFF),                  // andi
                    1 => Some(if shamt >= 32 { 0 } else { (base << shamt) & 0xFFFF_FFFF }), // slli / slliw
                    5 if is_arith => Some(if shamt >= 32 {
                        if (base as i32) < 0 { 0xFFFF_FFFF } else { 0 }
                    } else {
                        ((base as u32 as i32) >> shamt) as u32 as u64
                    }), // srai / sraiw
                    5 => Some(if shamt >= 32 { 0 } else { (base >> shamt) & 0xFFFF_FFFF }), // srli / srliw
                    _ => None,
                });
                reg_set(&mut regs, rd, next_val);
            }
            0x33 | 0x3B => {
                // OP / OP-32
                let funct7 = (insn >> 25) & 0x7F;
                let next_val = match (reg_get(&regs, rs1), reg_get(&regs, rs2)) {
                    (Some(a), Some(b)) => match (funct3, funct7) {
                        (0, 0) => Some(a.wrapping_add(b) & 0xFFFF_FFFF),
                        (0, 0x20) => Some(a.wrapping_sub(b) & 0xFFFF_FFFF),
                        (4, 0) => Some((a ^ b) & 0xFFFF_FFFF),
                        (6, 0) => Some((a | b) & 0xFFFF_FFFF),
                        (7, 0) => Some((a & b) & 0xFFFF_FFFF),
                        _ => None,
                    },
                    _ => None,
                };
                reg_set(&mut regs, rd, next_val);
            }
            0x67 => {
                // jalr rd, rs1, imm
                regs = [None; 32];
                regs[0] = Some(0);
            }
            0x03 | 0x17 | 0x6F => {
                // load / auipc / jal
                reg_set(&mut regs, rd, None);
            }
            _ => {}
        }
    }
    if let Some(joined) = cfg.take_target(site) {
        if path_dead {
            regs = joined;
            path_dead = false;
        } else {
            for (dst, &src) in regs.iter_mut().zip(joined.iter()) {
                if *dst != src {
                    *dst = None;
                }
            }
        }
    }
    if path_dead {
        return None;
    }
    if let Some(val) = reg_get(&regs, 17) {
        if val <= 512 {
            return Some(val as u32);
        }
    }
    None
}

/// Synchronize mixed 16-bit RVC (`(hw & 0x3) != 0x3`) and 32-bit RV instruction
/// boundaries backward from `site` via O(window) reachability DP so 16-bit compressed
/// instructions (`c.nop`, `c.li`, `c.mv`) never desync register slicing (`RT_A30`).
fn eval_riscv_window(chunk: &[u8], win_start: usize, site: usize) -> Option<u32> {
    if site < win_start + 2 {
        return None;
    }
    let span = site - win_start;
    let steps = (span / 2).min(RISCV_BACK_INSNS * 2);
    let aligned_start = site - steps * 2;
    let mut reaches = [false; RISCV_BACK_INSNS * 2 + 1];
    if let Some(slot) = reaches.get_mut(steps) {
        *slot = true;
    }
    for k in (0..steps).rev() {
        let pos = aligned_start + k * 2;
        let hw = r_u16(chunk, pos, true).unwrap_or(0);
        let ok = if (hw & 0x3) != 0x3 {
            reaches.get(k + 1).copied().unwrap_or(false)
        } else {
            k + 2 <= steps && reaches.get(k + 2).copied().unwrap_or(false)
        };
        if let Some(slot) = reaches.get_mut(k) {
            *slot = ok;
        }
    }

    // Try the earliest synchronized start, and if needed the earliest alternate-parity
    // synchronized start (handles `aligned_start` cutting across a 32-bit instruction).
    let mut first_k: Option<usize> = None;
    let mut alt_k: Option<usize> = None;
    for k in 0..steps {
        if reaches.get(k) == Some(&true) {
            if let Some(fk) = first_k {
                if (k & 1) != (fk & 1) && alt_k.is_none() {
                    alt_k = Some(k);
                    break;
                }
            } else {
                first_k = Some(k);
            }
        }
    }
    if let Some(fk) = first_k {
        if let Some(nr) = eval_riscv_stream(chunk, aligned_start + fk * 2, site) {
            return Some(nr);
        }
    }
    if let Some(ak) = alt_k {
        if let Some(nr) = eval_riscv_stream(chunk, aligned_start + ak * 2, site) {
            return Some(nr);
        }
    }
    None
}

/// Bounded O(n) RISC-V (`EM_RISCV = 243`) little-endian raw-syscall (`ecall` / `a7`) backward slicer
/// supporting mixed 16-bit RVC and 32-bit RV64GC instructions.
pub(super) fn slice_riscv_syscalls(exec_chunks: &[&[u8]]) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;

    for &chunk in exec_chunks {
        if total_bytes >= MAX_EXEC_SCAN_BYTES || sites >= MAX_SYSCALL_SITES {
            break;
        }
        let take = chunk.len().min(MAX_EXEC_SCAN_BYTES - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while search + 4 <= buf.len() && sites < MAX_SYSCALL_SITES {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\x73\x00\x00\x00"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 2;
            if (idx & 1) != 0 {
                continue;
            }
            sites += 1;
            let win_start = idx.saturating_sub(RISCV_BACK_INSNS * 4) & !1;
            if let Some(nr) = eval_riscv_window(buf, win_start, idx) {
                if let Some(mapped) = map_riscv_to_x64(nr) {
                    recovered.insert(mapped);
                }
            }
        }
    }
    recovered
}

// ---------------------------------------------------------------------------
// Fast O(n) .rodata / .data XOR Recovery:
//   (1) Single-Byte Delta-XOR Aho-Corasick
//   (2) Rolling Linear XOR: b[i] ^ ((seed + step*i) & 0xFF)  (Wave 2 #4!)
//   (3) Repeating Multi-Byte XOR (2..=8 B)                   (Wave 2 #5!)
// ---------------------------------------------------------------------------
pub(super) enum RodataXorRecovery {
    SingleByte {
        key: u8,
        hits: Vec<String>,
        text: Vec<u8>,
    },
    Rolling {
        seed: u8,
        step: u8,
        hits: Vec<String>,
        text: Vec<u8>,
    },
    MultiByte {
        key: Vec<u8>,
        hits: Vec<String>,
        text: Vec<u8>,
    },
}

pub(super) fn recover_xor_rodata_all(rodata: &[u8]) -> Option<RodataXorRecovery> {
    let sample = rodata
        .get(..rodata.len().min(MAX_RODATA_XOR_BYTES))
        .unwrap_or(rodata);
    let n = sample.len();
    if n < 16 {
        return None;
    }

    // 1. Single-byte XOR via O(n) Delta-XOR Aho-Corasick
    let mut delta = Vec::with_capacity(n - 1);
    for (&a, &b) in sample.iter().zip(sample.iter().skip(1)) {
        delta.push(a ^ b);
    }
    let mut key_hits: HashMap<u8, Vec<String>> = HashMap::new();
    for mat in delta_xor_ac().find_iter(&delta) {
        let pos = mat.start();
        let pid = mat.pattern().as_usize();
        let Some(&crib) = RODATA_XOR_CRIBS.get(pid) else {
            continue;
        };
        if pos + crib.len() > n {
            continue;
        }
        let (Some(sp), Some(c0)) = (at(sample, pos), at(crib, 0)) else {
            continue;
        };
        let k = sp ^ c0;
        if k == 0 {
            continue;
        }
        if sample
            .get(pos..pos + crib.len())
            .is_some_and(|sl| sl.iter().zip(crib.iter()).all(|(&a, &b)| (a ^ k) == b))
        {
            let name = String::from_utf8_lossy(crib).into_owned();
            let list = key_hits.entry(k).or_default();
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    if let Some((&best_key, hits)) = key_hits.iter().max_by_key(|(_, v)| v.len()) {
        let decoded: Vec<u8> = sample.iter().map(|&b| b ^ best_key).collect();
        let runs = extract_ascii_runs(&decoded, 4, 512);
        let text = runs.join(&b'\n');
        return Some(RodataXorRecovery::SingleByte {
            key: best_key,
            hits: hits.clone(),
            text,
        });
    }

    // 2. Rolling linear XOR: key[j] = (k0 + step * j) & 0xFF, step != 0 (Wave 2 #4!)
    // Fast-skip printable ASCII / zero runs; check canonical >=12B cribs -> < 0.15 ms on 64 KiB!
    const ROLLING_CRIBS: &[&[u8]] = &[
        b"memfd_create",
        b"/proc/self/fd/",
        b".aws/credentials",
        b"169.254.169.254",
        b"curl_easy_perform",
        b"process_vm_writev",
    ];
    let roll_n = n.min(32768);
    for &crib in ROLLING_CRIBS {
        let clen = crib.len();
        if roll_n < clen {
            continue;
        }
        let (Some(c0), Some(c1), Some(c2)) = (at(crib, 0), at(crib, 1), at(crib, 2)) else {
            continue;
        };
        let mut pos = 0usize;
        let max_pos = roll_n - clen;
        while pos <= max_pos {
            let (Some(s0), Some(s1), Some(s2)) =
                (at(sample, pos), at(sample, pos + 1), at(sample, pos + 2))
            else {
                break;
            };
            // Fast skip zero padding & printable ASCII runs (massive speedup on /usr/bin .rodata!)
            if s0 == 0 && s1 == 0 && s2 == 0 {
                pos += 3;
                continue;
            }
            if (0x20..=0x7E).contains(&s0)
                && (0x20..=0x7E).contains(&s1)
                && (0x20..=0x7E).contains(&s2)
                && (pos + 3 <= max_pos && at(sample, pos + 3).is_some_and(|b| (0x20..=0x7E).contains(&b)))
            {
                // Still check if s0^c0 has a rolling step only when not pure English text run
                let k0 = s0 ^ c0;
                let k1 = s1 ^ c1;
                let step = k1.wrapping_sub(k0);
                if step == 0 || (s2 ^ c2) != k1.wrapping_add(step) {
                    pos += 1;
                    continue;
                }
            }
            let k0 = s0 ^ c0;
            let k1 = s1 ^ c1;
            let step = k1.wrapping_sub(k0);
            if step != 0 && (s2 ^ c2) == k1.wrapping_add(step) {
                let Some(cand) = sample.get(pos..pos + clen) else {
                    break;
                };
                let mut ok = true;
                for (j, (&sb, &cb)) in cand.iter().zip(crib.iter()).enumerate().skip(3) {
                    let expected_k = k0.wrapping_add(step.wrapping_mul(j as u8));
                    if (sb ^ cb) != expected_k {
                        ok = false;
                        break;
                    }
                }
                if ok && count_distinct_bytes(cand) >= 6 {
                    let win_start = pos.saturating_sub(64);
                    let win_end = pos.saturating_add(256).min(n);
                    let mut dec = Vec::with_capacity(win_end - win_start);
                    for (off_rel, &sb) in sample.get(win_start..win_end).unwrap_or(&[]).iter().enumerate() {
                        let idx = win_start + off_rel;
                        let rel = (idx as isize - pos as isize) as i64;
                        let k = (k0 as i64 + (step as i64) * rel).rem_euclid(256) as u8;
                        dec.push(sb ^ k);
                    }
                    let runs = extract_ascii_runs(&dec, 4, 256);
                    let text = runs.join(&b'\n');
                    let mut matched = vec![String::from_utf8_lossy(crib).into_owned()];
                    for &other in RODATA_XOR_CRIBS {
                        if other != crib && memmem::find(&dec, other).is_some() {
                            matched.push(String::from_utf8_lossy(other).into_owned());
                        }
                    }
                    return Some(RodataXorRecovery::Rolling {
                        seed: k0,
                        step,
                        hits: matched,
                        text,
                    });
                }
            }
            pos += 1;
        }
    }

    // 3. Repeating multi-byte XOR (period P in 2..=8) via DFA Aho-Corasick over delta_p!
    // One tight auto-vectorized XOR pass + DFA scan per period -> 30x faster!
    let mb_n = n.min(MAX_RODATA_XOR_BYTES);
    let mb_sample = sample.get(..mb_n).unwrap_or(sample);
    let mut delta_p = Vec::with_capacity(mb_n);
    for (p, ac, crib_ids) in multibyte_xor_acs() {
        let p = *p;
        if mb_n <= p + 8 {
            continue;
        }
        delta_p.clear();
        for (&a, &b) in mb_sample.iter().zip(mb_sample.iter().skip(p)) {
            delta_p.push(a ^ b);
        }
        for mat in ac.find_iter(&delta_p) {
            let pos = mat.start();
            let Some(&crib_idx) = crib_ids.get(mat.pattern().as_usize()) else {
                continue;
            };
            let Some(&crib) = RODATA_XOR_CRIBS.get(crib_idx) else {
                continue;
            };
            let clen = crib.len();
            if pos + clen > mb_n {
                continue;
            }
            let Some(cand) = sample.get(pos..pos + clen) else {
                continue;
            };
            if count_distinct_bytes(cand) < 6 {
                continue;
            }
            let key: Vec<u8> = cand
                .iter()
                .zip(crib.iter())
                .take(p)
                .map(|(&s, &c)| s ^ c)
                .collect();
            let Some(&k0) = key.first() else {
                continue;
            };
            if key.iter().all(|&b| b == 0)
                || key.iter().all(|&b| b == k0)
                || key.iter().all(|&b| b == 0 || b == 0x20)
            {
                continue;
            }
            if p >= 5 {
                let src_print = cand
                    .iter()
                    .filter(|&&b| b == 0 || matches!(b, 9 | 10 | 13) || (32..=126).contains(&b))
                    .count();
                if src_print * 100 >= cand.len() * 85 {
                    continue;
                }
            }
            let ctx_end = pos.saturating_add(clen + 24).min(n);
            let mut ctx_ok = 0usize;
            let mut ctx_tot = 0usize;
            for (rel, &sb) in sample.get(pos..ctx_end).unwrap_or(&[]).iter().enumerate() {
                let phase = rel % p;
                let ch = sb ^ key.get(phase).copied().unwrap_or(0);
                ctx_tot += 1;
                if ch == 0 || matches!(ch, 9 | 10 | 13) || (32..=126).contains(&ch) {
                    ctx_ok += 1;
                }
            }
            if ctx_tot < clen + 4 || (ctx_ok as f64 / ctx_tot as f64) < 0.85 {
                continue;
            }
            let win_start = pos.saturating_sub(64);
            let win_end = pos.saturating_add(256).min(n);
            let mut dec = Vec::with_capacity(win_end - win_start);
            for (off_rel, &sb) in sample.get(win_start..win_end).unwrap_or(&[]).iter().enumerate() {
                let idx = win_start + off_rel;
                let phase = (idx as isize - pos as isize).rem_euclid(p as isize) as usize;
                dec.push(sb ^ key.get(phase).copied().unwrap_or(0));
            }
            let runs = extract_ascii_runs(&dec, 4, 256);
            let text = runs.join(&b'\n');
            let mut matched = vec![String::from_utf8_lossy(crib).into_owned()];
            for &other in RODATA_XOR_CRIBS {
                if other != crib && memmem::find(&dec, other).is_some() {
                    matched.push(String::from_utf8_lossy(other).into_owned());
                }
            }
            return Some(RodataXorRecovery::MultiByte {
                key,
                hits: matched,
                text,
            });
        }
    }

    None
}

pub(super) fn count_distinct_bytes(slice: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut cnt = 0usize;
    for &b in slice {
        if let Some(slot) = seen.get_mut(b as usize) {
            if !*slot {
                *slot = true;
                cnt += 1;
            }
        }
    }
    cnt
}


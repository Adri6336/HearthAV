// SPDX-License-Identifier: GPL-2.0-only
//! Bounded 64-block forward-jump micro-CFG join/meet state for Stage 3 slicers.
//!
//! Propagates known register constants, stack values, and stack-slot spills across
//! unconditional and conditional forward jumps (`jmp`/`jcc`, `b`/`b.cond`, `jal x0`/`c.j`)
//! within a strictly bounded `O(n)` window. Backward jumps, indirect jumps, and
//! conflicts soundly clear only conflicting registers/slots (or reset all on unknown clobber).

pub(super) const MAX_CFG_BLOCKS: usize = 64;

/// Abstract register/stack snapshot for x86-64 / IA32 forward-jump joins.
#[derive(Clone)]
pub(super) struct X64CfgState {
    pub(super) regs: [Option<u64>; 16],
    pub(super) stack: Vec<Option<u64>>,
    pub(super) stack_slots: [(u8, i32, u64); 16],
    pub(super) slot_len: usize,
}

impl X64CfgState {
    pub(super) fn meet_with(&mut self, other: &Self) {
        for (dst, &src) in self.regs.iter_mut().zip(other.regs.iter()) {
            if *dst != src {
                *dst = None;
            }
        }
        if self.stack != other.stack {
            self.stack.clear();
        }
        let mut keep_len = 0usize;
        let cur_len = self.slot_len;
        for i in 0..cur_len {
            let Some((base, disp, val)) = self.stack_slots.get(i).copied() else {
                break;
            };
            let matched = other
                .stack_slots
                .iter()
                .take(other.slot_len)
                .any(|s| s.0 == base && s.1 == disp && s.2 == val);
            if matched {
                if let Some(dst) = self.stack_slots.get_mut(keep_len) {
                    *dst = (base, disp, val);
                }
                keep_len += 1;
            }
        }
        self.slot_len = keep_len;
    }
}

/// Bounded map of pending forward-jump target offsets for x86-64 / IA32.
#[derive(Default)]
pub(super) struct X64MicroCfg {
    entries: Vec<(usize, X64CfgState)>,
    blocks_used: usize,
}

impl X64MicroCfg {
    pub(super) fn record_edge(&mut self, target: usize, cur_pos: usize, limit: usize, state: X64CfgState) -> bool {
        if target <= cur_pos || target > limit {
            return false;
        }
        if let Some((_, existing)) = self.entries.iter_mut().find(|(t, _)| *t == target) {
            existing.meet_with(&state);
            return true;
        }
        if self.blocks_used >= MAX_CFG_BLOCKS || self.entries.len() >= MAX_CFG_BLOCKS {
            return false;
        }
        self.blocks_used += 1;
        self.entries.push((target, state));
        true
    }

    pub(super) fn take_target(&mut self, pos: usize) -> Option<X64CfgState> {
        let idx = self.entries.iter().position(|(t, _)| *t == pos)?;
        Some(self.entries.swap_remove(idx).1)
    }

    pub(super) fn next_target_from(&self, min_pos: usize) -> Option<usize> {
        self.entries
            .iter()
            .filter(|(t, _)| *t >= min_pos)
            .map(|(t, _)| *t)
            .min()
    }
}

/// Bounded forward-jump join map for fixed-register-width ISAs (ARM64 / RISC-V).
#[derive(Default)]
pub(super) struct RegArrayMicroCfg<const N: usize> {
    entries: Vec<(usize, [Option<u64>; N])>,
    blocks_used: usize,
}

impl<const N: usize> RegArrayMicroCfg<N> {
    pub(super) fn record_edge(&mut self, target: usize, cur_pos: usize, limit: usize, regs: [Option<u64>; N]) -> bool {
        if target <= cur_pos || target > limit {
            return false;
        }
        if let Some((_, existing)) = self.entries.iter_mut().find(|(t, _)| *t == target) {
            for (dst, &src) in existing.iter_mut().zip(regs.iter()) {
                if *dst != src {
                    *dst = None;
                }
            }
            return true;
        }
        if self.blocks_used >= MAX_CFG_BLOCKS || self.entries.len() >= MAX_CFG_BLOCKS {
            return false;
        }
        self.blocks_used += 1;
        self.entries.push((target, regs));
        true
    }

    pub(super) fn take_target(&mut self, pos: usize) -> Option<[Option<u64>; N]> {
        let idx = self.entries.iter().position(|(t, _)| *t == pos)?;
        Some(self.entries.swap_remove(idx).1)
    }

    pub(super) fn next_target_from(&self, min_pos: usize) -> Option<usize> {
        self.entries
            .iter()
            .filter(|(t, _)| *t >= min_pos)
            .map(|(t, _)| *t)
            .min()
    }
}

/// Compute strictly forward target offset `base + disp` within `base < target <= limit`.
#[inline]
pub(super) fn forward_target(base: usize, disp: i64, limit: usize) -> Option<usize> {
    if disp <= 0 {
        return None;
    }
    let target = (base as i128).checked_add(i128::from(disp))?;
    if target <= base as i128 || target > limit as i128 {
        return None;
    }
    usize::try_from(target).ok()
}

pub(super) fn join_x64_cfg(
    cfg: &mut X64MicroCfg,
    pos: &mut usize,
    regs: &mut [Option<u64>; 16],
    stack: &mut Vec<Option<u64>>,
    stack_slots: &mut [(u8, i32, u64); 16],
    slot_len: &mut usize,
    path_dead: &mut bool,
) -> bool {
    if let Some(joined) = cfg.take_target(*pos) {
        if *path_dead {
            *regs = joined.regs;
            *stack = joined.stack;
            *stack_slots = joined.stack_slots;
            *slot_len = joined.slot_len;
            *path_dead = false;
        } else {
            let mut cur = X64CfgState {
                regs: *regs,
                stack: std::mem::take(stack),
                stack_slots: *stack_slots,
                slot_len: *slot_len,
            };
            cur.meet_with(&joined);
            *regs = cur.regs;
            *stack = cur.stack;
            *stack_slots = cur.stack_slots;
            *slot_len = cur.slot_len;
        }
        return true;
    }
    if *path_dead {
        if let Some(next_t) = cfg.next_target_from(*pos) {
            *pos = next_t;
            return true;
        }
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_x64_branch(
    cfg: &mut X64MicroCfg,
    uncond: bool,
    disp: i64,
    pos: &mut usize,
    n: usize,
    regs: &mut [Option<u64>; 16],
    stack: &mut Vec<Option<u64>>,
    stack_slots: [(u8, i32, u64); 16],
    slot_len: &mut usize,
    path_dead: &mut bool,
) {
    if let Some(tgt) = forward_target(*pos, disp, n) {
        let snap = X64CfgState {
            regs: *regs,
            stack: stack.clone(),
            stack_slots,
            slot_len: *slot_len,
        };
        if cfg.record_edge(tgt, *pos, n, snap) && uncond {
            *path_dead = true;
            if let Some(next_t) = cfg.next_target_from(*pos) {
                *pos = next_t;
                return;
            }
        } else if !uncond {
            return;
        }
    } else if !uncond && disp >= 0 {
        return;
    }
    *regs = [None; 16];
    stack.clear();
    *slot_len = 0;
    if uncond {
        *path_dead = true;
    }
}

pub(super) fn decode_x64_prefixes(win: &[u8], pos: &mut usize) -> Option<(u8, bool, u8)> {
    if matches!(win.get(*pos..pos.saturating_add(4)), Some(b"\xf3\x0f\x1e\xfa" | b"\xf3\x0f\x1e\xfb")) {
        *pos += 4;
        return Some((0x90, false, 0));
    }
    let mut op_override = false;
    for _ in 0..4 {
        let b = *win.get(*pos)?;
        if !matches!(b, 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65) {
            break;
        }
        if b == 0x66 {
            op_override = true;
        }
        *pos += 1;
    }
    let mut cur = *win.get(*pos)?;
    let mut rex = 0u8;
    if (0x40..=0x4F).contains(&cur) {
        rex = cur;
        *pos += 1;
        cur = *win.get(*pos)?;
    }
    *pos += 1;
    Some((cur, op_override, rex))
}

pub(super) fn clobber_x64_call(
    regs: &mut [Option<u64>; 16],
    stack_slots: &mut [(u8, i32, u64); 16],
    slot_len: &mut usize,
) {
    for r in [0, 1, 2, 6, 7, 8, 9, 10, 11] {
        if let Some(slot) = regs.get_mut(r) {
            *slot = None;
        }
    }
    let mut si = 0;
    while si < *slot_len {
        if stack_slots.get(si).is_some_and(|s| s.0 == 4 && s.1 < 0) {
            *slot_len -= 1;
            if si < *slot_len {
                if let Some(&last) = stack_slots.get(*slot_len) {
                    if let Some(dst) = stack_slots.get_mut(si) {
                        *dst = last;
                    }
                }
            }
        } else {
            si += 1;
        }
    }
}

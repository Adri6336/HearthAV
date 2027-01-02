# SPDX-License-Identifier: GPL-2.0-only
"""Stage 3 entropy estimators, multi-arch syscall slicers, crypto/PyInstaller & XOR recovery."""

from __future__ import annotations

import math
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from hearthprobe_binary_defs import (
    ARM64_BACK_INSNS,
    MAX_ENTROPY_SCAN_BYTES,
    MAX_EXEC_SCAN_BYTES,
    MAX_RODATA_XOR_BYTES,
    MAX_SLICE_EVALS,
    MAX_SYSCALL_SITES,
    SHT_NOBITS,
    SYSCALL_BACK_WINDOW,
    _AFFINE_XOR_CRIBS,
    _AFFINE_XOR_STRIDES,
    _ASCII_RUN_RE,
    _BENIGN_COMPRESSED_ASSET_MAGICS,
    _DELTA_XOR_CRIBS,
    _MOD4_TABLE,
    _MULTIBYTE_LAG_CRIBS,
    _RODATA_XOR_CRIBS,
    _X64_DANGEROUS_SYSCALL_CLUSTERS,
    _XOR_TABLES,
)

# ---------------------------------------------------------------------------
# Entropy & statistical helpers (single-pass C-level Counter)
# ---------------------------------------------------------------------------
def _entropy_and_chi2(buf: bytes) -> tuple[float, float]:
    """Compute (shannon_entropy, pearson_chi2) in a single pass over buf."""
    n = len(buf)
    if n == 0:
        return 0.0, 999999.0
    counts = Counter(buf)
    log2 = math.log2
    acc = 0.0
    for c in counts.values():
        acc += c * log2(c)
    ent = log2(n) - (acc / n)
    if n < 256:
        return ent, 999999.0
    expected = n / 256.0
    # Include all 256 buckets: present buckets + (256 - len(counts)) zero buckets
    chi2 = (256 - len(counts)) * expected
    for c in counts.values():
        diff = c - expected
        chi2 += (diff * diff) / expected
    return ent, chi2


def shannon_entropy(buf: bytes) -> float:
    """Compute Shannon entropy in bits/byte [0.0, 8.0]."""
    return _entropy_and_chi2(buf)[0]


def chi2_uniformity(buf: bytes) -> float:
    """Compute Pearson chi-squared byte-uniformity statistic (df=255)."""
    return _entropy_and_chi2(buf)[1]


def max_window_entropy(buf: bytes, window: int = 4096, stride: int = 2048) -> float:
    """Compute maximum Shannon entropy across sliding windows (bounded)."""
    n = len(buf)
    if n == 0:
        return 0.0
    if n <= window:
        return shannon_entropy(buf)
    best = 0.0
    limit = min(n, MAX_ENTROPY_SCAN_BYTES)
    for off in range(0, limit - window + 1, stride):
        h = shannon_entropy(buf[off : off + window])
        if h > best:
            best = h
            if best >= 7.99:
                break
    return best


def _find_localized_packed_4k_blocks(
    buf: bytes,
    *,
    h_thresh: float = 7.65,
    chi2_thresh: float = 400.0,
    stride: int = 1024,
    max_scan: int = 131072,
) -> list[tuple[int, float, float]]:
    """Find distinct non-overlapping 4 KiB high-entropy uniform blocks (anti-dilution).

    Resistant to padding dilution: accepts a 4 KiB block when either the full 4 KiB
    window satisfies (H > h_thresh, chi2 < chi2_thresh), OR the 4 KiB window has
    H > 7.80 and its unaligned-boundary-free interior 2 KiB sub-window satisfies
    (H > 7.75, chi2 < chi2_thresh). Exempts blocks starting with benign compressed
    asset headers (zlib/PNG/gzip/xz/bz2/zstd).
    """
    n = min(len(buf), max_scan)
    if n < 4096:
        return []
    hits: list[tuple[int, float, float]] = []
    off = 0
    while off + 4096 <= n and len(hits) < 16:
        blk = buf[off : off + 4096]
        if blk.startswith(_BENIGN_COMPRESSED_ASSET_MAGICS):
            off += 4096
            continue
        h, chi2 = _entropy_and_chi2(blk)
        if h > h_thresh and chi2 < chi2_thresh:
            hits.append((off, h, chi2))
            off += 4096
            continue
        if h > 7.80:
            ih, ichi2 = _entropy_and_chi2(blk[1024:3072])
            if ih > 7.75 and ichi2 < chi2_thresh:
                hits.append((off, ih, ichi2))
                off += 4096
                continue
        off += 3072 if h < 4.5 else stride
    return hits


def _extract_ascii_runs(buf: bytes, min_len: int = 4, max_runs: int = 2048) -> list[bytes]:
    """Safely extract bounded printable ASCII runs."""
    runs: list[bytes] = []
    for m in _ASCII_RUN_RE.finditer(buf):
        s = m.group(0)
        if len(s) >= min_len:
            runs.append(s)
            if len(runs) >= max_runs:
                break
    return runs


def _cstr(buf: bytes, offset: int, max_len: int = 256) -> str:
    """Safely read a NUL-terminated ASCII/Latin-1 string from buf."""
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("latin1", errors="replace")


# ---------------------------------------------------------------------------
# x86-64 Bounded Instruction Decoder & Abstract Register Slicer
# ---------------------------------------------------------------------------
def _modrm_extra_len(buf: bytes, pos: int) -> int | None:
    """Return total bytes consumed by ModR/M + SIB + displacement starting at pos."""
    if pos >= len(buf):
        return None
    modrm = buf[pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    size = 1
    if mod == 3:
        return size
    if rm == 4:  # SIB byte present
        if pos + 1 >= len(buf):
            return None
        sib = buf[pos + 1]
        base = sib & 7
        size += 1
        if mod == 0 and base == 5:
            size += 4
    elif mod == 0 and rm == 5:  # RIP-relative disp32
        size += 4
    if mod == 1:
        size += 1
    elif mod == 2:
        size += 4
    if pos + size > len(buf):
        return None
    return size


def _sign_ext8(v: int) -> int: return v - 256 if v & 0x80 else v
def _sign_ext16(v: int) -> int: return v - 0x10000 if v & 0x8000 else v
def _sign_ext32(v: int) -> int: return v - 0x100000000 if v & 0x80000000 else v


def _decode_stack_slot(
    win: bytes, pos: int, rex_b: int, rex_x: int
) -> tuple[str, int] | None:
    """Decode [rsp + disp] or [rbp + disp] ModR/M+SIB addressing to ('rsp'|'rbp', disp).

    Must be called only after `_modrm_extra_len(win, pos)` succeeded.
    Covers:
      - [rsp] / [rsp + disp8] / [rsp + disp32] (mod in {0,1,2}, rm=4, SIB base=rsp & no index)
      - [rbp + disp8] / [rbp + disp32] (mod in {1,2}, rm=5, rex_b=0)
    """
    modrm = win[pos]
    mod = (modrm >> 6) & 3
    if mod == 3:
        return None
    rm = modrm & 7
    if rm == 4:
        if rex_b != 0 or rex_x != 0:
            return None
        sib = win[pos + 1]
        if (sib & 0x3F) != 0x24:  # idx=4 (none), base=4 (rsp)
            return None
        if mod == 0:
            return ("rsp", 0)
        if mod == 1:
            return ("rsp", _sign_ext8(win[pos + 2]))
        if mod == 2:
            return ("rsp", _sign_ext32(struct.unpack_from("<I", win, pos + 2)[0]))
        return None
    if rm == 5 and rex_b == 0:
        if mod == 1:
            return ("rbp", _sign_ext8(win[pos + 1]))
        if mod == 2:
            return ("rbp", _sign_ext32(struct.unpack_from("<I", win, pos + 1)[0]))
    return None


@dataclass
class _X64SliceState:
    """Abstract register and stack-slot state for bounded x86-64 / IA32 slicing."""

    win: bytes
    n: int
    pos: int
    is_64bit: bool
    word_sz: int
    regs: list[int | None] = field(default_factory=lambda: [None] * 16)
    low8_regs: list[int | None] = field(default_factory=lambda: [None] * 16)
    stack: list[int | None] = field(default_factory=list)
    stack_slots: dict[tuple[str, int], int | None] = field(default_factory=dict)
    insns: int = 0
    cfg_edges: dict[int, tuple[list[int | None], list[int | None], list[int | None], dict[tuple[str, int], int | None]]] = field(default_factory=dict)
    cfg_blocks: int = 0
    path_dead: bool = False

    def shift_rsp_slots(self, delta: int) -> None:
        if not self.stack_slots:
            return
        self.stack_slots = {(b, d + delta) if b == "rsp" else (b, d): v for (b, d), v in self.stack_slots.items()}

    def drop_base_slots(self, base_name: str) -> None:
        if self.stack_slots:
            for k in [k for k in self.stack_slots if k[0] == base_name]:
                del self.stack_slots[k]

    def reset_all(self) -> None:
        self.regs = [None] * 16
        self.low8_regs = [None] * 16
        self.stack.clear()
        self.stack_slots.clear()

    def record_fwd_edge(self, disp: int, *, uncond: bool) -> None:
        tgt = self.pos + disp
        if disp <= 0 or tgt <= self.pos or tgt > self.n:
            if disp < 0 or uncond:
                self.reset_all()
                if uncond:
                    self.path_dead = True
            return
        if tgt in self.cfg_edges:
            er, el, es, ek = self.cfg_edges[tgt]
            mr = [a if a == b else None for a, b in zip(er, self.regs)]
            ml = [a if a == b else None for a, b in zip(el, self.low8_regs)]
            mk = {k: v for k, v in ek.items() if self.stack_slots.get(k) == v}
            self.cfg_edges[tgt] = (mr, ml, list(es) if es == self.stack else [], mk)
        elif self.cfg_blocks < 64:
            self.cfg_blocks += 1
            self.cfg_edges[tgt] = (list(self.regs), list(self.low8_regs), list(self.stack), dict(self.stack_slots))
        else:
            if uncond:
                self.reset_all()
                self.path_dead = True
            return
        if uncond:
            self.path_dead = True
            nxt = [t for t in self.cfg_edges if t >= self.pos]
            if nxt:
                self.pos = min(nxt)

    def join_at_pos(self) -> bool:
        edge = self.cfg_edges.pop(self.pos, None)
        if edge is not None:
            er, el, es, ek = edge
            if self.path_dead:
                self.regs, self.low8_regs, self.stack, self.stack_slots = er, el, es, ek
                self.path_dead = False
            else:
                self.regs = [a if a == b else None for a, b in zip(self.regs, er)]
                self.low8_regs = [a if a == b else None for a, b in zip(self.low8_regs, el)]
                if self.stack != es:
                    self.stack.clear()
                self.stack_slots = {k: v for k, v in self.stack_slots.items() if ek.get(k) == v}
            return True
        if self.path_dead:
            nxt = [t for t in self.cfg_edges if t >= self.pos]
            if nxt:
                self.pos = min(nxt)
                return self.join_at_pos()
            return False
        return True


def _apply_group1_alu(cur: int, subop: int, imm: int, mask: int) -> int | None:
    if subop == 0:
        return (cur + imm) & mask
    if subop == 1:
        return (cur | imm) & mask
    if subop == 4:
        return (cur & imm) & mask
    if subop == 5:
        return (cur - imm) & mask
    if subop == 6:
        return (cur ^ imm) & mask
    return None


def _step_x64_flow_stack_imm(
    st: _X64SliceState,
    op: int,
    rex: int,
    rex_w: bool,
    rex_r: int,
    rex_b: int,
    op_override: bool,
    mask: int,
) -> bool | None:
    """Handle opcode groups 0..5 (IA32 inc/dec, xchg/nop, control flow, push/pop, mov imm)."""
    win = st.win
    n = st.n

    # 0. IA32 1-byte INC/DEC r32 (0x40..0x4F) in 32-bit mode
    if not st.is_64bit and 0x40 <= op <= 0x4F:
        dst = op & 7
        cur = st.regs[dst]
        if cur is not None:
            st.regs[dst] = ((cur + 1) if op < 0x48 else (cur - 1)) & 0xFFFFFFFF
        return True

    # 1. Single-byte NOP / XCHG eax, reg (0x90..0x97)
    if 0x90 <= op <= 0x97:
        dst = (op - 0x90) | rex_b
        if op == 0x90 and not rex_b:
            return True
        st.regs[0], st.regs[dst] = st.regs[dst], st.regs[0]
        return True

    # 1b. XCHG r/m, reg (0x87)
    if op == 0x87:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        st.pos += mlen
        if mod == 3:
            vr = (st.regs[reg] & mask) if st.regs[reg] is not None else None
            vm = (st.regs[rm] & mask) if st.regs[rm] is not None else None
            st.regs[reg], st.regs[rm] = vm, vr
        else:
            st.regs[reg] = None
        return True

    # 2. Control-flow / clobber barriers
    if op in (0xC3, 0xCB, 0xCC, 0xF4, 0xCF):
        st.reset_all()
        return True
    if op == 0xCD:
        if st.pos + 1 > n:
            return False
        st.pos += 1
        st.regs[0] = None
        return True
    if op == 0xE8:
        if st.pos + 4 > n:
            return False
        st.pos += 4
        for r in (0, 1, 2, 6, 7, 8, 9, 10, 11):
            st.regs[r] = None
        for k in [k for k in st.stack_slots if k[0] == "rsp" and k[1] < 0]:
            del st.stack_slots[k]
        return True
    if op in (0xE9, 0xEB):
        imm_len = 4 if op == 0xE9 else 1
        if st.pos + imm_len > n:
            return False
        disp = _sign_ext32(struct.unpack_from("<I", win, st.pos)[0]) if op == 0xE9 else _sign_ext8(win[st.pos])
        st.pos += imm_len
        st.record_fwd_edge(disp, uncond=True)
        return True
    if 0x70 <= op <= 0x7F:
        if st.pos + 1 > n:
            return False
        disp = _sign_ext8(win[st.pos])
        st.pos += 1
        st.record_fwd_edge(disp, uncond=False)
        return True

    # 3. PUSH / POP reg & imm
    if 0x50 <= op <= 0x57:
        src = (op - 0x50) | rex_b
        st.stack.append(st.regs[src])
        st.shift_rsp_slots(st.word_sz)
        return True
    if 0x58 <= op <= 0x5F:
        dst = (op - 0x58) | rex_b
        st.regs[dst] = st.stack.pop() if st.stack else None
        st.shift_rsp_slots(-st.word_sz)
        if dst == 5:
            st.drop_base_slots("rbp")
        return True
    if op == 0x6A:
        if st.pos + 1 > n:
            return False
        imm = _sign_ext8(win[st.pos]) & (0xFFFFFFFFFFFFFFFF if st.is_64bit else 0xFFFFFFFF)
        st.pos += 1
        st.stack.append(imm)
        st.shift_rsp_slots(st.word_sz)
        return True
    if op == 0x68:
        if st.pos + 4 > n:
            return False
        imm = _sign_ext32(struct.unpack_from("<I", win, st.pos)[0]) & (
            0xFFFFFFFFFFFFFFFF if st.is_64bit else 0xFFFFFFFF
        )
        st.pos += 4
        st.stack.append(imm)
        st.shift_rsp_slots(st.word_sz)
        return True

    # 4. MOV r8, imm8 (0xB0..0xB7, handling ah/ch/dh/bh when no REX)
    if 0xB0 <= op <= 0xB7:
        if st.pos + 1 > n:
            return False
        imm = win[st.pos]
        st.pos += 1
        raw_r = op - 0xB0
        if not rex and raw_r >= 4:
            dst = raw_r - 4
            cur = st.regs[dst]
            st.regs[dst] = ((cur & ~0xFF00) | (imm << 8)) if cur is not None else None
        else:
            dst = raw_r | rex_b
            cur = st.regs[dst]
            st.low8_regs[dst] = imm
            st.regs[dst] = ((cur & ~0xFF) | imm) if cur is not None else (imm if (dst == 0 and st.pos == n) else None)
        return True

    # 5. MOV r32/r64, imm32/imm64 (0xB8..0xBF)
    if 0xB8 <= op <= 0xBF:
        dst = (op - 0xB8) | rex_b
        if rex_w:
            if st.pos + 8 > n:
                return False
            st.regs[dst] = struct.unpack_from("<Q", win, st.pos)[0]
            st.pos += 8
        elif op_override:
            if st.pos + 2 > n:
                return False
            imm16 = struct.unpack_from("<H", win, st.pos)[0]
            st.pos += 2
            st.regs[dst] = ((st.regs[dst] & ~0xFFFF) | imm16) if st.regs[dst] is not None else imm16
        else:
            if st.pos + 4 > n:
                return False
            st.regs[dst] = struct.unpack_from("<I", win, st.pos)[0]
            st.pos += 4
        return True

    return None


def _step_x64_alu_and_mov(
    st: _X64SliceState,
    op: int,
    rex_w: bool,
    rex_r: int,
    rex_x: int,
    rex_b: int,
    op_override: bool,
    mask: int,
) -> bool | None:
    """Handle opcode groups 6..10 (accumulator ALU, group-1 ALU, mov r/m imm, reg/rm ALU, mov)."""
    win = st.win
    n = st.n

    # 6. Accumulator immediate ALU: 8-bit AL & 32/64-bit EAX/RAX
    if op in (0x04, 0x0C, 0x24, 0x2C, 0x34, 0x3C):
        if st.pos + 1 > n:
            return False
        imm8 = win[st.pos]
        st.pos += 1
        if op == 0x3C:
            return True
        cur = st.regs[0]
        if cur is not None:
            lo = cur & 0xFF
            if op == 0x04:
                lo = (lo + imm8) & 0xFF
            elif op == 0x0C:
                lo = (lo | imm8) & 0xFF
            elif op == 0x24:
                lo = (lo & imm8) & 0xFF
            elif op == 0x2C:
                lo = (lo - imm8) & 0xFF
            elif op == 0x34:
                lo = (lo ^ imm8) & 0xFF
            st.regs[0] = (cur & ~0xFF) | lo
        return True

    if op in (0x05, 0x0D, 0x25, 0x2D, 0x35, 0x3D):
        imm_len = 2 if (op_override and not rex_w) else 4
        if st.pos + imm_len > n:
            return False
        raw_imm = (
            struct.unpack_from("<H", win, st.pos)[0]
            if imm_len == 2
            else struct.unpack_from("<I", win, st.pos)[0]
        )
        st.pos += imm_len
        if op == 0x3D:
            return True
        imm = (_sign_ext32(raw_imm) & mask) if rex_w else (raw_imm & mask)
        cur = st.regs[0]
        if cur is not None:
            if op == 0x05:
                st.regs[0] = (cur + imm) & mask
            elif op == 0x0D:
                st.regs[0] = (cur | imm) & mask
            elif op == 0x25:
                st.regs[0] = (cur & imm) & mask
            elif op == 0x2D:
                st.regs[0] = (cur - imm) & mask
            elif op == 0x35:
                st.regs[0] = (cur ^ imm) & mask
        return True

    # 7. Group 1 ALU r/m, imm8 (0x83) and imm32 (0x81)
    if op in (0x81, 0x83):
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        subop = (modrm >> 3) & 7
        rm = (modrm & 7) | rex_b
        imm_len = 1 if op == 0x83 else (2 if (op_override and not rex_w) else 4)
        if st.pos + mlen + imm_len > n:
            return False
        if op == 0x83:
            signed_imm = _sign_ext8(win[st.pos + mlen])
            imm = signed_imm & mask
        elif imm_len == 2:
            signed_imm = struct.unpack_from("<H", win, st.pos + mlen)[0]
            imm = signed_imm
        else:
            raw_i = struct.unpack_from("<I", win, st.pos + mlen)[0]
            signed_imm = _sign_ext32(raw_i)
            imm = (signed_imm & mask) if rex_w else raw_i
        slot = _decode_stack_slot(win, st.pos, rex_b, rex_x) if mod != 3 else None
        st.pos += mlen + imm_len
        if mod == 3 and subop != 7:
            if rm == 4:
                if subop == 5:
                    st.shift_rsp_slots(signed_imm)
                elif subop == 0:
                    st.shift_rsp_slots(-signed_imm)
                else:
                    st.drop_base_slots("rsp")
            elif rm == 5:
                st.drop_base_slots("rbp")
            cur = st.regs[rm]
            if cur is not None:
                st.regs[rm] = _apply_group1_alu(cur, subop, imm, mask)
        elif mod != 3 and subop != 7 and slot is not None:
            cur_s = st.stack_slots.get(slot)
            if cur_s is not None:
                st.stack_slots[slot] = _apply_group1_alu(cur_s, subop, imm, mask)
        return True

    # 8. MOV r/m, imm32 (0xC7 /0) and MOV r/m8, imm8 (0xC6 /0)
    if op in (0xC6, 0xC7):
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        subop = (modrm >> 3) & 7
        rm = (modrm & 7) | rex_b
        imm_len = 1 if op == 0xC6 else (2 if (op_override and not rex_w) else 4)
        if subop != 0 or st.pos + mlen + imm_len > n:
            return False
        slot = _decode_stack_slot(win, st.pos, rex_b, rex_x) if mod != 3 else None
        if op == 0xC6:
            imm = win[st.pos + mlen]
            if mod == 3:
                st.regs[rm] = ((st.regs[rm] & ~0xFF) | imm) if st.regs[rm] is not None else None
            elif slot is not None:
                st.stack_slots.pop(slot, None)
        else:
            raw_i = (
                struct.unpack_from("<H", win, st.pos + mlen)[0]
                if imm_len == 2
                else struct.unpack_from("<I", win, st.pos + mlen)[0]
            )
            val = (_sign_ext32(raw_i) & mask) if rex_w else (raw_i & mask)
            if mod == 3:
                st.regs[rm] = val
            elif slot is not None:
                st.stack_slots[slot] = val
        st.pos += mlen + imm_len
        return True

    # 9. ALU reg/rm
    if op in (0x01, 0x03, 0x09, 0x0B, 0x21, 0x23, 0x29, 0x2B, 0x31, 0x33, 0x39, 0x3B, 0x85):
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        slot = _decode_stack_slot(win, st.pos, rex_b, rex_x) if mod != 3 else None
        st.pos += mlen
        if op in (0x39, 0x3B, 0x85):
            return True
        rm_is_dst = op in (0x01, 0x09, 0x21, 0x29, 0x31)
        dst = rm if rm_is_dst else reg
        src = reg if rm_is_dst else rm
        if mod != 3:
            if rm_is_dst:
                if slot is not None:
                    st.stack_slots.pop(slot, None)
            else:
                st.regs[dst] = None
            return True
        if op in (0x31, 0x33, 0x29, 0x2B) and dst == src:
            st.regs[dst] = 0
        else:
            vd, vs = st.regs[dst], st.regs[src]
            if vd is not None and vs is not None:
                if op in (0x01, 0x03):
                    st.regs[dst] = (vd + vs) & mask
                elif op in (0x09, 0x0B):
                    st.regs[dst] = (vd | vs) & mask
                elif op in (0x21, 0x23):
                    st.regs[dst] = (vd & vs) & mask
                elif op in (0x29, 0x2B):
                    st.regs[dst] = (vd - vs) & mask
                elif op in (0x31, 0x33):
                    st.regs[dst] = (vd ^ vs) & mask
            else:
                st.regs[dst] = None
        return True

    # 10. MOV r/m, r (0x89) and MOV r, r/m (0x8B)
    if op in (0x89, 0x8B):
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        slot = _decode_stack_slot(win, st.pos, rex_b, rex_x) if mod != 3 else None
        st.pos += mlen
        if op == 0x89:
            if mod == 3:
                val = st.regs[reg]
                st.regs[rm] = (val & mask) if val is not None else None
                if rm == 4:
                    st.drop_base_slots("rsp")
                elif rm == 5:
                    st.drop_base_slots("rbp")
            elif slot is not None:
                val = st.regs[reg]
                st.stack_slots[slot] = (val & mask) if val is not None else None
        else:
            if mod == 3:
                val = st.regs[rm]
                st.regs[reg] = (val & mask) if val is not None else None
            elif slot is not None and st.stack_slots.get(slot) is not None:
                st.regs[reg] = st.stack_slots[slot] & mask  # type: ignore[operator]
            else:
                st.regs[reg] = None
            if reg == 4:
                st.drop_base_slots("rsp")
            elif reg == 5:
                st.drop_base_slots("rbp")
        return True

    return None


def _step_x64_lea_shift_unary(
    st: _X64SliceState,
    op: int,
    rex_w: bool,
    rex_r: int,
    rex_x: int,
    rex_b: int,
    op_override: bool,
    mask: int,
) -> bool | None:
    """Handle opcode groups 11..13 (LEA, shifts, unary Group 3 0xF7, indirect 0xFF)."""
    win = st.win
    n = st.n

    # 11. LEA r, m (0x8D)
    if op == 0x8D:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = modrm & 7
        if mod == 3:
            return False
        computed: int | None = None
        if rm == 4:
            sib = win[st.pos + 1]
            scale = 1 << ((sib >> 6) & 3)
            idx_raw = (sib >> 3) & 7
            base_raw = sib & 7
            has_idx = not (idx_raw == 4 and rex_x == 0)
            idx_reg = idx_raw | rex_x
            has_base = not (mod == 0 and base_raw == 5)
            base_reg = base_raw | rex_b
            if mod == 0 and base_raw == 5:
                disp = _sign_ext32(struct.unpack_from("<I", win, st.pos + 2)[0])
            elif mod == 1:
                disp = _sign_ext8(win[st.pos + 2])
            elif mod == 2:
                disp = _sign_ext32(struct.unpack_from("<I", win, st.pos + 2)[0])
            else:
                disp = 0
            acc = disp
            ok_ea = True
            if has_base:
                bv = st.regs[base_reg]
                if bv is None:
                    ok_ea = False
                else:
                    acc += bv
            if ok_ea and has_idx:
                iv = st.regs[idx_reg]
                if iv is None:
                    ok_ea = False
                else:
                    acc += iv * scale
            if ok_ea:
                computed = acc & mask
        elif not (mod == 0 and rm == 5):
            base_reg = rm | rex_b
            bv = st.regs[base_reg]
            if bv is not None:
                if mod == 0:
                    computed = bv & mask
                elif mod == 1:
                    computed = (bv + _sign_ext8(win[st.pos + 1])) & mask
                elif mod == 2:
                    disp = _sign_ext32(struct.unpack_from("<I", win, st.pos + 1)[0])
                    computed = (bv + disp) & mask
        st.regs[reg] = computed
        st.pos += mlen
        return True

    # 12. Shift r/m, imm8 (0xC1), r/m, 1 (0xD1), r/m, cl (0xD3)
    if op in (0xC1, 0xD1, 0xD3):
        mlen = _modrm_extra_len(win, st.pos)
        extra_imm = 1 if op == 0xC1 else 0
        if mlen is None or st.pos + mlen + extra_imm > n:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        subop = (modrm >> 3) & 7
        rm = (modrm & 7) | rex_b
        shift_mask = 63 if rex_w else 31
        cnt: int | None
        if op == 0xC1:
            cnt = win[st.pos + mlen] & shift_mask
        elif op == 0xD1:
            cnt = 1
        else:
            cnt = (st.regs[1] & shift_mask) if st.regs[1] is not None else None
        st.pos += mlen + extra_imm
        if mod == 3 and st.regs[rm] is not None and cnt is not None:
            st.regs[rm] = _x64_eval_shift(st.regs[rm] & mask, cnt, subop, mask, rex_w)
        elif mod == 3:
            st.regs[rm] = None
        return True

    # 12b. Unary Group 3: TEST/NOT/NEG/MUL/IMUL (0xF7)
    if op == 0xF7:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        subop = (modrm >> 3) & 7
        rm = (modrm & 7) | rex_b
        if subop in (0, 1):
            imm_len = 2 if (op_override and not rex_w) else 4
            if st.pos + mlen + imm_len > n:
                return False
            st.pos += mlen + imm_len
            return True
        st.pos += mlen
        if mod == 3 and subop == 2:
            st.regs[rm] = ((~st.regs[rm]) & mask) if st.regs[rm] is not None else None
        elif mod == 3 and subop == 3:
            st.regs[rm] = ((-st.regs[rm]) & mask) if st.regs[rm] is not None else None
        elif subop in (4, 5, 6, 7):
            st.regs[0] = None
            st.regs[2] = None
        return True

    # 13. INC/DEC/CALL/JMP indirect (0xFF)
    if op == 0xFF:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        subop = (modrm >> 3) & 7
        rm = (modrm & 7) | rex_b
        st.pos += mlen
        if mod == 3 and subop == 0:
            st.regs[rm] = ((st.regs[rm] + 1) & mask) if st.regs[rm] is not None else None
        elif mod == 3 and subop == 1:
            st.regs[rm] = ((st.regs[rm] - 1) & mask) if st.regs[rm] is not None else None
        elif subop == 2:
            for r in (0, 1, 2, 6, 7, 8, 9, 10, 11):
                st.regs[r] = None
            for k in [k for k in st.stack_slots if k[0] == "rsp" and k[1] < 0]:
                del st.stack_slots[k]
        elif subop == 4:
            st.reset_all()
        return True

    return None


def _step_x64_two_byte_and_misc(
    st: _X64SliceState,
    op: int,
    rex_r: int,
    rex_x: int,
    rex_b: int,
    mask: int,
) -> bool | None:
    """Handle opcode groups 14..15 (two-byte 0x0F opcodes, 8-bit ops, imul imm)."""
    win = st.win
    n = st.n

    # 14. Two-byte 0x0F opcodes
    if op == 0x0F:
        if st.pos >= n:
            return False
        op2 = win[st.pos]
        st.pos += 1
        if op2 == 0x05:
            st.regs[0] = None
            return True
        if op2 == 0x0B:
            st.reset_all()
            return True
        if op2 == 0x1F:
            mlen = _modrm_extra_len(win, st.pos)
            if mlen is None:
                return False
            st.pos += mlen
            return True
        if 0x80 <= op2 <= 0x8F:
            if st.pos + 4 > n:
                return False
            disp = _sign_ext32(struct.unpack_from("<I", win, st.pos)[0])
            st.pos += 4
            st.record_fwd_edge(disp, uncond=False)
            return True
        if op2 == 0xAF:
            mlen = _modrm_extra_len(win, st.pos)
            if mlen is None:
                return False
            modrm = win[st.pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            st.pos += mlen
            if mod == 3 and st.regs[reg] is not None and st.regs[rm] is not None:
                st.regs[reg] = (st.regs[reg] * st.regs[rm]) & mask
            else:
                st.regs[reg] = None
            return True
        if op2 in (0xB6, 0xB7, 0xBE, 0xBF):
            mlen = _modrm_extra_len(win, st.pos)
            if mlen is None:
                return False
            modrm = win[st.pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            slot = _decode_stack_slot(win, st.pos, rex_b, rex_x) if mod != 3 else None
            st.pos += mlen
            v_src: int | None = None
            if mod == 3:
                v_src = st.regs[rm]
                if v_src is None and op2 in (0xB6, 0xBE):
                    v_src = st.low8_regs[rm]
            elif slot is not None:
                v_src = st.stack_slots.get(slot)
            if v_src is not None:
                if op2 == 0xB6:
                    st.regs[reg] = v_src & 0xFF
                    st.low8_regs[reg] = v_src & 0xFF
                elif op2 == 0xB7:
                    st.regs[reg] = v_src & 0xFFFF
                    st.low8_regs[reg] = v_src & 0xFF
                elif op2 == 0xBE:
                    st.regs[reg] = _sign_ext8(v_src & 0xFF) & mask
                    st.low8_regs[reg] = v_src & 0xFF
                else:
                    st.regs[reg] = _sign_ext16(v_src & 0xFFFF) & mask
                    st.low8_regs[reg] = v_src & 0xFF
            else:
                st.regs[reg] = None
                st.low8_regs[reg] = None
            return True
        if 0x40 <= op2 <= 0x4F:
            mlen = _modrm_extra_len(win, st.pos)
            if mlen is None:
                return False
            reg = ((win[st.pos] >> 3) & 7) | rex_r
            st.regs[reg] = None
            st.pos += mlen
            return True
        return False

    # 15. Other common benign 1-byte / ModR/M instructions
    if op in (0x98, 0x99):
        if op == 0x99:
            st.regs[2] = None
        return True
    if op in (0x88, 0x8A, 0x84, 0x38, 0x3A, 0x30, 0x32):
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        st.pos += mlen
        if op in (0x30, 0x32) and mod == 3 and reg == rm:
            if st.regs[reg] is not None:
                st.regs[reg] &= ~0xFF
        elif op == 0x8A:
            st.regs[reg] = None
        elif op == 0x88 and mod == 3:
            st.regs[rm] = None
        return True
    if op == 0xA8:
        if st.pos + 1 > n:
            return False
        st.pos += 1
        return True
    if op == 0x69:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None or st.pos + mlen + 4 > n:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        imm = _sign_ext32(struct.unpack_from("<I", win, st.pos + mlen)[0])
        st.pos += mlen + 4
        st.regs[reg] = ((st.regs[rm] * imm) & mask) if (mod == 3 and st.regs[rm] is not None) else None
        return True
    if op == 0x6B:
        mlen = _modrm_extra_len(win, st.pos)
        if mlen is None or st.pos + mlen + 1 > n:
            return False
        modrm = win[st.pos]
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | rex_r
        rm = (modrm & 7) | rex_b
        imm = _sign_ext8(win[st.pos + mlen])
        st.pos += mlen + 1
        st.regs[reg] = ((st.regs[rm] * imm) & mask) if (mod == 3 and st.regs[rm] is not None) else None
        return True

    return None


def _eval_x64_slice(
    win: bytes,
    start: int,
    is_64bit: bool = True,
    visited: list[int] | None = None,
    target_reg: int = 0,
) -> tuple[bool, int, int | None]:
    """Decode & abstractly evaluate x86-64 / IA32 instructions from win[start:] to end.

    Tracks rax/eax/ax/al..r15 across mov, xchg, xor/sub/add/or/and, shl/shr/sar,
    imul (2-op & 3-op), lea (with full ModRM/SIB scale 1/2/4/8 + disp8/disp32),
    push/pop, and [rsp+disp]/[rbp+disp] stack-slot spill/reload operations.

    Returns (reached_end_cleanly, insn_count, rax_value_or_None).
    """
    n = len(win)
    st = _X64SliceState(win=win, n=n, pos=start, is_64bit=is_64bit, word_sz=8 if is_64bit else 4)

    while st.pos < n:
        if not st.join_at_pos():
            return False, st.insns, None
        if visited is not None:
            visited.append(st.pos)
        if st.insns > 48:
            return False, st.insns, None
        if st.pos + 4 <= n and win[st.pos : st.pos + 4] in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb"):
            st.pos += 4
            st.insns += 1
            continue

        op_override = False
        pfx_count = 0
        while st.pos < n and pfx_count < 4 and win[st.pos] in (
            0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65
        ):
            if win[st.pos] == 0x66:
                op_override = True
            st.pos += 1
            pfx_count += 1
        if st.pos >= n:
            return False, st.insns, None

        rex = 0
        if is_64bit and 0x40 <= win[st.pos] <= 0x4F:
            rex = win[st.pos]
            st.pos += 1
            if st.pos >= n:
                return False, st.insns, None

        rex_w = bool(rex & 0x08)
        rex_r = 8 if (rex & 0x04) else 0
        rex_x = 8 if (rex & 0x02) else 0
        rex_b = 8 if (rex & 0x01) else 0
        mask = 0xFFFFFFFFFFFFFFFF if rex_w else 0xFFFFFFFF

        op = win[st.pos]
        st.pos += 1
        st.insns += 1

        res = _step_x64_flow_stack_imm(st, op, rex, rex_w, rex_r, rex_b, op_override, mask)
        if res is None:
            res = _step_x64_alu_and_mov(st, op, rex_w, rex_r, rex_x, rex_b, op_override, mask)
        if res is None:
            res = _step_x64_lea_shift_unary(st, op, rex_w, rex_r, rex_x, rex_b, op_override, mask)
        if res is None:
            res = _step_x64_two_byte_and_misc(st, op, rex_r, rex_x, rex_b, mask)
        if not res:
            return False, st.insns, None

    if not st.join_at_pos():
        return False, st.insns, None
    return (st.pos == n), st.insns, st.regs[target_reg]


def slice_x64_syscalls(exec_chunks: list[bytes]) -> set[int]:
    """Recover Linux x86-64 syscall numbers preceding `0f 05` instructions."""
    recovered: set[int] = set()
    sites_checked = 0
    eval_budget = MAX_SLICE_EVALS
    total_bytes = 0
    seen_wins: set[bytes] = set()

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES or eval_budget <= 0:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES and eval_budget > 0:
            idx = buf.find(b"\x0f\x05", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - SYSCALL_BACK_WINDOW)
            win = buf[win_start:idx]
            if not win or win in seen_wins:
                continue
            seen_wins.add(win)

            # Try candidate instruction starts from longest window to shortest;
            # pick the longest synchronized decode chain ending cleanly at idx
            # that resolves a valid Linux syscall number [0..512].
            # Monotone pruning: any offset along a clean `ok=True, rax=None`
            # trace cannot yield a known `rax` when started with empty regs.
            best_val: int | None = None
            dead_starts: set[int] = set()
            for s in range(len(win)):
                if s in dead_starts:
                    continue
                if eval_budget <= 0:
                    break
                eval_budget -= 1
                trace: list[int] = []
                ok, _insns, rax = _eval_x64_slice(win, s, is_64bit=True, visited=trace)
                if ok:
                    if rax is not None and 0 <= rax <= 512:
                        best_val = rax
                        break
                    if rax is None:
                        dead_starts.update(trace)
            if best_val is not None:
                recovered.add(best_val)

    return recovered


def _extract_rodata_syscall_table_clusters(
    data: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    endian: str = "<",
) -> set[int]:
    """Scan .rodata/.data for compact u32/u16/u64 Linux syscall dispatch tables.

    Only invoked when the binary ALSO contains an indirect/trampoline `0f 05` site.
    Requires consecutive small integers in [0..512] forming a high-risk syscall cluster.
    """
    recovered: set[int] = set()
    for sec_name in (".rodata", ".data"):
        if sec_name not in sections:
            continue
        sh_type, _sf, s_off, s_sz = sections[sec_name]
        if sh_type == SHT_NOBITS or s_sz < 8 or s_off >= len(data):
            continue
        buf = data[s_off : min(len(data), s_off + min(s_sz, 65536))]
        n = len(buf)
        for fmt_ch, width in (("I", 4), ("H", 2), ("Q", 8)):
            if n < width * 2:
                continue
            count = n // width
            vals = struct.unpack_from(endian + f"{count}{fmt_ch}", buf, 0)
            # Walk maximal runs of plausible Linux syscall IDs [1..512]
            i = 0
            while i < count:
                if 1 <= vals[i] <= 512:
                    j = i + 1
                    while j < count and (j - i) < 24 and 0 <= vals[j] <= 512:
                        j += 1
                    run_len = j - i
                    if 2 <= run_len <= 16:
                        run_set = set(vals[i:j])
                        for cluster in _X64_DANGEROUS_SYSCALL_CLUSTERS:
                            if cluster.issubset(run_set):
                                recovered.update(cluster)
                    i = j
                else:
                    i += 1
    return recovered


def slice_x64_trampoline_and_tables(
    exec_segs: list[tuple[int, bytes]],
    data: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    vaddr_to_offset: Any,
) -> tuple[set[int], bool]:
    """Inter-procedural x86-64 syscall trampoline caller & RIP-relative dispatch table slicer.

    Handles:
      1. Shared trampoline wrappers (`mov eax, edi; ...; syscall`, `mov rax, rdi; ...; syscall`,
         `mov eax, esi; ...; syscall`) by scanning `e8 rel32` call-sites and evaluating the
         argument register loaded before the `call`.
      2. RIP-relative `.rodata` table loads (`lea disp32(%rip), reg; mov (reg, idx, 4), eax; syscall`).
      3. Compact `.rodata`/`.data` syscall dispatch tables when an indirect trampoline exists.

    Returns `(recovered_syscall_ids, found_trampoline_or_table)`.
    """
    recovered: set[int] = set()
    trampoline_targets: dict[int, int] = {}  # entry_va -> arg_reg (7=rdi, 6=rsi, 2=rdx)
    has_indirect_syscall = False
    sites_checked = 0
    total_bytes = 0

    for seg_va, chunk in exec_segs:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)
        blen = len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES:
            idx = buf.find(b"\x0f\x05", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - 28)
            win = buf[win_start:idx]
            if len(win) < 2:
                continue

            # 1) Argument-passed trampoline check (`mov eax, edi` / `mov rax, rdi` / `esi` / `edx`)
            for pat, arg_reg in (
                (b"\x48\x89\xf8", 7),
                (b"\x89\xf8", 7),
                (b"\x48\x89\xf0", 6),
                (b"\x89\xf0", 6),
                (b"\x48\x89\xd0", 2),
                (b"\x89\xd0", 2),
            ):
                p_rel = win.rfind(pat)
                if p_rel != -1:
                    has_indirect_syscall = True
                    mov_off = win_start + p_rel
                    mov_va = seg_va + mov_off
                    trampoline_targets[mov_va] = arg_reg
                    # Account for `endbr64` (`f3 0f 1e fa`) or `push rbp` (`55`) function prologue
                    if mov_off >= 4 and buf[mov_off - 4 : mov_off] == b"\xf3\x0f\x1e\xfa":
                        trampoline_targets[mov_va - 4] = arg_reg
                    if mov_off >= 1 and buf[mov_off - 1] == 0x55:
                        trampoline_targets[mov_va - 1] = arg_reg
                    if mov_off >= 5 and buf[mov_off - 5 : mov_off - 1] == b"\xf3\x0f\x1e\xfa":
                        trampoline_targets[mov_va - 5] = arg_reg
                    break

            # 2) RIP-relative LEA + indexed load into eax/rax (`lea disp32(%rip), reg; mov [mem], eax; syscall`)
            if b"\x8b" in win and (b"\x48\x8d" in win or b"\x4c\x8d" in win):
                for lpos in range(len(win) - 6):
                    if win[lpos] in (0x48, 0x4C) and win[lpos + 1] == 0x8D:
                        modrm = win[lpos + 2]
                        if (modrm & 0xC7) == 0x05:  # mod=00, rm=101 (RIP-relative disp32)
                            has_indirect_syscall = True
                            disp32 = _sign_ext32(struct.unpack_from("<I", win, lpos + 3)[0])
                            next_insn_va = seg_va + win_start + lpos + 7
                            table_va = next_insn_va + disp32
                            table_off = vaddr_to_offset(table_va)
                            if table_off is not None and table_off + 8 <= len(data):
                                # Read up to 16 u32 syscall candidates from exact referenced table
                                n_ents = min(16, (len(data) - table_off) // 4)
                                tbl_vals = struct.unpack_from(f"<{n_ents}I", data, table_off)
                                valid_run: set[int] = set()
                                for v in tbl_vals:
                                    if 1 <= v <= 512:
                                        valid_run.add(v)
                                    elif v == 0 and not valid_run:
                                        continue
                                    else:
                                        break
                                for cluster in _X64_DANGEROUS_SYSCALL_CLUSTERS:
                                    if cluster.issubset(valid_run):
                                        recovered.update(cluster)
                            break

    # 3) Scan callers (`e8 rel32`) of discovered trampoline entry VAs and slice arg register
    if trampoline_targets:
        caller_sites = 0
        eval_budget = 1024
        scan_bytes = 0
        for seg_va, chunk in exec_segs:
            if scan_bytes >= MAX_EXEC_SCAN_BYTES or caller_sites >= 128 or eval_budget <= 0:
                break
            buf = chunk[: MAX_EXEC_SCAN_BYTES - scan_bytes]
            scan_bytes += len(buf)
            blen = len(buf)
            pos = 0
            while pos + 5 <= blen and caller_sites < 128 and eval_budget > 0:
                cidx = buf.find(b"\xe8", pos, blen - 4)
                if cidx == -1:
                    break
                pos = cidx + 1
                rel32 = _sign_ext32(struct.unpack_from("<I", buf, cidx + 1)[0])
                target_va = seg_va + cidx + 5 + rel32
                arg_reg = trampoline_targets.get(target_va)
                if arg_reg is None:
                    continue
                caller_sites += 1
                w0 = max(0, cidx - 48)
                cwin = buf[w0:cidx]
                if not cwin:
                    continue
                dead_starts: set[int] = set()
                for s in range(len(cwin)):
                    if s in dead_starts:
                        continue
                    if eval_budget <= 0:
                        break
                    eval_budget -= 1
                    trace: list[int] = []
                    ok, _insns, aval = _eval_x64_slice(
                        cwin, s, is_64bit=True, visited=trace, target_reg=arg_reg
                    )
                    if ok:
                        if aval is not None and 0 <= aval <= 512:
                            recovered.add(aval)
                            break
                        if aval is None:
                            dead_starts.update(trace)

    # 4) General `.rodata`/`.data` dispatch table fallback when an indirect trampoline exists
    if has_indirect_syscall:
        recovered.update(_extract_rodata_syscall_table_clusters(data, sections, "<"))

    return recovered, (has_indirect_syscall and bool(recovered))


def _detect_rc4_ksa_sbox(exec_chunks: list[bytes]) -> bool:
    """Detect canonical 256-byte RC4 KSA / S-box permutation loop in x86-64/x86 machine code.

    Looks for a 256 (`0x100`) loop bound or `0xff` modulo-256 mask paired with multiple
    byte-table loads/stores (`0x88` + `0x0f 0xb6`/`0x8a`), a backward loop branch,
    and either a second 256-iteration loop (init + KSA) or byte-XOR (`0x30`/`0x32`).
    Strictly bounded (<= 256 KiB code, <= 64 candidate sites).
    """
    total = 0
    for chunk in exec_chunks:
        if total >= 262144:
            break
        buf = chunk[: 262144 - total]
        total += len(buf)
        blen = len(buf)
        if blen < 32:
            continue

        pos = 0
        probes = 0
        while pos < blen and probes < 64:
            idx = buf.find(b"\x00\x01\x00\x00", pos)
            if idx == -1:
                break
            pos = idx + 4
            probes += 1

            # Verify it is an immediate operand of cmp/sub/mov (e.g., 3d, 81, b8..bf, c7)
            if idx < 1 or buf[idx - 1] not in (
                0x3D, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF,
                0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
                0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
            ):
                # Allow ModRM disp8/SIB before cmp imm32 as well
                if idx < 2 or buf[idx - 2] != 0x81:
                    continue

            w0 = max(0, idx - 96)
            w1 = min(blen, idx + 192)
            win = buf[w0:w1]

            # Count S-box byte stores (`88`), byte zero-extended loads (`0f b6` / `8a`),
            # backward loop jump (`75`/`72`/`7c`/`7e` + negative disp8 >= 0x80), and XOR (`30`/`32`)
            n_byte_store = win.count(b"\x88")
            n_byte_load = win.count(b"\x0f\xb6") + win.count(b"\x8a")
            has_back_jcc = False
            for j in range(max(0, idx - w0), min(len(win) - 1, idx - w0 + 16)):
                if win[j] in (0x75, 0x72, 0x7C, 0x7E) and win[j + 1] >= 0x80:
                    has_back_jcc = True
                    break
            if not has_back_jcc:
                for j in range(len(win) - 1):
                    if win[j] in (0x75, 0x72, 0x7C, 0x7E) and win[j + 1] >= 0x80:
                        has_back_jcc = True
                        break

            has_second_256 = win.count(b"\x00\x01\x00\x00") >= 2
            has_byte_xor = (b"\x30" in win or b"\x32" in win)
            if n_byte_store >= 2 and n_byte_load >= 2 and has_back_jcc and (has_second_256 or has_byte_xor):
                return True
    return False


def _extract_pyinstaller_mei(
    data: bytes,
    elf_end: int,
    recovered_views: list[tuple[str, bytes]],
    features: dict[str, Any],
) -> bool:
    """Safely locate and unpack embedded zlib payloads from a PyInstaller MEI CArchive overlay."""
    n = len(data)
    tail_start = max(0, n - 65536)
    cookie_pos = data.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e", tail_start)
    if cookie_pos == -1:
        return False

    features["is_pyinstaller_mei"] = True
    # Determine bounded overlay region to inspect (use cookie pkg_len if valid, else elf_end..cookie_pos)
    scan_start = elf_end if 0 < elf_end < cookie_pos else max(0, cookie_pos - 512 * 1024)
    if cookie_pos + 24 <= n:
        pkg_len = struct.unpack_from(">I", data, cookie_pos + 8)[0]
        cookie_rem = n - cookie_pos
        if 24 <= pkg_len <= n:
            cand_start = (cookie_pos + cookie_rem) - pkg_len
            if 0 <= cand_start < cookie_pos:
                scan_start = min(scan_start, cand_start) if elf_end > 0 else cand_start
    scan_start = max(0, cookie_pos - min(cookie_pos - scan_start, 512 * 1024))

    extracted_chunks: list[bytes] = []
    total_out = 0
    streams_tried = 0
    pos = scan_start

    while pos + 6 < cookie_pos and streams_tried < 32 and total_out < 262144:
        # Locate next zlib header (`78 9c`, `78 da`, `78 01`)
        next_pos = -1
        for hdr in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
            p = data.find(hdr, pos, cookie_pos)
            if p != -1 and (next_pos == -1 or p < next_pos):
                next_pos = p
        if next_pos == -1:
            break
        streams_tried += 1
        pos = next_pos + 2
        cap = min(65536, 262144 - total_out)
        try:
            dobj = zlib.decompressobj(zlib.MAX_WBITS)
            raw_slice = data[next_pos : min(cookie_pos, next_pos + 131072)]
            out = dobj.decompress(raw_slice, cap + 1)
            if len(out) > cap:
                # Ratio guard
                consumed = max(1, len(raw_slice) - len(dobj.unused_data) - len(dobj.unconsumed_tail))
                if len(out) / max(consumed, 512) > 100.0:
                    continue
                out = out[:cap]
            if out and len(out) >= 16:
                printable = sum(1 for b in out[:1024] if b in (9, 10, 13) or 32 <= b <= 126)
                if printable / min(len(out), 1024) >= 0.70:
                    extracted_chunks.append(out)
                    total_out += len(out)
                else:
                    runs = _extract_ascii_runs(out, min_len=5, max_runs=256)
                    if runs:
                        joined_r = b"\n".join(runs)
                        extracted_chunks.append(joined_r)
                        total_out += len(joined_r)
                consumed = max(2, len(raw_slice) - len(dobj.unused_data) - len(dobj.unconsumed_tail))
                pos = max(pos, next_pos + consumed)
        except zlib.error:
            continue

    if extracted_chunks:
        recovered_views.append(("elf_pyinstaller_mei", b"\n".join(extracted_chunks)))
        return True
    # Fallback: extract ASCII runs from MEI overlay directly
    ov_runs = _extract_ascii_runs(data[scan_start:cookie_pos], min_len=6, max_runs=512)
    if ov_runs:
        recovered_views.append(("elf_pyinstaller_mei", b"\n".join(ov_runs)))
    return True


def slice_ia32_syscalls(exec_chunks: list[bytes], is_64bit: bool = False) -> set[int]:
    """Recover IA32 `int 0x80` (`cd 80`) syscall numbers (raw IA32 IDs).

    Works on BOTH 32-bit ELFCLASS32 (is_64bit=False) AND 64-bit ELFCLASS64
    binaries using compat-mode `int 0x80` evasion (is_64bit=True).
    """
    recovered: set[int] = set()
    sites_checked = 0
    eval_budget = MAX_SLICE_EVALS
    total_bytes = 0
    seen_wins: set[bytes] = set()

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES or eval_budget <= 0:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES and eval_budget > 0:
            idx = buf.find(b"\xcd\x80", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - SYSCALL_BACK_WINDOW)
            win = buf[win_start:idx]
            if not win or win in seen_wins:
                continue
            seen_wins.add(win)

            dead_starts: set[int] = set()
            for s in range(len(win)):
                if s in dead_starts:
                    continue
                if eval_budget <= 0:
                    break
                eval_budget -= 1
                trace: list[int] = []
                ok, _insns, eax = _eval_x64_slice(win, s, is_64bit=is_64bit, visited=trace)
                if ok:
                    if eax is not None and 0 <= eax <= 512:
                        recovered.add(eax)
                        break
                    if eax is None:
                        dead_starts.update(trace)
    return recovered


# ---------------------------------------------------------------------------
# ARM64 (EM_AARCH64 = 183) `svc #0` (0xD4000001) Backward Register Slicer
# ---------------------------------------------------------------------------
def _arm64_apply_shift(val: int, shift_t: int, amount: int, sf: int) -> int:
    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
    bits = 64 if sf else 32
    v = val & mask
    amt = amount & (bits - 1)
    if amt == 0:
        return v
    if shift_t == 0:  # LSL
        return (v << amt) & mask
    if shift_t == 1:  # LSR
        return (v >> amt) & mask
    if shift_t == 2:  # ASR
        sval = v - (1 << bits) if (v & (1 << (bits - 1))) else v
        return (sval >> amt) & mask
    # ROR
    return ((v >> amt) | (v << (bits - amt))) & mask


def _x64_eval_shift(cur: int, cnt: int, subop: int, mask: int, rex_w: bool) -> int | None:
    if subop == 4:
        return (cur << cnt) & mask
    if subop == 5:
        return (cur >> cnt) & mask
    if subop == 7:
        sbits = 64 if rex_w else 32
        sval = cur - (1 << sbits) if (cur & (1 << (sbits - 1))) else cur
        return (sval >> cnt) & mask
    return None


def _arm64_step_wide_addsub(regs: list[int | None], insn: int) -> bool:
    top_wide = insn & 0x7F800000
    if top_wide in (0x52800000, 0x12800000, 0x72800000):
        sf, hw, imm16, rd = (insn >> 31) & 1, (insn >> 21) & 3, (insn >> 5) & 0xFFFF, insn & 0x1F
        if rd >= 31 or (not sf and hw >= 2):
            return True
        mask, shift = (0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF), hw * 16
        if top_wide == 0x52800000:
            regs[rd] = (imm16 << shift) & mask
        elif top_wide == 0x12800000:
            regs[rd] = (~(imm16 << shift)) & mask
        elif regs[rd] is not None:
            regs[rd] = ((regs[rd] & ~(0xFFFF << shift)) | (imm16 << shift)) & mask
        return True
    top_addsub = insn & 0x5F800000
    if top_addsub in (0x11000000, 0x51000000):
        sf, sh, imm12, rn, rd = (insn >> 31) & 1, (insn >> 22) & 3, (insn >> 10) & 0xFFF, (insn >> 5) & 0x1F, insn & 0x1F
        if sh in (0, 1) and rd < 31:
            imm, mask = ((imm12 << 12) if sh == 1 else imm12), (0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF)
            if rn < 31 and regs[rn] is not None:
                regs[rd] = (regs[rn] + imm if top_addsub == 0x11000000 else regs[rn] - imm) & mask
            else:
                regs[rd] = None
        return True
    return False


def _arm64_step_alu(regs: list[int | None], insn: int) -> None:
    if _arm64_step_wide_addsub(regs, insn):
        return
    sf, rm, rn, rd = (insn >> 31) & 1, (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
    if rd >= 31:
        return
    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
    vn = 0 if rn == 31 else regs[rn]
    vm = 0 if rm == 31 else regs[rm]
    if (insn & 0x1F000000) == 0x0A000000:
        if vn is None or vm is None:
            regs[rd] = None
            return
        opc, shift_t, n_bit, imm6 = (insn >> 29) & 3, (insn >> 22) & 3, (insn >> 21) & 1, (insn >> 10) & 0x3F
        vm_s = _arm64_apply_shift(vm, shift_t, imm6, sf)
        vm_s = ((~vm_s) & mask) if n_bit else vm_s
        regs[rd] = ((vn & vm_s) if opc in (0, 3) else (vn | vm_s) if opc == 1 else (vn ^ vm_s)) & mask
    elif (insn & 0x1F200000) == 0x0B000000 and ((insn >> 22) & 3) < 3:
        if vn is None or vm is None:
            regs[rd] = None
            return
        vm_s = _arm64_apply_shift(vm, (insn >> 22) & 3, (insn >> 10) & 0x3F, sf)
        regs[rd] = ((vn - vm_s) if ((insn >> 30) & 1) else (vn + vm_s)) & mask
    elif (insn & 0x7FE08000) == 0x1B000000:
        ra = (insn >> 10) & 0x1F
        va = 0 if ra == 31 else regs[ra]
        regs[rd] = ((va + vn * vm) & mask) if (vn is not None and vm is not None and va is not None) else None
    elif (insn & 0x1F000000) == 0x10000000:
        regs[rd] = None


def _arm64_record_branch(
    regs: list[int | None], edges: dict[int, list[int | None]], insn: int, cur_off: int, off: int, svc_off: int, blocks: int,
) -> tuple[bool, int, int, list[int | None]]:
    uncond = (insn >> 26) == 0x05
    simm = (insn & 0x03FFFFFF) if uncond else ((insn >> 5) & 0x7FFFF)
    sign_bit, span = (0x02000000, 0x04000000) if uncond else (0x00040000, 0x00080000)
    if simm & sign_bit:
        simm -= span
    tgt = cur_off + simm * 4
    if simm > 0 and cur_off < tgt <= svc_off and tgt % 4 == 0 and (tgt in edges or blocks < 64):
        if tgt in edges:
            edges[tgt] = [a if a == b else None for a, b in zip(edges[tgt], regs)]
        else:
            blocks += 1
            edges[tgt] = list(regs)
        if uncond:
            return True, min(t for t in edges if t >= off), blocks, regs
        return False, off, blocks, regs
    if simm < 0 or uncond:
        regs = [None] * 31
    return uncond, off, blocks, regs


def _eval_arm64_slice(buf: bytes, svc_off: int) -> int | None:
    """Decode up to ARM64_BACK_INSNS fixed-width 32-bit LE instructions before svc #0."""
    off = max(0, svc_off - (ARM64_BACK_INSNS * 4)) & ~3
    regs: list[int | None] = [None] * 31
    edges: dict[int, list[int | None]] = {}
    dead, blocks = False, 0
    while off < svc_off:
        if off in edges:
            e = edges.pop(off)
            regs, dead = (e, False) if dead else ([a if a == b else None for a, b in zip(regs, e)], False)
        elif dead:
            nxt = [t for t in edges if t >= off]
            if not nxt:
                return None
            off = min(nxt)
            continue
        insn, cur_off = struct.unpack_from("<I", buf, off)[0], off
        off += 4
        if insn == 0xD503201F:
            continue
        if insn == 0xD4000001:
            regs[0] = regs[8] = None
        elif (insn & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            regs, dead = [None] * 31, True
        elif (insn >> 26) == 0x05 or (insn & 0xFF000010) == 0x54000000:
            dead, off, blocks, regs = _arm64_record_branch(regs, edges, insn, cur_off, off, svc_off, blocks)
        elif (insn >> 26) == 0x25 or (insn & 0xFFFFFC1F) == 0xD63F0000:
            for r in range(19):
                regs[r] = None
        else:
            _arm64_step_alu(regs, insn)
    if svc_off in edges:
        e = edges.pop(svc_off)
        regs = e if dead else [a if a == b else None for a, b in zip(regs, e)]
    elif dead:
        return None
    x8 = regs[8]
    return x8 if (x8 is not None and 0 <= x8 <= 512) else None


def slice_arm64_syscalls(exec_chunks: list[bytes]) -> set[int]:
    """Recover ARM64 (AArch64) Linux syscall numbers (x8) before 4B-aligned `svc #0`."""
    recovered: set[int] = set()
    sites_checked = 0
    total_bytes = 0

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES:
            idx = buf.find(b"\x01\x00\x00\xd4", search_pos)
            if idx == -1:
                break
            if idx % 4 != 0:
                search_pos = idx + 1
                continue
            search_pos = idx + 4
            sites_checked += 1

            sc = _eval_arm64_slice(buf, idx)
            if sc is not None:
                recovered.add(sc)

    return recovered


# ---------------------------------------------------------------------------
# Fast Single-Byte, Rolling/Additive & Multi-Byte XOR .rodata Cryptanalysis
# ---------------------------------------------------------------------------
_IOC_DELIM_BYTES = frozenset(b"\x00\t\n\r /\"'=:~;,()[]{}")
_IOC_CLEAN_BYTES = (
    frozenset(range(ord("A"), ord("Z") + 1))
    | frozenset(range(ord("a"), ord("z") + 1))
    | frozenset(range(ord("0"), ord("9") + 1))
    | frozenset(b"\x00\t\n\r _./:-=?+%@~\"'")
)


def _is_printable_context(
    dec: bytes, local_start: int, clen: int, strict_both_bounds: bool = False
) -> bool:
    """Validate that a single-crib rolling/multi-byte XOR hit has clean IOC string context.

    Rejects random collisions inside plaintext ASCII (where small-byte XOR keys produce
    dense punctuation gibberish without NUL/delimiter boundaries around the crib).
    """
    n = len(dec)
    local_end = local_start + clen
    before_ok = local_start == 0 or dec[local_start - 1] in _IOC_DELIM_BYTES
    after_ok = local_end >= n or dec[local_end] in _IOC_DELIM_BYTES
    if strict_both_bounds:
        if not (before_ok and after_ok):
            return False
    else:
        if not (before_ok or after_ok):
            return False

    # Require at least one adjacent 20-byte flank to be clean C-string/path/NUL text
    left = dec[max(0, local_start - 20) : local_start]
    right = dec[local_end : min(n, local_end + 20)]
    left_ok = len(left) >= 6 and (sum(1 for b in left if b in _IOC_CLEAN_BYTES) / len(left)) >= 0.80
    right_ok = len(right) >= 6 and (sum(1 for b in right if b in _IOC_CLEAN_BYTES) / len(right)) >= 0.80
    if left_ok or right_ok:
        return True
    # Also accept compact standalone C-string bounded on BOTH sides by NUL/delimiter
    return before_ok and after_ok and (
        (local_start > 0 and dec[local_start - 1] == 0)
        or (local_end < n and dec[local_end] == 0)
    )


def _finalize_mbxor_hits(
    sample: bytes, mb_hits: dict[bytes, tuple[list[str], int, int]]
) -> tuple[str | None, list[str], bytes]:
    """Select best repeating-key XOR candidate and verify printable context."""
    n = len(sample)
    best_key, (hits, first_p, first_clen) = max(
        mb_hits.items(), key=lambda kv: (len(kv[1][0]), -len(kv[0]))
    )
    L = len(best_key)
    w0 = max(0, first_p - 256)
    w1 = min(n, first_p + 1792)
    dec_win = bytes(sample[i] ^ best_key[i % L] for i in range(w0, w1))
    strict_bounds = (first_clen - L) <= 4
    src_slice = sample[first_p : first_p + first_clen]
    src_printable = (
        sum(1 for b in src_slice if b in (0, 9, 10, 13) or 32 <= b <= 126) / max(1, len(src_slice))
    ) >= 0.85
    if len(hits) >= 2 or (
        not (L >= 5 and src_printable)
        and _is_printable_context(
            dec_win, first_p - w0, first_clen, strict_both_bounds=strict_bounds
        )
    ):
        runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
        return f"mbxor_{L}b_{best_key.hex()}", hits, b"\n".join(runs)
    return None, [], b""


def _recover_xor_rodata(
    rodata: bytes, tag_prefix: str
) -> tuple[str | None, list[str], bytes]:
    """Scan bounded section for XOR-encoded high-value IOC markers.

    Supports three general O(N) C-speed cryptanalysis families:
      1. Single-byte static XOR via exact key-independent adjacent-byte Delta-XOR.
      2. Rolling/Additive XOR `b ^ ((seed + i * step) & 0xff)` for step in (+1, -1)
         via parity-invariant even/odd adjacent-delta crib search (+ CBC byte-chain XOR).
      3. Multi-byte repeating XOR (period L = 2..8) via exact key-independent
         lag-L Delta-XOR crib search with self-periodicity & context guards.

    Returns (mode_tag, matched_cribs, recovered_text_bytes).
    """
    sample = rodata[:MAX_RODATA_XOR_BYTES]
    n = len(sample)
    if n < 16:
        return None, [], b""

    # Compute adjacent-byte XOR delta in C-speed bigint arithmetic (< 0.6 ms on 64 KiB)
    x = int.from_bytes(sample, "little")
    delta = (x ^ (x >> 8)).to_bytes(n, "little")[: n - 1]

    # 1. Single-byte static XOR
    key_hits: dict[int, list[str]] = {}
    for crib, dcrib in _DELTA_XOR_CRIBS:
        start = 0
        clen = len(crib)
        while True:
            pos = delta.find(dcrib, start)
            if pos == -1:
                break
            start = pos + 1
            k = sample[pos] ^ crib[0]
            if k == 0:
                continue  # plaintext, not XOR-obfuscated
            if sample[pos : pos + clen].translate(_XOR_TABLES[k]) == crib:
                name = crib.decode("ascii")
                lst = key_hits.setdefault(k, [])
                if name not in lst:
                    lst.append(name)

    if key_hits:
        best_key, hits = max(key_hits.items(), key=lambda kv: len(kv[1]))
        decoded = sample.translate(_XOR_TABLES[best_key])
        runs = _extract_ascii_runs(decoded, min_len=4, max_runs=512)
        text_bytes = b"\n".join(runs)
        return f"xor_0x{best_key:02x}", hits, text_bytes

    # 2. Affine / Rolling XOR: byte ^ ((seed + i * step) & 0xff) for odd strides (1, 3, 5, 7, 255)
    # Uses exact C-speed mod-4 parity-alternating delta filter across all odd strides simultaneously.
    delta_m4 = delta.translate(_MOD4_TABLE)
    rolling_hits: dict[tuple[int, int], tuple[list[str], int, int]] = {}

    for crib, pat_a, pat_b in _AFFINE_XOR_CRIBS:
        clen = len(crib)
        cand_offsets: set[int] = set()

        for pat in (pat_a, pat_b):
            st = 0
            pat_hits = 0
            while pat_hits < 1024:
                idx = delta_m4.find(pat, st)
                if idx == -1:
                    break
                st = idx + 1
                pat_hits += 1
                cand_offsets.add(idx)

        for p in cand_offsets:
            if p < 0 or p + clen > n:
                continue
            if len(set(sample[p : p + clen])) < 5:
                continue
            k0 = sample[p] ^ crib[0]
            for step in _AFFINE_XOR_STRIDES:
                matched = True
                for j in range(1, clen):
                    if (sample[p + j] ^ crib[j]) != ((k0 + j * step) & 0xFF):
                        matched = False
                        break
                if matched:
                    seed = (k0 - p * step) & 0xFF
                    name = crib.decode("ascii")
                    entry = rolling_hits.get((seed, step))
                    if entry is None:
                        rolling_hits[(seed, step)] = ([name], p, clen)
                    elif name not in entry[0]:
                        entry[0].append(name)

    if rolling_hits:
        (best_seed, best_step), (hits, first_p, first_clen) = max(
            rolling_hits.items(), key=lambda kv: len(kv[1][0])
        )
        w0 = max(0, first_p - 256)
        w1 = min(n, first_p + 1792)
        dec_win = bytes(
            sample[i] ^ ((best_seed + i * best_step) & 0xFF) for i in range(w0, w1)
        )
        if len(hits) >= 2 or _is_printable_context(dec_win, first_p - w0, first_clen):
            runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
            text_bytes = b"\n".join(runs)
            step_lbl = "m1" if best_step == 255 else f"p{best_step}"
            return f"rolling_xor_0x{best_seed:02x}_{step_lbl}", hits, text_bytes

    # 2b. CBC byte-chained XOR: c[i] = p[i] ^ c[i-1] => delta[i-1] == p[i]
    cbc_hits: list[str] = []
    cbc_first_p = -1
    cbc_first_clen = 0
    for crib in _RODATA_XOR_CRIBS:
        if len(crib) < 10:
            continue
        pos = delta.find(crib)
        if pos != -1 and pos + len(crib) < n:
            if len(set(sample[pos + 1 : pos + 1 + len(crib)])) >= 5:
                name = crib.decode("ascii")
                if name not in cbc_hits:
                    cbc_hits.append(name)
                    if cbc_first_p == -1:
                        cbc_first_p = pos
                        cbc_first_clen = len(crib)
    if cbc_hits:
        w0 = max(0, cbc_first_p - 256)
        w1 = min(len(delta), cbc_first_p + 1792)
        dec_win = delta[w0:w1]
        if len(cbc_hits) >= 2 or _is_printable_context(dec_win, cbc_first_p - w0, cbc_first_clen):
            runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
            return "cbc_xor", cbc_hits, b"\n".join(runs)

    # 3. Multi-byte repeating XOR (period L = 2..8) via exact Lag-L Delta invariant
    mb_hits: dict[bytes, tuple[list[str], int, int]] = {}
    for period in range(2, 9):
        cribs_for_l = _MULTIBYTE_LAG_CRIBS.get(period)
        if not cribs_for_l or n <= period + 10:
            continue
        lag_delta = (x ^ (x >> (8 * period))).to_bytes(n, "little")[: n - period]

        for crib, dcrib in cribs_for_l:
            clen = len(crib)
            start = 0
            while True:
                pos = lag_delta.find(dcrib, start)
                if pos == -1:
                    break
                start = pos + 1
                if pos + clen > n:
                    continue
                if len(set(sample[pos : pos + clen])) < 5:
                    continue
                ks = [sample[pos + j] ^ crib[j] for j in range(period)]
                # Reject plaintext (all zeros), single-byte static XOR (all equal),
                # or trivial ASCII case-flip keys (all bytes in {0x00, 0x20}, e.g.,
                # uppercase "MEMFD_CREATE" in Ubuntu 24.04 /usr/bin/python3.12 .rodata).
                if len(set(ks)) < 2 or all(b in (0x00, 0x20) for b in ks):
                    continue
                # Verify exact repeating key across entire crib
                ok = True
                for j in range(period, clen):
                    if (sample[pos + j] ^ ks[j % period]) != crib[j]:
                        ok = False
                        break
                if not ok:
                    continue
                # Align repeating key to offset 0 of sample
                aligned_key = bytes(ks[(i - pos) % period] for i in range(period))
                name = crib.decode("ascii")
                entry = mb_hits.get(aligned_key)
                if entry is None:
                    mb_hits[aligned_key] = ([name], pos, clen)
                elif name not in entry[0]:
                    entry[0].append(name)

    if mb_hits:
        return _finalize_mbxor_hits(sample, mb_hits)

    return None, [], b""


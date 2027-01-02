# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe Deep v1 — Streaming, PELT, Haar, Sparse-Aware & Battery Engine.

Pure Python 3.10+ stdlib streaming engine + `hearthprobe_deep_rules` leaf helpers
(lazy `hearthprobe.scan_bytes` import only inside carved-segment analysis so zero
module-level import cycle exists).

Provides:
  - `hypergeometric_hit_prob()`: exact Cochran finite-population without-replacement
    probability of sampling at least one target block.
  - `detect_power_posture()`: reads `/sys/class/power_supply/`, skipping peripheral
    `scope=Device` batteries (mice, keyboards, headsets).
  - `pelt_multivariate()`: exact O(n) PELT L2 SSE change-point segmenter (K=0 pruning).
  - `haar_wavelet_anomaly_scores()`: multi-scale Haar structural entropy detail energy.
  - `EDetector`: nonparametric sequential e-detector early-exit cascade (never stops
    early on benign prefixes; only exits on high-confidence confirmed hits).
  - `stream_deep_scan()`: `SEEK_DATA`/`SEEK_HOLE` sparse skipping, `os.fsync`-guarded
    `POSIX_FADV_DONTNEED` page-cache eviction, boundary-safe multi-pattern anchor
    matching across 64 KiB chunks, and bounded carved-window deep inspection.
"""

from __future__ import annotations

import errno
import math
import os
import stat
import statistics
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any

import hearthprobe_deep_rules as _deep_rules

# ---------------------------------------------------------------------------
# Streaming Anchors & Resource Constants
# ---------------------------------------------------------------------------
STREAM_ANCHORS: tuple[bytes, ...] = (
    b"\x7fELF",
    b"\x00asm",
    b"#!/bin/",
    b"#!/usr/bin/",
    b"/dev/tcp/",
    b"/dev/udp/",
    b"bash -i",
    b"mkfifo",
    b"ncat ",
    b"socat ",
    b"nc ",
    b"curl ",
    b"wget ",
    b"subprocess.",
    b"socket.connect",
    b"urllib.request",
    b"os.dup2",
    b"dup2(",
    b"pty.spawn",
    b"os.system",
    b"execve",
    b"memfd_create",
    b"GGUF\x02",
    b"GGUF\x03",
    b"PK\x03\x04",
    b"cposix\nsystem",
    b"cos\npopen",
    b"\x80\x04cposix",
    b"\x80\x04cos",
    b"STACK_GLOBAL",
    b"builtins",
    b"data.pkl",
    b"data_offsets",
    b"base64 -d",
    b"-EncodedCommand",
    b"Invoke-Expression",
    b"FromBase64String",
    b"DownloadString",
)
# Lower numeric rank = higher inspection priority so decoy comments never crowd out threats.
_ANCHOR_PRIORITY: dict[bytes, float] = {
    b"/dev/tcp/": 0.0,
    b"/dev/udp/": 0.0,
    b"bash -i": 0.0,
    b"mkfifo": 0.0,
    b"os.dup2": 0.0,
    b"dup2(": 0.0,
    b"pty.spawn": 0.0,
    b"execve": 0.0,
    b"memfd_create": 0.0,
    b"cposix\nsystem": 0.0,
    b"cos\npopen": 0.0,
    b"\x80\x04cposix": 0.0,
    b"\x80\x04cos": 0.0,
    b"STACK_GLOBAL": 0.0,
    b"GGUF\x02": 0.0,
    b"GGUF\x03": 0.0,
    b"base64 -d": 0.0,
    b"-EncodedCommand": 0.0,
    b"Invoke-Expression": 0.0,
    b"FromBase64String": 0.0,
    b"DownloadString": 0.0,
    b"\x7fELF": 1.0,
    b"\x00asm": 1.0,
    b"PK\x03\x04": 1.0,
    b"socket.connect": 1.0,
    b"subprocess.": 1.0,
    b"os.system": 1.0,
    b"ncat ": 1.0,
    b"socat ": 1.0,
    b"data.pkl": 1.0,
    b"data_offsets": 1.0,
    b"#!/bin/": 2.0,
    b"#!/usr/bin/": 2.0,
    b"urllib.request": 2.0,
    b"nc ": 2.0,
    b"curl ": 3.0,
    b"wget ": 3.0,
    b"builtins": 3.0,
}
ANCHOR_OVERLAP_BYTES: int = max(64, max(len(a) for a in STREAM_ANCHORS) - 1)
FADV_WINDOW_BYTES: int = 1024 * 1024
MAX_CARVE_BYTES: int = 2 * 1024 * 1024
MAX_CARVE_REGIONS: int = 32
_MAX_LOW_PRIO_REPEATS: int = 6


# ---------------------------------------------------------------------------
# 1. Exact Cochran Hypergeometric Sampling Bound & Power Posture
# ---------------------------------------------------------------------------
def hypergeometric_hit_prob(total_blocks: int, sampled_blocks: int, target_blocks: int) -> float:
    """Exact without-replacement probability of hitting >= 1 target block."""
    n = int(total_blocks)
    k = int(sampled_blocks)
    m = int(target_blocks)
    if n <= 0 or k <= 0 or m <= 0:
        return 0.0
    if k >= n or m >= n or m > n - k:
        return 1.0
    log_miss = 0.0
    for i in range(k):
        log_miss += math.log((n - m - i) / (n - i))
    return max(0.0, min(1.0, 1.0 - math.exp(log_miss)))


def detect_power_posture(sys_power_dir: Path | None = None) -> str:
    """Return 'ac' or 'battery' from `/sys/class/power_supply/` ignoring Device scopes."""
    root = sys_power_dir if sys_power_dir is not None else Path("/sys/class/power_supply")
    if not root.is_dir():
        return "ac"
    mains_online = False
    sys_battery_present = False
    sys_battery_discharging = False
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return "ac"
    for entry in entries:
        try:
            scope = (entry / "scope").read_text(encoding="utf-8", errors="ignore").strip().lower()
            if scope == "device":
                continue
        except OSError:
            pass
        try:
            ptype = (entry / "type").read_text(encoding="utf-8", errors="ignore").strip().lower()
        except OSError:
            continue
        if ptype == "mains":
            try:
                if (entry / "online").read_text(encoding="utf-8", errors="ignore").strip() == "1":
                    mains_online = True
            except OSError:
                pass
        elif ptype == "battery":
            sys_battery_present = True
            try:
                status = (entry / "status").read_text(encoding="utf-8", errors="ignore").strip().lower()
                if status == "discharging":
                    sys_battery_discharging = True
            except OSError:
                pass
    if mains_online:
        return "ac"
    if sys_battery_discharging:
        return "battery"
    if sys_battery_present:
        return "battery"
    return "ac"


# ---------------------------------------------------------------------------
# 2. Fast Block Features, Exact O(n) PELT & Haar Wavelet Anomaly Scoring
# ---------------------------------------------------------------------------
def _block_features(blk: bytes) -> tuple[float, float, float, float]:
    """Fast 4D block vector: (H1_norm, chi2_log_norm, adj_eq_rate, zero_ratio)."""
    n = len(blk)
    if n == 0:
        return (0.0, 0.0, 0.0, 1.0)
    zratio = blk.count(0) / n
    if zratio > 0.999:
        return (0.0, 1.0, 1.0, 1.0)
    sample = blk[:: max(1, n // 2048)][:2048] if n > 2048 else blk
    sn = len(sample)
    counts = Counter(sample)
    log2 = math.log2
    acc = sum(c * log2(c) for c in counts.values())
    h1_norm = (log2(sn) - (acc / sn)) / 8.0
    exp = sn / 256.0
    chi2 = (256 - len(counts)) * exp + sum(((c - exp) ** 2) / exp for c in counts.values())
    chi2_norm = min(1.0, math.log1p(chi2) / 14.0)
    a = sample[:-1:4]
    b = sample[1::4]
    m = min(len(a), len(b))
    eq = sum(1 for x, y in zip(a, b) if x == y) / max(1, m)
    return (h1_norm, chi2_norm, eq, zratio)


def pelt_multivariate(
    series: list[tuple[float, ...]],
    penalty: float = 0.08,
    min_seg: int = 1,
) -> tuple[list[int], int]:
    """Exact O(n) PELT L2 SSE change-point detector with K=0 admissible pruning."""
    n = len(series)
    if n < 2 * min_seg:
        return [], 0
    dim = len(series[0])
    ps = [[0.0] * (n + 1) for _ in range(dim)]
    ps2 = [[0.0] * (n + 1) for _ in range(dim)]
    for i, vec in enumerate(series):
        for d in range(dim):
            v = vec[d]
            ps[d][i + 1] = ps[d][i] + v
            ps2[d][i + 1] = ps2[d][i] + v * v

    def seg_cost(s: int, t: int) -> float:
        ln = t - s
        if ln <= 0:
            return 0.0
        inv = 1.0 / ln
        sse = 0.0
        for d in range(dim):
            sm = ps[d][t] - ps[d][s]
            sm2 = ps2[d][t] - ps2[d][s]
            sse += max(0.0, sm2 - sm * sm * inv)
        return sse

    f_val = [0.0] * (n + 1)
    f_val[0] = -penalty
    cp_prev = [0] * (n + 1)
    r_set = [0]
    evals = 0

    for t in range(min_seg, n + 1):
        best_cost = math.inf
        best_s = 0
        cand_costs: list[tuple[int, float]] = []
        for s in r_set:
            if t - s < min_seg:
                cand_costs.append((s, -math.inf))
                continue
            evals += 1
            c = f_val[s] + seg_cost(s, t) + penalty
            cand_costs.append((s, c))
            if c < best_cost:
                best_cost = c
                best_s = s
        f_val[t] = best_cost
        cp_prev[t] = best_s
        # Exact PELT pruning theorem (K=0 for L2 SSE)
        r_set = [s for s, c in cand_costs if c == -math.inf or c <= best_cost]
        r_set.append(t)

    cps: list[int] = []
    cur = n
    while cur > 0:
        prev = cp_prev[cur]
        if prev > 0:
            cps.append(prev)
        cur = prev
    cps.reverse()
    return cps, evals


def haar_wavelet_anomaly_scores(values: list[float], *, levels: int = 3) -> list[float]:
    """Multi-scale Haar structural entropy detail energy aligned to input blocks."""
    n = len(values)
    if n < 2:
        return [0.0] * n
    energy = [0.0] * n
    cur = list(values)
    scale = 1
    inv_sqrt2 = 1.0 / math.sqrt(2.0)
    for _lvl in range(levels):
        m = len(cur) // 2
        if m < 1:
            break
        nxt: list[float] = []
        for i in range(m):
            a = cur[2 * i]
            b = cur[2 * i + 1]
            nxt.append((a + b) * inv_sqrt2)
            det = abs(a - b) * inv_sqrt2
            start = i * 2 * scale
            end = min(n, start + 2 * scale)
            for j in range(start, end):
                energy[j] += det
        cur = nxt
        scale *= 2
    peak = max(energy) if energy else 0.0
    if peak <= 1e-9:
        return [0.0] * n
    return [round(e / peak, 4) for e in energy]


# ---------------------------------------------------------------------------
# 3. Nonparametric Sequential e-Detector Early-Exit Cascade
# ---------------------------------------------------------------------------
class EDetector:
    """Anytime-valid sequential e-detector (Shin, Ramdas & Rinaldo 2023/2024).

    Never triggers early exit on benign prefixes (where e_factor <= 1.0).
    Only exits early when verified high-confidence malicious hits drive the
    running Shiryaev-Roberts style e-process past `threshold`.
    """

    def __init__(self, *, threshold: float = 20.0) -> None:
        self.threshold = float(threshold)
        self.value = 0.0
        self.confirmed_hits = 0

    def update(self, e_factor: float, *, verified_malicious: bool = False) -> float:
        """Advance the e-detector mixture; benign steps keep value bounded."""
        ef = max(0.0, float(e_factor))
        if verified_malicious and ef > 1.0:
            self.confirmed_hits += 1
            self.value = min(1e6, (self.value + 1.0) * ef)
        else:
            # Benign/weak steps cannot push value upward toward early exit
            self.value = min(self.threshold * 0.5, max(0.0, self.value * min(1.0, ef)))
        return self.value

    def should_exit(self) -> bool:
        return self.confirmed_hits >= 1 and self.value >= self.threshold


# ---------------------------------------------------------------------------
# 4. Sparse SEEK_DATA / SEEK_HOLE Iteration & Page-Cache Eviction
# ---------------------------------------------------------------------------
def _data_extents(fd: int, file_size: int) -> tuple[list[tuple[int, int]], int, bool]:
    """Enumerate allocated data extents via SEEK_DATA/SEEK_HOLE.

    Returns (extents, sparse_hole_bytes, used_seek_data).
    """
    if file_size <= 0:
        return [], 0, False
    seek_data = getattr(os, "SEEK_DATA", None)
    seek_hole = getattr(os, "SEEK_HOLE", None)
    if seek_data is None or seek_hole is None:
        return [(0, file_size)], 0, False

    extents: list[tuple[int, int]] = []
    pos = 0
    sparse_skipped = 0
    try:
        while pos < file_size:
            try:
                data_start = os.lseek(fd, pos, seek_data)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    sparse_skipped += file_size - pos
                    break
                return [(0, file_size)], 0, False
            if data_start > pos:
                sparse_skipped += data_start - pos
            if data_start >= file_size:
                break
            try:
                data_end = os.lseek(fd, data_start, seek_hole)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    data_end = file_size
                else:
                    return [(0, file_size)], 0, False
            data_end = min(data_end, file_size)
            if data_end > data_start:
                extents.append((data_start, data_end))
                pos = data_end
            else:
                pos = data_start + 1
    except OSError:
        return [(0, file_size)], 0, False
    return extents, sparse_skipped, True


def _fadvise_evict(fd: int, offset: int, length: int, *, do_fsync: bool = False) -> bool:
    """Safely evict clean page-cache pages using os.fsync-guarded POSIX_FADV_DONTNEED."""
    if length <= 0:
        return False
    fadv_fn = getattr(os, "posix_fadvise", None)
    fadv_dontneed = getattr(os, "POSIX_FADV_DONTNEED", None)
    if fadv_fn is None or fadv_dontneed is None:
        return False
    try:
        if do_fsync:
            try:
                os.fsync(fd)
            except OSError:
                pass
        fadv_fn(fd, offset, length, fadv_dontneed)
        return True
    except OSError:
        return False


def _open_regular_nofollow_stream(path: Path) -> int:
    """Open `path` component-by-component without following symlinks and verify S_ISREG."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_path = getattr(os, "O_PATH", os.O_RDONLY)
    parts = path.parts
    if not parts:
        raise ValueError("empty path")
    start_idx = 1 if path.is_absolute() else 0
    dfd = os.open("/" if path.is_absolute() else ".", o_dir | o_cloexec)
    try:
        for comp in parts[start_idx:-1]:
            if comp in ("", "."):
                continue
            nxt = os.open(comp, o_path | o_nofollow | o_dir | o_cloexec, dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
        leaf = parts[-1]
        if leaf in ("", ".", ".."):
            raise ValueError("not a regular file")
        fd = os.open(leaf, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _find_anchor_offsets(buf: bytes, base_offset: int) -> list[tuple[int, bytes, float]]:
    """Return `(offset, anchor, priority)` for STREAM_ANCHORS matching inside buf."""
    hits: list[tuple[int, bytes, float]] = []
    for tok in STREAM_ANCHORS:
        pos = buf.find(tok)
        if pos != -1:
            hits.append((max(0, base_offset + pos), tok, _ANCHOR_PRIORITY.get(tok, 3.0)))
    hits.sort(key=lambda item: (item[2], item[0]))
    return hits


def _select_pelt_anomalies(
    series: list[tuple[float, float, float, float]],
    cps: list[int],
    block_offsets: list[int],
    block_size: int,
) -> list[tuple[int, int, str, float]]:
    """Return anomalous byte ranges (start, end, trigger, distance) from PELT."""
    n = len(series)
    if n < 3:
        return []
    dim = len(series[0])
    medians = [statistics.median(v[d] for v in series) for d in range(dim)]
    bounds = [0] + cps + [n]
    out: list[tuple[int, int, str, float]] = []
    for a, b in zip(bounds[:-1], bounds[1:]):
        ln = b - a
        if ln <= 0 or ln > max(8, int(n * 0.25)):
            continue
        mean_v = [sum(series[i][d] for i in range(a, b)) / ln for d in range(dim)]
        dist = math.sqrt(sum((mean_v[d] - medians[d]) ** 2 for d in range(dim)))
        if dist >= 0.14:
            s_byte = block_offsets[a]
            e_byte = block_offsets[b - 1] + block_size
            out.append((s_byte, e_byte, "pelt_stat_shift", dist))
    return out


# ---------------------------------------------------------------------------
# 5. Carved-Segment Deep Inspection Helper
# ---------------------------------------------------------------------------
def _inspect_carved_region(
    fd: int,
    file_size: int,
    name: str,
    start_byte: int,
    end_byte: int,
    anchor_offset: int | None,
    block_size: int,
) -> dict[str, Any]:
    """Run info-theory, XOR, ML auditors & lazy hearthprobe on a carved region."""
    pad = min(block_size, 65536)
    s_off = max(0, start_byte - pad)
    e_off = min(file_size, end_byte + pad)
    take = min(e_off - s_off, MAX_CARVE_BYTES)
    carved = os.pread(fd, take, s_off)

    # Prefer exact anchor slice for magic-sensitive ML/ELF parsers, backing up
    # up to 8 bytes if a pickle protocol header precedes a string/global anchor.
    sub_off = 0
    if anchor_offset is not None and s_off <= anchor_offset < s_off + len(carved):
        sub_off = anchor_offset - s_off
        if sub_off >= 2:
            back_start = max(0, sub_off - 8)
            for p_off in range(sub_off - 2, back_start - 1, -1):
                if carved[p_off: p_off + 2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
                    sub_off = p_off
                    break
    focused = carved[sub_off:] if sub_off > 0 else carved

    findings: list[str] = []
    score = 0.0
    detected = False
    tier = "T0"

    info_res = _deep_rules.analyze_block_info_theory(focused[:65536])
    if info_res["detected"]:
        detected = True
        score = max(score, 6.5)
        findings.extend(info_res["findings"])

    # Targeted ML auditors when header magic appears at anchor or buffer start
    for candidate in (focused, carved):
        if candidate.startswith((b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")):
            pkl_res = _deep_rules.audit_pickle_bytes(candidate[:262144])
            if pkl_res["threat"]:
                detected = True
                score = max(score, pkl_res["risk_score"])
                findings.extend(pkl_res["findings"])
                break
        if candidate.startswith(b"GGUF"):
            gg_res = _deep_rules.audit_gguf_bytes(candidate[:1048576])
            if gg_res["threat"]:
                detected = True
                score = max(score, 8.5)
                findings.extend(gg_res["findings"])
                break
        if candidate.startswith(b"PK\x03\x04"):
            pt_res = _deep_rules.audit_pytorch_zip(candidate)
            if pt_res["threat"]:
                detected = True
                score = max(score, 8.5)
                findings.extend(pt_res["findings"])
                break

    # Lazy import prevents any module-level cycle with hearthprobe
    try:
        import hearthprobe  # noqa: PLC0415

        hp_buf = focused if len(focused) >= 16 else carved
        hp_res = hearthprobe.scan_bytes(f"{name}@0x{s_off + sub_off:x}", hp_buf)
        if hp_res.get("detected"):
            detected = True
            score = max(score, float(hp_res.get("score", 0.0)))
            tier = str(hp_res.get("tier", "T2"))
            for sig in hp_res.get("signals", [])[:8]:
                code = sig.get("code", "")
                if code:
                    findings.append(code)
        # Also scan full carved window if anchor slice started past a prefix
        if not detected and sub_off > 0:
            hp_full = hearthprobe.scan_bytes(f"{name}@0x{s_off:x}", carved)
            if hp_full.get("detected"):
                detected = True
                score = max(score, float(hp_full.get("score", 0.0)))
                tier = str(hp_full.get("tier", "T2"))
                for sig in hp_full.get("signals", [])[:8]:
                    code = sig.get("code", "")
                    if code:
                        findings.append(code)
    except Exception:
        pass

    # Cycle-free lazy invocation of HearthShell specialists & semantic LOTL over a bounded
    # backward-expanded carved window so mid-script anchors retain imports/socket setup.
    # Require ELF magic or real text structure (printable + whitespace) so random/repeated-byte
    # binary oscillations never trigger heavy AST/PDG parsers.
    is_elf = carved[:4] == b"\x7fELF" or focused[:4] == b"\x7fELF"
    spec_slice = carved
    if len(spec_slice) > 262144:
        c_mid = max(0, min(len(spec_slice) - 262144, sub_off - 65536))
        spec_slice = spec_slice[c_mid: c_mid + 262144]
    is_text_like = any(
        len(s) >= 16
        and (b" " in s or b"\n" in s or b"\t" in s)
        and sum(1 for b in s if 32 <= b <= 126 or b in (9, 10, 13)) * 5 >= len(s) * 3
        for s in (focused[:2048], spec_slice[:2048], spec_slice[-2048:])
    )
    if score < 6.0 and spec_slice and (is_elf or is_text_like):
        try:
            import hearthprobe_deep  # noqa: PLC0415

            spec_nature = "elf_bin" if is_elf else "script"
            sr = hearthprobe_deep.run_hearthshell_specialists(spec_slice, name, spec_nature)
            if sr.get("threat"):
                detected = True
                score = max(score, float(sr.get("severity", 0.0)))
                findings.extend(str(f) for f in (sr.get("findings") or [])[:12])
        except Exception:
            pass

    if detected and tier == "T0":
        tier = "T4" if score >= 8.0 else ("T3" if score >= 6.0 else "T2")

    return {
        "start_byte": anchor_offset if anchor_offset is not None else start_byte,
        "end_byte": end_byte,
        "detected": detected,
        "tier": tier,
        "score": round(score, 2),
        "findings": sorted(set(findings)),
        "is_opaque": bool(info_res.get("is_opaque", False)),
    }


def _merge_regions(
    regions: list[tuple[int, int, str, float, int | None]],
    gap: int,
) -> list[tuple[int, int, str, float, int | None]]:
    """Merge nearby regions while preserving the highest-priority (lowest-rank) anchor."""
    if not regions:
        return []
    merged: list[tuple[int, int, str, float, int | None]] = []
    for s, e, src, prio, anch in sorted(regions, key=lambda r: r[0]):
        if merged and s <= merged[-1][1] + gap:
            ps, pe, psrc, pprio, panch = merged[-1]
            if prio < pprio:
                best_src, best_prio, best_anch = src, prio, (anch if anch is not None else panch)
            else:
                best_src, best_prio, best_anch = psrc, pprio, (panch if panch is not None else anch)
            merged[-1] = (ps, max(pe, e), best_src, best_prio, best_anch)
        else:
            merged.append((s, e, src, prio, anch))
    return merged


def _prioritize_regions(
    merged: list[tuple[int, int, str, float, int | None]],
    max_regions: int,
) -> list[tuple[int, int, str, float, int | None]]:
    """Order candidate regions by severity rank, distinct anchor diversity & capped decoy repeats."""
    if not merged:
        return []
    seen_kinds: set[str] = set()
    first_of_kind: list[tuple[int, int, str, float, int | None]] = []
    repeats: list[tuple[int, int, str, float, int | None]] = []
    for item in sorted(merged, key=lambda r: (r[3], r[0])):
        src = item[2]
        if src not in seen_kinds:
            seen_kinds.add(src)
            first_of_kind.append(item)
        else:
            repeats.append(item)
    chosen: list[tuple[int, int, str, float, int | None]] = list(first_of_kind[:max_regions])
    low_counts: dict[str, int] = {}
    for item in repeats:
        if len(chosen) >= max_regions:
            break
        src, prio = item[2], item[3]
        if prio >= 3.0:
            cnt = low_counts.get(src, 0)
            if cnt >= _MAX_LOW_PRIO_REPEATS:
                continue
            low_counts[src] = cnt + 1
        chosen.append(item)
    return chosen


# ---------------------------------------------------------------------------
# 6. Public Streaming Entry Point
# ---------------------------------------------------------------------------
def _scan_extents(
    fd: int,
    file_size: int,
    extents: list[tuple[int, int]],
    block_size: int,
    budget_ms: float | None,
    t0: float,
    e_det: EDetector,
    name: str,
    is_battery: bool,
) -> dict[str, Any]:
    """Stream allocated extents with overlap anchor matching & page-cache eviction."""
    series: list[tuple[float, float, float, float]] = []
    block_offsets: list[int] = []
    anchor_regions: list[tuple[int, int, str, float, int | None]] = []
    bytes_scanned = 0
    budget_capped = False
    early_exit = False
    verified_hits: list[dict[str, Any]] = []
    fadv_start = 0
    fadv_acc = 0

    for ext_start, ext_end in extents:
        pos = ext_start
        tail_ov = b""
        while pos < ext_end:
            if budget_ms is not None and ((time.perf_counter() - t0) * 1000.0) >= budget_ms:
                budget_capped = True
                break
            take = min(block_size, ext_end - pos)
            blk = os.pread(fd, take, pos)
            if not blk:
                break
            bytes_scanned += len(blk)
            block_offsets.append(pos)
            series.append(_block_features(blk))

            buf = tail_ov + blk if tail_ov else blk
            base_off = pos - len(tail_ov)
            ahits = _find_anchor_offsets(buf, base_off)
            if ahits:
                # Pick highest-priority anchor in this block so decoys never mask real threats.
                first_off, first_tok, first_prio = ahits[0]
                tok_tag = f"anchor:{first_tok.decode('latin-1', errors='replace').strip()}"
                anchor_regions.append((first_off, pos + len(blk), tok_tag, first_prio, first_off))
                if is_battery and len(verified_hits) < MAX_CARVE_REGIONS:
                    seg_res = _inspect_carved_region(fd, file_size, name, first_off, pos + len(blk), first_off, block_size)
                    if seg_res["detected"] and seg_res["score"] >= 6.0:
                        verified_hits.append(seg_res)
                        e_det.update(math.exp(min(3.5, seg_res["score"] * 0.6)), verified_malicious=True)
                        if e_det.should_exit():
                            early_exit = True
                            break
                    else:
                        e_det.update(0.85, verified_malicious=False)
            elif is_battery:
                e_det.update(0.95, verified_malicious=False)

            tail_ov = blk[-ANCHOR_OVERLAP_BYTES:]
            pos += len(blk)
            fadv_acc += len(blk)
            if fadv_acc >= FADV_WINDOW_BYTES:
                _fadvise_evict(fd, fadv_start, pos - fadv_start, do_fsync=False)
                fadv_start = pos
                fadv_acc = 0
        if budget_capped or early_exit:
            break
    if fadv_acc > 0:
        _fadvise_evict(fd, fadv_start, min(file_size, fadv_start + fadv_acc) - fadv_start, do_fsync=False)

    return {
        "series": series,
        "block_offsets": block_offsets,
        "anchor_regions": anchor_regions,
        "bytes_scanned": bytes_scanned,
        "budget_capped": budget_capped,
        "early_exit": early_exit,
        "verified_hits": verified_hits,
    }


def _maybe_start_tracemalloc(enable: bool) -> bool:
    if enable and not tracemalloc.is_tracing():
        tracemalloc.start()
        return True
    return False


def stream_deep_scan(
    path: str | Path,
    *,
    budget_ms: float | None = None,
    power: str = "auto",
    block_size: int = 65536,
    fd: int | None = None,
    enable_tracemalloc: bool = False,
) -> dict[str, Any]:
    """Stream arbitrary-size file with sparse skipping, PELT, Haar & e-detector."""
    p = Path(path)
    blk_sz = max(4096, int(block_size))
    posture = detect_power_posture() if power == "auto" else ("battery" if power == "battery" else "ac")
    is_battery = posture == "battery"

    tracemalloc_started = _maybe_start_tracemalloc(bool(enable_tracemalloc))
    t0 = time.perf_counter()
    limits: list[str] = []
    e_det = EDetector(threshold=20.0)
    owns_fd = fd is None

    try:
        if fd is None:
            fd = _open_regular_nofollow_stream(p)
        elif not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
    except (OSError, ValueError) as exc:
        if tracemalloc_started:
            tracemalloc.stop()
        err_tag = "file:not_regular" if (isinstance(exc, ValueError) or getattr(exc, "errno", None) in (errno.ELOOP, errno.ENXIO, errno.EISDIR, errno.ENOTDIR)) else f"file:read_error:{getattr(exc, 'errno', 0)}"
        return {
            "detected": False, "tier": "T0", "score": 0.0, "risk_score_100": 0.0,
            "coverage_ratio": 0.0, "coverage_pct": 0.0, "sparse_bytes_skipped": 0,
            "bytes_scanned": 0, "file_size": 0, "localized_offsets": [], "segments": [],
            "peak_py_heap_mib": 0.0, "early_exit": False, "e_detector_value": 0.0,
            "p_hit_1mib": 0.0, "p_hit_16mib": 0.0, "p_hit_64mib": 0.0,
            "power_posture": posture, "limits": [err_tag], "findings": [], "is_opaque": True,
        }
    try:
        file_size = os.fstat(fd).st_size
        # Flush any dirty pages once before scanning so Linux permits page-cache eviction
        try:
            os.fsync(fd)
        except OSError:
            pass
        extents, sparse_skipped, _used_seek = _data_extents(fd, file_size)
        if sparse_skipped > 0:
            limits.append("stream:sparse_holes_verified_zero")

        scan_state = _scan_extents(
            fd, file_size, extents, blk_sz, budget_ms, t0, e_det, p.name, is_battery
        )
        if scan_state["budget_capped"]:
            limits.append("stream:budget_capped")
        if scan_state["early_exit"]:
            limits.append("stream:e_detector_early_exit")

        series = scan_state["series"]
        block_offsets = scan_state["block_offsets"]
        regions = list(scan_state["anchor_regions"])

        # Exact O(n) PELT + Haar wavelet entropy energy over streamed feature series
        cps, _evals = pelt_multivariate(series, penalty=0.08, min_seg=1)
        regions.extend((s, e, src, 4.0, None) for s, e, src, _dist in _select_pelt_anomalies(series, cps, block_offsets, blk_sz))
        h1_vals = [v[0] for v in series]
        haar_scores = haar_wavelet_anomaly_scores(h1_vals)
        if haar_scores and max(haar_scores) >= 0.85 and len(series) >= 4:
            # Flag isolated high-energy wavelet transitions when majority is flat
            med_h = statistics.median(haar_scores)
            if med_h < 0.25:
                for idx, hs in enumerate(haar_scores):
                    if hs >= 0.85:
                        bo = block_offsets[idx]
                        regions.append((bo, bo + blk_sz, "haar_entropy_spike", 4.0, None))

        merged = _merge_regions(regions, gap=blk_sz)
        prioritized = _prioritize_regions(merged, MAX_CARVE_REGIONS)
        segments: list[dict[str, Any]] = list(scan_state["verified_hits"])
        for s_byte, e_byte, _src, _prio, anch in prioritized:
            if len(segments) >= MAX_CARVE_REGIONS:
                break
            if any(abs(seg["start_byte"] - (anch if anch is not None else s_byte)) <= blk_sz for seg in segments):
                continue
            segments.append(_inspect_carved_region(fd, file_size, p.name, s_byte, e_byte, anch, blk_sz))

        # Evict trailing clean page-cache pages
        _fadvise_evict(fd, 0, file_size, do_fsync=False)
    finally:
        if owns_fd:
            os.close(fd)

    _, peak_bytes = tracemalloc.get_traced_memory()
    if tracemalloc_started:
        tracemalloc.stop()

    bytes_scanned = int(scan_state["bytes_scanned"])
    covered = bytes_scanned + sparse_skipped
    coverage_ratio = 1.0 if file_size <= 0 else min(1.0, covered / file_size)
    if scan_state["early_exit"]:
        coverage_ratio = max(coverage_ratio, min(1.0, covered / max(1, file_size)))

    threat_segs = [seg for seg in segments if seg["detected"]]
    detected = bool(threat_segs)
    max_score = max((seg["score"] for seg in threat_segs), default=0.0)
    tier = "T0"
    if threat_segs:
        rank = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}
        tier = max((seg["tier"] for seg in threat_segs), key=lambda t: rank.get(t, 0))

    localized_offsets = sorted(set(seg["start_byte"] for seg in threat_segs))
    if not localized_offsets and segments:
        localized_offsets = sorted(set(seg["start_byte"] for seg in segments))

    findings = sorted({f for seg in threat_segs for f in seg["findings"]})
    risk_score_100 = round(100.0 * max_score / (max_score + 2.0), 2) if detected else 0.0

    # Hypergeometric miss/hit bounds for unread portion using 64 KiB block granularity
    total_blks_64k = max(1, (file_size + 65535) // 65536)
    sampled_blks_64k = max(0, (covered + 65535) // 65536)
    p_hit_1mib = round(hypergeometric_hit_prob(total_blks_64k, sampled_blks_64k, 16), 4)
    p_hit_16mib = round(hypergeometric_hit_prob(total_blks_64k, sampled_blks_64k, 256), 4)
    p_hit_64mib = round(hypergeometric_hit_prob(total_blks_64k, sampled_blks_64k, 1024), 4)

    return {
        "detected": detected,
        "tier": tier,
        "score": round(max_score, 2),
        "risk_score_100": risk_score_100,
        "coverage_ratio": round(coverage_ratio, 4),
        "coverage_pct": round(coverage_ratio * 100.0, 2),
        "sparse_bytes_skipped": sparse_skipped,
        "bytes_scanned": bytes_scanned,
        "file_size": file_size,
        "localized_offsets": localized_offsets,
        "segments": segments,
        "peak_py_heap_mib": round(peak_bytes / (1024 * 1024), 3),
        "early_exit": bool(scan_state["early_exit"]),
        "e_detector_value": round(e_det.value, 4),
        "p_hit_1mib": p_hit_1mib,
        "p_hit_16mib": p_hit_16mib,
        "p_hit_64mib": p_hit_64mib,
        "power_posture": posture,
        "limits": limits,
        "findings": findings,
    }

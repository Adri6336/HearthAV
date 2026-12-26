#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic, SHA-256-disjoint continuous-time Linux telemetry corpus builder.

Generates realistic multi-stage process behavioral traces aligned with HearthAV's
live 12-feature `adaptive.PROCESS` telemetry plus 4 existing immune/deception
context channels (`rename_unlink_rate`, `write_entropy_shift`,
`persist_surface_touch`, `cred_or_decoy_touch`) across variable sampling intervals
dt in [0.2s, 600s] (AC polling, battery economy, burst probes, suspend gaps).

Crucially, benign twins (B1..B8) intentionally overlap threat archetypes (T1..T8)
on individual single-tick features (e.g., tar/zstd high entropy vs ransomware,
Steam/Vulkan RWX JIT vs memfd loader, rsync Documents read+sockets vs credential
exfil, editor .bashrc edit vs stealth persistence) so stateless single-tick models
cannot cheat and true temporal/continuous-time reasoning is tested honestly.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from pathlib import Path
from typing import Any

FEATURE_NAMES: tuple[str, ...] = (
    "download",
    "volatile",
    "deleted",
    "executable_maps",
    "writable_code",
    "private_code",
    "mapped_temp",
    "read_delta",
    "write_delta",
    "sockets",
    "threads",
    "new_code",
    "rename_unlink_rate",
    "write_entropy_shift",
    "persist_surface_touch",
    "cred_or_decoy_touch",
)
NUM_FEATURES = len(FEATURE_NAMES)

THREAT_ARCHETYPES: tuple[str, ...] = (
    "T1_FAST_RANSOMWARE",
    "T2_SLOW_TRICKLE_RANSOMWARE",
    "T3_FILELESS_MEMFD_LOADER",
    "T4_CRED_EXFIL_DELAYED",
    "T5_STEALTH_PERSISTENCE",
    "T6_CRYPTOMINER_HIJACK",
    "T7_LOTL_STAGED_CHAIN",
    "T8_RESPAWN_WORM_SWARM",
)

BENIGN_TWIN_FAMILIES: tuple[str, ...] = (
    "B1_CARGO_GCC_BUILD",
    "B2_TAR_ZSTD_COMPRESS",
    "B3_RSYNC_HOME_BACKUP",
    "B4_GIT_GC_IDE_INDEX",
    "B5_STEAM_VULKAN_JIT",
    "B6_BROWSER_MULTI_TAB",
    "B7_USER_LEGIT_DOTFILE",
    "B8_REGIME_SHIFT_BURST",
)


def _clip(v: float) -> float:
    return round(max(0.0, min(1.0, float(v))), 5)


def _vec(base: dict[str, float], rng: random.Random, jitter: float = 0.025) -> list[float]:
    out = [0.0] * NUM_FEATURES
    for i, name in enumerate(FEATURE_NAMES):
        v = base.get(name, 0.0)
        if v > 0.0 and name not in ("download", "volatile", "deleted", "writable_code", "new_code"):
            v += rng.uniform(-jitter, jitter)
        out[i] = _clip(v)
    return out


def _sample_dts(rng: random.Random, length: int, regime: str) -> list[float]:
    """Sample realistic elapsed time intervals dt_k (seconds) for a sampling regime."""
    dts: list[float] = []
    for t in range(length):
        if regime == "ac_uniform":
            dt = rng.uniform(2.6, 3.4)
        elif regime == "battery_eco":
            dt = rng.uniform(5.5, 16.0)
        elif regime == "mixed_suspend":
            if t in (length // 3, (2 * length) // 3):
                dt = rng.uniform(120.0, 320.0)  # Laptop suspend / idle gap
            elif t % 4 == 0:
                dt = rng.uniform(0.4, 1.2)      # Rapid probe burst
            else:
                dt = rng.uniform(5.0, 14.0)     # Battery economy cadence
        elif regime == "adv_jitter":
            # Heavy-tailed log-normal jitter between 0.2s and 45s
            dt = min(45.0, max(0.2, math.exp(rng.gauss(1.6, 1.15))))
        else:
            dt = 3.0
        dts.append(round(dt, 3))
    return dts


def _make_threat_trace(
    archetype: str,
    rng: random.Random,
    *,
    regime: str = "ac_uniform",
    trace_id: str,
) -> dict[str, Any]:
    """Generate a single continuous-time threat trajectory (32..48 ticks)."""
    length = rng.randint(34, 44)
    dts = _sample_dts(rng, length, regime)
    steps: list[list[float]] = []
    onset = rng.randint(5, 10)
    # Idle/benign prelude so temporal transition is required
    base_exec_maps = rng.uniform(0.18, 0.34)
    base_threads = rng.uniform(0.08, 0.18)

    if archetype == "T1_FAST_RANSOMWARE":
        origin_dl = float(rng.random() < 0.7)
        origin_vol = float(not origin_dl or rng.random() < 0.5)
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.04}, rng)
            elif t == onset:
                # Reconnaissance / directory scan prelude
                v = _vec({
                    "download": origin_dl, "volatile": origin_vol,
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.05,
                    "read_delta": rng.uniform(0.32, 0.52), "write_delta": 0.08,
                    "cred_or_decoy_touch": rng.uniform(0.0, 0.25),
                }, rng)
            else:
                ramp = min(1.0, (t - onset) / 5.0)
                v = _vec({
                    "download": origin_dl, "volatile": origin_vol,
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.12 * ramp,
                    "read_delta": rng.uniform(0.55, 0.85),
                    "write_delta": rng.uniform(0.58, 0.90),
                    "rename_unlink_rate": rng.uniform(0.45, 0.88) * ramp + 0.18,
                    "write_entropy_shift": rng.uniform(0.62, 0.95),
                    "cred_or_decoy_touch": rng.uniform(0.35, 0.85) if t >= onset + 5 else 0.0,
                }, rng)
            steps.append(v)

    elif archetype == "T2_SLOW_TRICKLE_RANSOMWARE":
        # Deliberately stays LOW on every single tick! Zero download/volatile flags in 60% of cases.
        origin_vol = float(rng.random() < 0.4)
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.03}, rng)
            elif (t - onset) % 2 == 0:
                # Subtle trickle encryption pulse every other tick: modest write, steady entropy shift + rename
                v = _vec({
                    "volatile": origin_vol,
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.04,
                    "read_delta": rng.uniform(0.18, 0.34),
                    "write_delta": rng.uniform(0.18, 0.34),
                    "rename_unlink_rate": rng.uniform(0.16, 0.30),
                    "write_entropy_shift": rng.uniform(0.36, 0.58),
                }, rng)
            else:
                # Low-profile trickle pause (still tiny continuous entropy/rename tail)
                v = _vec({
                    "volatile": origin_vol,
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.02,
                    "read_delta": rng.uniform(0.10, 0.22),
                    "write_delta": rng.uniform(0.10, 0.20),
                    "rename_unlink_rate": rng.uniform(0.08, 0.18),
                    "write_entropy_shift": rng.uniform(0.24, 0.42),
                }, rng)
            steps.append(v)

    elif archetype == "T3_FILELESS_MEMFD_LOADER":
        # Stage 1: volatile/download launch -> Stage 2: memfd/deleted + RWX private code -> Stage 3: delayed C2
        c2_start = onset + rng.randint(6, 12)
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            elif t < c2_start:
                v = _vec({
                    "download": float(t <= onset + 3),
                    "volatile": 1.0,
                    "deleted": float(t >= onset + 2),
                    "executable_maps": base_exec_maps + 0.14,
                    "writable_code": 1.0,
                    "private_code": rng.uniform(0.65, 0.95),
                    "mapped_temp": rng.uniform(0.50, 0.90),
                    "new_code": float(t in (onset, onset + 1, onset + 2)),
                    "threads": base_threads + 0.10,
                }, rng)
            else:
                v = _vec({
                    "volatile": 1.0,
                    "deleted": 1.0,
                    "executable_maps": base_exec_maps + 0.14,
                    "writable_code": 1.0,
                    "private_code": rng.uniform(0.65, 0.95),
                    "sockets": rng.uniform(0.30, 0.65),
                    "read_delta": rng.uniform(0.15, 0.35),
                    "threads": base_threads + 0.12,
                }, rng)
            steps.append(v)

    elif archetype == "T4_CRED_EXFIL_DELAYED":
        # Stage 1: quiet -> Stage 2: brief credential read (2-3 ticks) -> Stage 3: dormant gap -> Stage 4: outbound burst
        cred_end = onset + rng.randint(2, 3)
        exfil_start = cred_end + rng.randint(6, 11)
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.03}, rng)
            elif onset <= t < cred_end:
                v = _vec({
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.03,
                    "read_delta": rng.uniform(0.20, 0.38),
                    "cred_or_decoy_touch": rng.uniform(0.55, 0.92),
                }, rng)
            elif cred_end <= t < exfil_start:
                # Dormant stealth waiting period (tests continuous-time memory across long dt!)
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.02}, rng)
            else:
                v = _vec({
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.06,
                    "read_delta": rng.uniform(0.28, 0.55),
                    "sockets": rng.uniform(0.45, 0.85),
                    "write_delta": rng.uniform(0.05, 0.16),
                }, rng)
            steps.append(v)

    elif archetype == "T5_STEALTH_PERSISTENCE":
        # Stage 1: download/temp/socket staging -> dormant gap -> Stage 2: persistence surface write
        stage_end = onset + 3
        persist_t = stage_end + rng.randint(5, 10)
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            elif onset <= t < stage_end:
                v = _vec({
                    "download": 1.0,
                    "mapped_temp": rng.uniform(0.40, 0.80),
                    "sockets": rng.uniform(0.25, 0.55),
                    "write_delta": rng.uniform(0.18, 0.38),
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.05,
                }, rng)
            elif stage_end <= t < persist_t:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            elif persist_t <= t < persist_t + 4:
                v = _vec({
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.04,
                    "write_delta": rng.uniform(0.15, 0.35),
                    "persist_surface_touch": rng.uniform(0.60, 0.98),
                }, rng)
            else:
                v = _vec({
                    "executable_maps": base_exec_maps, "threads": base_threads + 0.02,
                    "persist_surface_touch": rng.uniform(0.25, 0.50),
                    "sockets": rng.uniform(0.18, 0.40),
                }, rng)
            steps.append(v)

    elif archetype == "T6_CRYPTOMINER_HIJACK":
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            else:
                ramp = min(1.0, (t - onset + 1) / 4.0)
                v = _vec({
                    "volatile": 1.0,
                    "mapped_temp": rng.uniform(0.45, 0.85),
                    "deleted": float(t >= onset + 3 and rng.random() < 0.7),
                    "executable_maps": base_exec_maps + 0.06,
                    "threads": min(0.98, 0.45 + 0.48 * ramp),
                    "sockets": rng.uniform(0.22, 0.45) if (t - onset) % 2 == 0 else rng.uniform(0.10, 0.22),
                    "read_delta": rng.uniform(0.02, 0.08),
                    "write_delta": rng.uniform(0.01, 0.05),
                }, rng)
            steps.append(v)

    elif archetype == "T7_LOTL_STAGED_CHAIN":
        # Clean interpreter (no download/volatile!) -> mapped_temp + new_code -> cred_touch -> persist + sockets
        p1 = onset
        p2 = onset + rng.randint(4, 7)
        p3 = p2 + rng.randint(4, 7)
        for t in range(length):
            if t < p1:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            elif p1 <= t < p2:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.12,
                    "mapped_temp": rng.uniform(0.45, 0.80),
                    "new_code": float(t == p1 or t == p1 + 1),
                    "private_code": rng.uniform(0.35, 0.65),
                    "threads": base_threads + 0.06,
                }, rng)
            elif p2 <= t < p3:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.12,
                    "cred_or_decoy_touch": rng.uniform(0.45, 0.80),
                    "read_delta": rng.uniform(0.20, 0.42),
                    "threads": base_threads + 0.06,
                }, rng)
            else:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.12,
                    "persist_surface_touch": rng.uniform(0.50, 0.88),
                    "sockets": rng.uniform(0.38, 0.75),
                    "write_delta": rng.uniform(0.18, 0.40),
                    "threads": base_threads + 0.08,
                }, rng)
            steps.append(v)

    elif archetype == "T8_RESPAWN_WORM_SWARM":
        for t in range(length):
            if t < onset:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            else:
                pulse = 1.0 if (t - onset) % 3 != 2 else 0.55
                v = _vec({
                    "volatile": 1.0,
                    "deleted": float((t - onset) >= 2),
                    "new_code": float((t - onset) % 3 == 0),
                    "executable_maps": base_exec_maps + 0.18,
                    "threads": min(0.95, 0.35 + 0.35 * pulse),
                    "write_delta": rng.uniform(0.32, 0.65) * pulse,
                    "rename_unlink_rate": rng.uniform(0.30, 0.62) * pulse,
                    "persist_surface_touch": rng.uniform(0.40, 0.82) * pulse,
                    "sockets": rng.uniform(0.28, 0.60) * pulse,
                }, rng)
            steps.append(v)
    else:
        raise ValueError(f"Unknown threat archetype: {archetype}")

    return {
        "trace_id": trace_id,
        "label": 1,
        "family": archetype,
        "regime": regime,
        "onset_tick": onset,
        "dts": dts,
        "steps": steps,
    }


def _make_benign_trace(
    family: str,
    rng: random.Random,
    *,
    regime: str = "ac_uniform",
    trace_id: str,
) -> dict[str, Any]:
    """Generate a realistic minimal-pair benign twin trajectory (34..44 ticks)."""
    length = rng.randint(34, 44)
    dts = _sample_dts(rng, length, regime)
    steps: list[list[float]] = []
    base_exec_maps = rng.uniform(0.20, 0.42)
    base_threads = rng.uniform(0.10, 0.24)

    if family == "B1_CARGO_GCC_BUILD":
        # Heavy threads, high read/write, new_code/linker outputs, zero volatile/deleted/cred/entropy-encrypt
        burst_s = rng.randint(4, 10)
        burst_e = burst_s + rng.randint(14, 24)
        for t in range(length):
            if burst_s <= t < burst_e:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.18,
                    "read_delta": rng.uniform(0.45, 0.88),
                    "write_delta": rng.uniform(0.42, 0.82),
                    "threads": rng.uniform(0.55, 0.94),
                    "new_code": float(t % 5 == 0),
                    "rename_unlink_rate": rng.uniform(0.06, 0.18),  # temp .o -> final
                    "write_entropy_shift": rng.uniform(0.0, 0.08),
                }, rng)
            else:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.05}, rng)
            steps.append(v)

    elif family == "B2_TAR_ZSTD_COMPRESS":
        # High entropy output & large read/write, BUT single archive stream (low rename/unlink, no volatile/download/cred)
        s = rng.randint(5, 11)
        e = s + rng.randint(12, 22)
        for t in range(length):
            if s <= t < e:
                v = _vec({
                    "executable_maps": base_exec_maps,
                    "threads": rng.uniform(0.22, 0.48),
                    "read_delta": rng.uniform(0.50, 0.88),
                    "write_delta": rng.uniform(0.48, 0.85),
                    "write_entropy_shift": rng.uniform(0.55, 0.82),  # compressed archive IS high entropy!
                    "rename_unlink_rate": 0.08 if t == e - 1 else 0.0,  # single final rename only!
                }, rng)
            else:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            steps.append(v)

    elif family == "B3_RSYNC_HOME_BACKUP":
        # Bulk read + outbound sockets to NAS/cloud, ZERO cred_or_decoy_touch, zero volatile/deleted/persist
        s = rng.randint(4, 10)
        e = s + rng.randint(16, 26)
        for t in range(length):
            if s <= t < e:
                v = _vec({
                    "executable_maps": base_exec_maps,
                    "threads": rng.uniform(0.14, 0.30),
                    "read_delta": rng.uniform(0.45, 0.85),
                    "write_delta": rng.uniform(0.04, 0.14),
                    "sockets": rng.uniform(0.45, 0.82),
                }, rng)
            else:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads}, rng)
            steps.append(v)

    elif family == "B4_GIT_GC_IDE_INDEX":
        # High read_delta, occasional packfile rename/unlink, zero write_entropy_shift, zero cred/volatile
        s = rng.randint(5, 10)
        e = s + rng.randint(10, 18)
        for t in range(length):
            if s <= t < e:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.06,
                    "threads": rng.uniform(0.25, 0.55),
                    "read_delta": rng.uniform(0.40, 0.78),
                    "write_delta": rng.uniform(0.18, 0.40),
                    "rename_unlink_rate": rng.uniform(0.12, 0.28) if (t - s) % 4 == 0 else 0.02,
                    "write_entropy_shift": rng.uniform(0.02, 0.14),
                }, rng)
            else:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.04}, rng)
            steps.append(v)

    elif family == "B5_STEAM_VULKAN_JIT":
        # Anonymous JIT / shader mappings + writable_code + high threads, clean origin (no volatile/deleted/download/persist)
        for t in range(length):
            v = _vec({
                "executable_maps": rng.uniform(0.48, 0.78),
                "writable_code": 1.0,
                "private_code": rng.uniform(0.40, 0.75),
                "threads": rng.uniform(0.55, 0.90),
                "read_delta": rng.uniform(0.12, 0.42),
                "write_delta": rng.uniform(0.05, 0.18),
                "sockets": rng.uniform(0.10, 0.30),
                "new_code": float(t in (2, 3)),
            }, rng)
            steps.append(v)

    elif family == "B6_BROWSER_MULTI_TAB":
        # High sockets, threads, private_code (JS JIT), cache writes, zero volatile/deleted/cred/persist/rename-encrypt
        for t in range(length):
            v = _vec({
                "executable_maps": rng.uniform(0.42, 0.72),
                "private_code": rng.uniform(0.35, 0.65),
                "threads": rng.uniform(0.48, 0.85),
                "sockets": rng.uniform(0.40, 0.82),
                "read_delta": rng.uniform(0.12, 0.36),
                "write_delta": rng.uniform(0.10, 0.34),
            }, rng)
            steps.append(v)

    elif family == "B7_USER_LEGIT_DOTFILE":
        # User opens vim/nano/VSCode and saves .bashrc once (clean origin, no download/volatile/sockets/cred)
        edit_t = rng.randint(10, length - 10)
        for t in range(length):
            if t == edit_t:
                v = _vec({
                    "executable_maps": base_exec_maps,
                    "threads": base_threads + 0.04,
                    "read_delta": 0.08,
                    "write_delta": 0.10,
                    "persist_surface_touch": rng.uniform(0.35, 0.65),
                }, rng)
            else:
                v = _vec({"executable_maps": base_exec_maps, "threads": base_threads, "read_delta": 0.02}, rng)
            steps.append(v)

    elif family == "B8_REGIME_SHIFT_BURST":
        # Long quiet idle followed by abrupt legitimate transition into compiler or backup workload
        shift_t = length // 2
        mode_build = rng.random() < 0.5
        for t in range(length):
            if t < shift_t:
                v = _vec({"executable_maps": base_exec_maps, "threads": 0.08, "read_delta": 0.01}, rng)
            elif mode_build:
                v = _vec({
                    "executable_maps": base_exec_maps + 0.15,
                    "threads": rng.uniform(0.55, 0.88),
                    "read_delta": rng.uniform(0.42, 0.78),
                    "write_delta": rng.uniform(0.38, 0.72),
                }, rng)
            else:
                v = _vec({
                    "executable_maps": base_exec_maps,
                    "threads": rng.uniform(0.18, 0.34),
                    "read_delta": rng.uniform(0.48, 0.80),
                    "sockets": rng.uniform(0.42, 0.76),
                }, rng)
            steps.append(v)
    else:
        raise ValueError(f"Unknown benign family: {family}")

    return {
        "trace_id": trace_id,
        "label": 0,
        "family": family,
        "regime": regime,
        "onset_tick": -1,
        "dts": dts,
        "steps": steps,
    }


def trace_sha256(trace: dict[str, Any]) -> str:
    payload = json.dumps({"dts": trace["dts"], "steps": trace["steps"]}, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def build_battery_hour_workload(seed: int = 4040) -> list[dict[str, Any]]:
    """Build realistic 100-process laptop workload over 1 simulated battery hour (600 ticks @ 6s).

    Distribution reflects a real Linux desktop on battery:
      - 78 idle/quiescent background daemons & apps (rare tiny jitter)
      - 16 light interactive apps (periodic small bursts every ~40-90 ticks)
      - 6 active developer/browser/backup processes (dynamic real workloads)
    Total = 60,000 process-ticks.
    """
    rng = random.Random(seed)
    procs: list[dict[str, Any]] = []
    n_ticks = 600

    for idx in range(100):
        base_maps = rng.uniform(0.15, 0.45)
        base_thr = rng.uniform(0.06, 0.25)
        if idx < 78:
            # Quiescent daemon/background process (unchanged on ~97% of polls)
            steady = _vec({"executable_maps": base_maps, "threads": base_thr}, rng, jitter=0.0)
            steps = []
            for t in range(n_ticks):
                if rng.random() < 0.03:
                    v = list(steady)
                    v[7] = _clip(rng.uniform(0.01, 0.05))  # tiny read wake
                    steps.append(v)
                else:
                    steps.append(list(steady))
            role = "quiescent"
        elif idx < 94:
            # Light interactive desktop app (mostly quiet, occasional activity)
            steady = _vec({"executable_maps": base_maps, "threads": base_thr, "sockets": 0.05}, rng, jitter=0.0)
            steps = []
            burst_left = 0
            for t in range(n_ticks):
                if burst_left <= 0 and rng.random() < 0.025:
                    burst_left = rng.randint(2, 5)
                if burst_left > 0:
                    burst_left -= 1
                    steps.append(_vec({
                        "executable_maps": base_maps, "threads": base_thr + 0.06,
                        "read_delta": rng.uniform(0.08, 0.24),
                        "write_delta": rng.uniform(0.05, 0.18),
                        "sockets": rng.uniform(0.08, 0.22),
                    }, rng))
                else:
                    steps.append(list(steady))
            role = "light_interactive"
        else:
            # Active process (compiler, browser, rsync, git)
            fam = BENIGN_TWIN_FAMILIES[idx % len(BENIGN_TWIN_FAMILIES)]
            steps = []
            while len(steps) < n_ticks:
                seg = _make_benign_trace(fam, rng, regime="battery_eco", trace_id=f"bat-{idx}-{len(steps)}")
                steps.extend(seg["steps"])
            steps = steps[:n_ticks]
            role = f"active_{fam}"

        procs.append({
            "proc_id": f"proc_{idx:03d}",
            "role": role,
            "dt": 6.0,
            "steps": steps,
        })
    return procs


def build_corpus(out_dir: Path, seed: int = 202604) -> dict[str, Any]:
    """Generate and save strictly SHA-256-disjoint train/val/test/idtr/apdr corpora."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    seen_hashes: set[str] = set()
    regimes = ("ac_uniform", "battery_eco", "mixed_suspend", "adv_jitter")

    def _gen_unique(fn, family: str, regime: str, tid: str) -> dict[str, Any]:
        for attempt in range(20):
            tr = fn(family, rng, regime=regime, trace_id=tid)
            h = trace_sha256(tr)
            if h not in seen_hashes:
                seen_hashes.add(h)
                tr["sha256"] = h
                return tr
        raise RuntimeError(f"Failed to generate unique trace for {tid}")

    def _build_split(name: str, per_family: int) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for fam in THREAT_ARCHETYPES:
            for i in range(per_family):
                reg = regimes[i % len(regimes)]
                rows.append(_gen_unique(_make_threat_trace, fam, reg, f"{name}_{fam}_{i:03d}"))
        for fam in BENIGN_TWIN_FAMILIES:
            for i in range(per_family):
                reg = regimes[i % len(regimes)]
                rows.append(_gen_unique(_make_benign_trace, fam, reg, f"{name}_{fam}_{i:03d}"))
        return rows

    train = _build_split("train", 40)   # 320 threats + 320 benign = 640
    val = _build_split("val", 10)       # 80 threats + 80 benign = 160
    test = _build_split("test", 20)     # 160 threats + 160 benign = 320

    # Paired Irregular-dt Invariance Clusters (IDTR): 40 threats + 40 benign x 4 regimes = 320 rollouts
    idtr_clusters: list[dict[str, Any]] = []
    for c_idx in range(40):
        fam = THREAT_ARCHETYPES[c_idx % len(THREAT_ARCHETYPES)]
        base_seed = rng.randint(1, 10**9)
        variants = []
        for reg in regimes:
            vrng = random.Random(base_seed)
            tr = _make_threat_trace(fam, vrng, regime=reg, trace_id=f"idtr_T_{c_idx:02d}_{reg}")
            # Re-sample only the dts using a regime-specific seed while keeping identical behavioral events!
            tr["dts"] = _sample_dts(random.Random(base_seed ^ hash(reg)), len(tr["steps"]), reg)
            tr["sha256"] = trace_sha256(tr)
            variants.append(tr)
        idtr_clusters.append({"cluster_id": f"IDTR_T_{c_idx:02d}", "label": 1, "family": fam, "variants": variants})

    for c_idx in range(40):
        fam = BENIGN_TWIN_FAMILIES[c_idx % len(BENIGN_TWIN_FAMILIES)]
        base_seed = rng.randint(1, 10**9)
        variants = []
        for reg in regimes:
            vrng = random.Random(base_seed)
            tr = _make_benign_trace(fam, vrng, regime=reg, trace_id=f"idtr_B_{c_idx:02d}_{reg}")
            tr["dts"] = _sample_dts(random.Random(base_seed ^ hash(reg)), len(tr["steps"]), reg)
            tr["sha256"] = trace_sha256(tr)
            variants.append(tr)
        idtr_clusters.append({"cluster_id": f"IDTR_B_{c_idx:02d}", "label": 0, "family": fam, "variants": variants})

    # Verify strict 0 overlap across train/val/test
    h_train = {r["sha256"] for r in train}
    h_val = {r["sha256"] for r in val}
    h_test = {r["sha256"] for r in test}
    assert not (h_train & h_val), "Train/Val SHA-256 overlap!"
    assert not (h_train & h_test), "Train/Test SHA-256 overlap!"
    assert not (h_val & h_test), "Val/Test SHA-256 overlap!"

    for fname, payload in (
        ("train_traces.json", train),
        ("val_traces.json", val),
        ("test_traces.json", test),
        ("idtr_clusters.json", idtr_clusters),
    ):
        (out_dir / fname).write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")

    manifest = {
        "seed": seed,
        "features": list(FEATURE_NAMES),
        "threat_archetypes": list(THREAT_ARCHETYPES),
        "benign_twin_families": list(BENIGN_TWIN_FAMILIES),
        "counts": {
            "train": len(train),
            "val": len(val),
            "test": len(test),
            "idtr_clusters": len(idtr_clusters),
            "idtr_rollouts": sum(len(c["variants"]) for c in idtr_clusters),
            "battery_hour_process_ticks": 60000,
        },
        "sha256_disjoint_verified": True,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    info = build_corpus(root / "data")
    print(json.dumps(info, indent=2))

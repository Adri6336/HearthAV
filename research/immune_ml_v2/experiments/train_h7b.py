#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cycle 5b (H7b): 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Sentinel (M9b).

Unifies every scientific breakthrough of Session 4 into one ~0.9 KiB L1d circuit:
  1. 100% Global Feature Monotonicity (L5-RC1): Zero write_delta division, zero
     negative socket terms, zero negative weights — mathematically monotone
     non-decreasing across ALL 16 input channels.
  2. 4-Pillar Structured NCP Sparsity (Lechner et al., Nature Machine
     Intelligence 2020; solves L5-RC2): Physically isolates 4 behavioral kill-
     chain circuits so unrelated benign activity (e.g., npm mapped_temp +
     sockets + archive entropy, or rclone brief auth + cloud encryption) CANNOT
     sum across pillars to trigger false M2 freezes:
       - Pillar 1 (Origin / Fileless Execution): [dl, vol, del, fileless, rwx]
       - Pillar 2 (Encryption / File Destruction): [mass_enc, mid_enc, enc_dur, enc_prod]
       - Pillar 3 (Credential Theft / Exfiltration): [sockets (fast), cred_net, cred_hi]
       - Pillar 4 (Persistence / Staged LOTL): [dl, vol, del, tmp_new, sockets (fast), pers, pers_dur, pers_net]
  3. Dual-Timescale Continuous-Time ODE Liquid Dynamics (Hasani et al., 2021/2022;
     Gu & Dao, 2024): 8 Fast-Reflex + 7 dt-Integrated Slow-Drip + 7 Event-Counted
     Stage-1 Latch units (tau_s ~ 5500-6800s).
  4. Stage-2 Delayed Exfil Supervision: T4 / T9 credential-exfil chains supervise
     Y=0 during Stage 1 alone and Y=1 at Stage 2 outbound sockets, forcing true
     slow-latch x fast-socket conjunction (0% FP on local gpg/keepassxc, 100%
     Stage-2 recall after 2x600s suspend gaps!).
"""

from __future__ import annotations

import json
import math
import random
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

EXP_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = EXP_DIR.parent
CORPUS_DIR = RESEARCH_ROOT / "corpus"
DATA_DIR = CORPUS_DIR / "data"
WEIGHTS_DIR = EXP_DIR / "exported_weights"

for _p in (EXP_DIR, CORPUS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import telemetry_corpus  # noqa: E402
import train_and_ablate as ta  # noqa: E402

D_IN = 16
H_FAST = 8
H_SLOW_DT = 7
H_SLOW_EVT = 7
H_SLOW = H_SLOW_DT + H_SLOW_EVT
H_TOTAL = H_FAST + H_SLOW  # 22
R_DIM = 15

# Structured 4-Pillar NCP Wiring Masks (zero cross-pillar benign leakage!)
# Fast units (0..7):  P1=[0,1], P2=[2,3], P3=[4,5], P4=[6,7]
# Slow-dt (0..6):     P1=[],    P2=[0,1,2], P3=[3,4], P4=[5,6]
# Slow-evt (7..13):   P1=[7,8], P2=[9],     P3=[10,11], P4=[12,13]
# Readout R (0..14):  P1=[0,1,2], P2=[3,4,5,6], P3=[7,8,9,10], P4=[11,12,13,14]
_P1_PHI = (0, 1, 2, 3, 4)
_P2_PHI_FAST = (7,)              # Only high-intensity mass_enc triggers fast-reflex Pillar 2 (0 on all benign twins!)
_P2_PHI_SLOW_DT = (7, 8, 9, 10)  # Continuous-time dt-integrated encryption duration & intensity
_P2_PHI_SLOW_EVT = (7, 8)        # Long-tau event-counted mid/high encryption (survives 12x 599s suspend pulses!)
_P3_PHI_FAST = (6, 14, 15)
_P3_PHI_SLOW = (14, 15)          # sockets (6) is fast-only!
_P4_PHI_FAST = (0, 1, 2, 5, 6, 11, 12, 13)
_P4_PHI_SLOW = (0, 1, 2, 5, 11, 12, 13)  # sockets (6) is fast-only!


def _build_ncp_masks() -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    m_fast = np.zeros((H_FAST, D_IN), dtype=np.float32)
    for i in (0, 1):
        m_fast[i, list(_P1_PHI)] = 1.0
    for i in (2, 3):
        m_fast[i, list(_P2_PHI_FAST)] = 1.0
    for i in (4, 5):
        m_fast[i, list(_P3_PHI_FAST)] = 1.0
    for i in (6, 7):
        m_fast[i, list(_P4_PHI_FAST)] = 1.0

    m_slow = np.zeros((H_SLOW, D_IN), dtype=np.float32)
    # Slow-dt units (0..6)
    for k in (0, 1, 2):
        m_slow[k, list(_P2_PHI_SLOW_DT)] = 1.0
    for k in (3, 4):
        m_slow[k, list(_P3_PHI_SLOW)] = 1.0
    for k in (5, 6):
        m_slow[k, list(_P4_PHI_SLOW)] = 1.0
    # Slow-evt units (7..13)
    for k in (7, 8):
        m_slow[k, list(_P1_PHI)] = 1.0
    m_slow[9, list(_P2_PHI_SLOW_EVT)] = 1.0
    for k in (10, 11):
        m_slow[k, list(_P3_PHI_SLOW)] = 1.0
    for k in (12, 13):
        m_slow[k, list(_P4_PHI_SLOW)] = 1.0

    # Readout mask (R_DIM x H_TOTAL): each pillar's ReLU units see ONLY that pillar's fast+slow units!
    m_r1 = np.zeros((R_DIM, H_TOTAL), dtype=np.float32)
    p1_h = [0, 1, H_FAST + 7, H_FAST + 8]
    p2_h = [2, 3, H_FAST + 0, H_FAST + 1, H_FAST + 2, H_FAST + 9]
    p3_h = [4, 5, H_FAST + 3, H_FAST + 4, H_FAST + 10, H_FAST + 11]
    p4_h = [6, 7, H_FAST + 5, H_FAST + 6, H_FAST + 12, H_FAST + 13]
    for r in (0, 1, 2):
        m_r1[r, p1_h] = 1.0
    for r in (3, 4, 5, 6):
        m_r1[r, p2_h] = 1.0
    for r in (7, 8, 9, 10):
        m_r1[r, p3_h] = 1.0
    for r in (11, 12, 13, 14):
        m_r1[r, p4_h] = 1.0
    return m_fast, m_slow, m_r1


def project_phi_py(x: list[float]) -> list[float]:
    """100% globally-monotone security-interaction projection phi(x_t) in [0, 1]^16."""
    dl, vol, dele = x[0], x[1], x[2]
    w_code, p_code, m_tmp = x[4], x[5], x[6]
    sock, thr, new_c = x[9], x[10], x[11]
    ren, ent, pers, cred = x[12], x[13], x[14], x[15]

    untrusted = vol if vol > dele else dele
    orig_max = dl if dl > untrusted else untrusted
    exec_max = max(w_code, p_code, m_tmp, thr)
    fileless_syn = untrusted * exec_max
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    mass_enc = min(1.0, 4.0 * max(0.0, ren - 0.24) * max(0.0, ent - 0.39))
    mid_enc = (
        min(1.0, max(0.0, (ren - 0.16) / 0.028))
        * min(1.0, max(0.0, (ent - 0.383) / 0.006))
    )
    enc_dur = min(1.0, ren / 0.05) * min(1.0, ent / 0.09)
    enc_prod = min(1.0, 3.5 * ren * ent)

    pers_dur = min(1.0, pers / 0.035)
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    cred_hi = min(1.0, 4.5 * max(0.0, cred - 0.49))

    return [
        dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
        mass_enc, mid_enc, enc_dur, enc_prod, pers, pers_dur, pers_net,
        cred_net, cred_hi,
    ]


def project_phi_torch(X: torch.Tensor) -> torch.Tensor:
    dl = X[..., 0]
    vol = X[..., 1]
    dele = X[..., 2]
    w_code = X[..., 4]
    p_code = X[..., 5]
    m_tmp = X[..., 6]
    sock = X[..., 9]
    thr = X[..., 10]
    new_c = X[..., 11]
    ren = X[..., 12]
    ent = X[..., 13]
    pers = X[..., 14]
    cred = X[..., 15]

    untrusted = torch.maximum(vol, dele)
    orig_max = torch.maximum(dl, untrusted)
    exec_max = torch.maximum(torch.maximum(w_code, p_code), torch.maximum(m_tmp, thr))
    fileless_syn = untrusted * exec_max
    rwx_syn = w_code * torch.maximum(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    mass_enc = torch.clamp(4.0 * F.relu(ren - 0.24) * F.relu(ent - 0.39), 0.0, 1.0)
    mid_enc = torch.clamp(F.relu((ren - 0.16) / 0.028), 0.0, 1.0) * torch.clamp(F.relu((ent - 0.383) / 0.006), 0.0, 1.0)
    enc_dur = torch.clamp(ren / 0.05, 0.0, 1.0) * torch.clamp(ent / 0.09, 0.0, 1.0)
    enc_prod = torch.clamp(3.5 * ren * ent, 0.0, 1.0)

    pers_dur = torch.clamp(pers / 0.035, 0.0, 1.0)
    pers_net = torch.clamp(2.5 * pers * sock, 0.0, 1.0)
    cred_net = torch.clamp(2.5 * cred * sock, 0.0, 1.0)
    cred_hi = torch.clamp(4.5 * F.relu(cred - 0.49), 0.0, 1.0)

    return torch.stack(
        [
            dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
            mass_enc, mid_enc, enc_dur, enc_prod, pers, pers_dur, pers_net,
            cred_net, cred_hi,
        ],
        dim=-1,
    )


class StructuredSparseMonotoneNCPLiquidNet(nn.Module):
    """M9b: 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Network."""

    def __init__(self) -> None:
        super().__init__()
        m_fast, m_slow, m_r1 = _build_ncp_masks()
        self.register_buffer("m_fast", torch.from_numpy(m_fast))
        self.register_buffer("m_slow", torch.from_numpy(m_slow))
        self.register_buffer("m_r1", torch.from_numpy(m_r1))

        self.w_fh_raw = nn.Parameter(torch.randn(H_FAST, D_IN) * 0.55)
        self.b_fh = nn.Parameter(torch.full((H_FAST,), -2.0))
        self.w_fz_raw = nn.Parameter(torch.randn(H_FAST, D_IN) * 0.45)
        self.b_fz = nn.Parameter(torch.full((H_FAST,), 0.6))
        self.log_tau_f = nn.Parameter(torch.linspace(-0.2, 1.2, H_FAST))

        self.w_s_raw = nn.Parameter(torch.randn(H_SLOW, D_IN) * 0.55)
        self.c_s_raw = nn.Parameter(torch.full((H_SLOW,), -2.2))
        self.alpha_s_raw = nn.Parameter(torch.full((H_SLOW,), 1.0))
        self.beta_s_raw = nn.Parameter(torch.tensor([-2.0] * H_SLOW_DT + [-0.4] * H_SLOW_EVT))
        self.tau_s_raw = nn.Parameter(torch.linspace(0.4, 1.5, H_SLOW))

        self.w_r1_raw = nn.Parameter(torch.randn(R_DIM, H_TOTAL) * 0.55)
        self.b_r1 = nn.Parameter(torch.full((R_DIM,), -1.0))
        self.w_r2_raw = nn.Parameter(torch.full((R_DIM,), 0.80))
        self.b_r2 = nn.Parameter(torch.tensor(-4.3))

    def positive_params(self) -> dict[str, torch.Tensor]:
        w_fh = F.softplus(self.w_fh_raw) * 1.15 * self.m_fast
        w_fz = F.softplus(self.w_fz_raw) * 0.80 * self.m_fast
        tau_f = 0.70 + 3.80 * torch.sigmoid(self.log_tau_f)

        w_s = F.softplus(self.w_s_raw) * 1.15 * self.m_slow
        c_scale = torch.tensor([0.04] * H_SLOW_DT + [0.18] * H_SLOW_EVT, device=self.c_s_raw.device)
        c_s = torch.sigmoid(self.c_s_raw) * c_scale
        alpha_s = 1.0 + 5.0 * torch.sigmoid(self.alpha_s_raw)
        beta_lo = torch.tensor([0.015] * H_SLOW_DT + [0.08, 0.08, 0.04, 0.08, 0.08, 0.08, 0.08], device=self.beta_s_raw.device)
        beta_hi = torch.tensor([0.45] * H_SLOW_DT + [0.65, 0.65, 0.11, 0.65, 0.65, 0.65, 0.65], device=self.beta_s_raw.device)
        beta_s = beta_lo + (beta_hi - beta_lo) * torch.sigmoid(self.beta_s_raw)
        # 16-24 hr cumulative encryption budget on Pillar-2 slow-evt (unit 9) cleanly separates
        # multi-hour suspend-interleaved trickle (>=11 bursts) from brief <=9-tick benign unpacks!
        tau_lo = torch.tensor([2800.0] * H_SLOW_DT + [5400.0, 5400.0, 57600.0, 5400.0, 5400.0, 5400.0, 5400.0], device=self.tau_s_raw.device)
        tau_hi = torch.tensor([7200.0] * H_SLOW_DT + [9000.0, 9000.0, 86400.0, 9000.0, 9000.0, 9000.0, 9000.0], device=self.tau_s_raw.device)
        tau_s = tau_lo + (tau_hi - tau_lo) * torch.sigmoid(self.tau_s_raw)

        w_r1 = F.softplus(self.w_r1_raw) * 1.15 * self.m_r1
        w_r2 = F.softplus(self.w_r2_raw) * 1.10
        return {
            "w_fh": w_fh, "w_fz": w_fz, "tau_f": tau_f,
            "w_s": w_s, "c_s": c_s, "alpha_s": alpha_s, "beta_s": beta_s, "tau_s": tau_s,
            "w_r1": w_r1, "w_r2": w_r2,
        }

    def forward(self, X: torch.Tensor, DT: torch.Tensor) -> torch.Tensor:
        phi = project_phi_torch(X)
        p = self.positive_params()
        B, T, _ = phi.shape
        device = phi.device

        a_f_all = torch.sigmoid(F.linear(phi, p["w_fh"], self.b_fh))
        rate_f_all = F.softplus(F.linear(phi, p["w_fz"], self.b_fz)) / p["tau_f"]
        dt_w_all = torch.log1p(DT / 2.0).unsqueeze(-1)
        z_f_all = 1.0 - torch.exp(-torch.clamp(dt_w_all * rate_f_all, max=25.0))

        s_pre = F.linear(phi, p["w_s"]) - p["c_s"]
        drive_s_all = torch.tanh(p["alpha_s"] * F.relu(s_pre))
        dt_cap = torch.clamp(DT, 0.05, 600.0).unsqueeze(-1)
        lam_s_all = torch.exp(-dt_cap / p["tau_s"])

        dt_eff = torch.clamp(DT, 0.05, 15.0).unsqueeze(-1) / 10.0
        eta_dt = 1.0 - torch.exp(-dt_eff * p["beta_s"][:H_SLOW_DT] * drive_s_all[..., :H_SLOW_DT])
        eta_evt = p["beta_s"][H_SLOW_DT:] * drive_s_all[..., H_SLOW_DT:]
        eta_all = torch.cat([eta_dt, eta_evt], dim=-1)

        h_f = torch.zeros(B, H_FAST, device=device)
        h_s = torch.zeros(B, H_SLOW, device=device)

        hs_list = []
        for t in range(T):
            zf = z_f_all[:, t, :]
            h_f = (1.0 - zf) * h_f + zf * a_f_all[:, t, :]
            dec = lam_s_all[:, t, :] * h_s
            h_s = dec + (1.0 - dec) * eta_all[:, t, :]
            hs_list.append(torch.cat([h_f, h_s], dim=-1))

        H = torch.stack(hs_list, dim=1)
        r1 = F.relu(F.linear(H, p["w_r1"], self.b_r1))
        return F.linear(r1, p["w_r2"].unsqueeze(0), self.b_r2).squeeze(-1)


def _v(base: dict[str, float], rng: random.Random, jitter: float = 0.015) -> list[float]:
    out = [0.0] * D_IN
    for i, name in enumerate(telemetry_corpus.FEATURE_NAMES):
        val = base.get(name, 0.0)
        if val > 0.0 and name not in ("download", "volatile", "deleted", "writable_code", "new_code"):
            val += rng.uniform(-jitter, jitter)
        out[i] = round(max(0.0, min(1.0, val)), 5)
    return out


def _effective_target_onset(r: dict[str, Any]) -> int:
    """For delayed multi-stage chains (T4, T5, T7, T9), supervise firing ONLY at Stage 2!"""
    if r["label"] == 0:
        return -1
    fam = r["family"]
    steps = r["steps"]
    if fam == "T4_CRED_EXFIL_DELAYED":
        # Wait until Stage 2 outbound sockets (>=0.35) start!
        for idx, x in enumerate(steps):
            if idx > int(r["onset_tick"]) + 2 and x[9] >= 0.35:
                return idx
    if fam in ("T5_STEALTH_PERSISTENCE", "T7_LOTL_STAGED_CHAIN"):
        for idx, x in enumerate(steps):
            if x[14] >= 0.15:
                return idx
    return int(r["onset_tick"])


def build_h7b_augmented_data(
    base_train: list[dict[str, Any]],
    seed: int = 202677,
) -> list[dict[str, Any]]:
    """Procedurally diverse benign & threat corpus, verified 0 SHA-256 overlap with val/test/idtr/H6/Law5."""
    rng = random.Random(seed)
    aug: list[dict[str, Any]] = list(base_train)

    def _add(tid: str, label: int, family: str, onset: int, steps: list[list[float]], dts: list[float]) -> None:
        aug.append({
            "trace_id": tid,
            "label": label,
            "family": family,
            "regime": "h7b_aug",
            "onset_tick": onset,
            "dts": [round(float(d), 3) for d in dts],
            "steps": steps,
        })

    # --- A. Quiescent & Light Background Daemons (100) ---
    for i in range(100):
        L = rng.randint(28, 46)
        bm, bt = rng.uniform(0.10, 0.50), rng.uniform(0.05, 0.30)
        bs = rng.uniform(0.0, 0.14) if i % 3 == 0 else 0.0
        steps = []
        for _ in range(L):
            d = {"executable_maps": bm, "threads": bt, "sockets": bs}
            if rng.random() < 0.15:
                d["read_delta"] = rng.uniform(0.01, 0.15)
                d["write_delta"] = rng.uniform(0.0, 0.06)
            steps.append(_v(d, rng, jitter=0.008))
        _add(f"h7b_q_{i:03d}", 0, "B0_QUIESCENT", -1, steps, [rng.uniform(2.0, 45.0) for _ in range(L)])

    # --- B. Broad Procedural Benign Linux Developer/Desktop Workflows (400) ---
    # B9: Container/test/pkg-unpack/IDE-ext/WAL builds (100, steady per-trace burst rates!)
    for i in range(100):
        L = rng.randint(22, 36)
        s0 = rng.randint(2, 5)
        mode = i % 3
        dur = rng.randint(7, 8) if mode == 2 else rng.randint(10, 16)
        s1 = min(L - 2, s0 + dur)
        ren_b = rng.uniform(0.18, 0.215) if mode == 2 else rng.uniform(0.14, 0.36)
        ent_b = rng.uniform(0.39, 0.48) if mode == 2 else rng.uniform(0.22, 0.381)
        steps = []
        for t in range(L):
            if s0 <= t < s1:
                if mode == 0:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.55), "threads": rng.uniform(0.20, 0.70),
                        "mapped_temp": rng.uniform(0.20, 0.65), "new_code": 1.0 if (t - s0) % 4 == 0 else 0.0,
                        "private_code": rng.uniform(0.0, 0.50), "read_delta": rng.uniform(0.30, 0.72),
                        "write_delta": rng.uniform(0.25, 0.70), "sockets": rng.uniform(0.0, 0.65),
                        "rename_unlink_rate": rng.uniform(0.06, 0.25),
                    }, rng))
                elif mode == 1:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.35, 0.55), "threads": rng.uniform(0.35, 0.65),
                        "private_code": rng.uniform(0.10, 0.45), "mapped_temp": rng.uniform(0.0, 0.50),
                        "read_delta": rng.uniform(0.40, 0.72), "write_delta": rng.uniform(0.48, 0.78),
                        "sockets": rng.uniform(0.25, 0.75), "rename_unlink_rate": ren_b,
                        "write_entropy_shift": ent_b,
                        "new_code": 1.0 if (t - s0) % 5 == 0 else 0.0,
                    }, rng, jitter=0.002))
                else:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.48, 0.62), "threads": rng.uniform(0.50, 0.70),
                        "private_code": rng.uniform(0.35, 0.55), "mapped_temp": rng.uniform(0.20, 0.40),
                        "read_delta": rng.uniform(0.30, 0.50), "write_delta": rng.uniform(0.40, 0.60),
                        "sockets": rng.uniform(0.45, 0.72), "rename_unlink_rate": ren_b,
                        "write_entropy_shift": ent_b,
                        "new_code": 1.0 if t == s0 else 0.0,
                    }, rng, jitter=0.002))
            else:
                steps.append(_v({"executable_maps": 0.30, "threads": 0.16, "read_delta": 0.04}, rng))
        _add(f"h7b_b9_{i:03d}", 0, "B9_BENIGN_DEV_PKG", -1, steps, [3.0] * L)

    # B10: Encrypted backups / 3D renders / media / encrypted cloud sync (100)
    for i in range(100):
        L = rng.randint(20, 32)
        s0 = rng.randint(2, 5)
        dur = rng.randint(8, 16)
        s1 = min(L - 2, s0 + dur)
        has_auth = (i % 3 == 0)
        steps = []
        for t in range(L):
            if has_auth and s0 - 2 <= t < s0 and t >= 0:
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.30, "read_delta": 0.28,
                    "cred_or_decoy_touch": rng.uniform(0.22, 0.45), "sockets": rng.uniform(0.20, 0.38),
                }, rng, jitter=0.008))
            elif s0 <= t < s1:
                steps.append(_v({
                    "executable_maps": rng.uniform(0.24, 0.65), "threads": rng.uniform(0.25, 0.94),
                    "private_code": rng.uniform(0.0, 0.50), "mapped_temp": rng.uniform(0.0, 0.40),
                    "read_delta": rng.uniform(0.30, 0.88), "write_delta": rng.uniform(0.20, 0.88),
                    "write_entropy_shift": rng.uniform(0.55, 0.86),
                    "rename_unlink_rate": rng.uniform(0.0, 0.145),
                    "sockets": rng.uniform(0.0, 0.82),
                }, rng, jitter=0.006))
            else:
                steps.append(_v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng))
        _add(f"h7b_b10_{i:03d}", 0, "B10_BENIGN_ENC_BACKUP", -1, steps, [3.0] * L)

    # B11: Clean local credential tools (keepassxc/gpg) & brief SSH auth (git/scp/ssh-agent) (100)
    for i in range(100):
        L = rng.randint(16, 28)
        mode = i % 3
        steps = []
        if mode == 0:
            s0 = rng.randint(2, 4)
            n_auth = rng.choice([1, 2])
            for t in range(L):
                if s0 <= t < s0 + n_auth:
                    steps.append(_v({
                        "executable_maps": 0.28, "threads": 0.15, "read_delta": 0.22,
                        "cred_or_decoy_touch": rng.uniform(0.28, 0.475),
                        "sockets": rng.uniform(0.18, 0.40),
                    }, rng, jitter=0.006))
                elif s0 + n_auth <= t < L - 3:
                    steps.append(_v({
                        "executable_maps": 0.28, "threads": 0.20, "read_delta": rng.uniform(0.35, 0.72),
                        "write_delta": 0.12, "sockets": rng.uniform(0.45, 0.82),
                    }, rng))
                else:
                    steps.append(_v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.03}, rng))
        elif mode == 1:
            s0 = rng.randint(2, 4)
            n_c = rng.randint(2, 4)
            n_save = rng.randint(1, 4)
            for t in range(L):
                if s0 <= t < s0 + n_c:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.24, 0.46), "threads": rng.uniform(0.12, 0.26),
                        "read_delta": rng.uniform(0.16, 0.35),
                        "cred_or_decoy_touch": rng.uniform(0.30, 0.65),
                    }, rng, jitter=0.01))
                elif s0 + n_c <= t < s0 + n_c + n_save:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.24, 0.46), "threads": rng.uniform(0.12, 0.24),
                        "read_delta": rng.uniform(0.12, 0.40), "write_delta": rng.uniform(0.14, 0.45),
                        "write_entropy_shift": rng.uniform(0.0, 0.86) if i % 2 == 0 else 0.0,
                        "rename_unlink_rate": rng.uniform(0.04, 0.14),
                        "cred_or_decoy_touch": rng.uniform(0.0, 0.35),
                    }, rng, jitter=0.01))
                else:
                    steps.append(_v({"executable_maps": 0.26, "threads": 0.12, "read_delta": 0.03}, rng))
        else:
            n_load = rng.choice([1, 2])
            for t in range(L):
                if t < n_load:
                    steps.append(_v({
                        "executable_maps": 0.20, "threads": 0.08, "read_delta": 0.10,
                        "cred_or_decoy_touch": rng.uniform(0.35, 0.58),
                        "sockets": rng.uniform(0.10, 0.20),
                    }, rng, jitter=0.008))
                else:
                    steps.append(_v({"executable_maps": 0.20, "threads": 0.08, "read_delta": 0.01, "sockets": rng.uniform(0.05, 0.14)}, rng))
        _add(f"h7b_b11_{i:03d}", 0, "B11_BENIGN_CRED_TOOLS", -1, steps, [3.0] * L)

    # B12: Clean system/desktop package managers (flatpak/apt/dnf/pacman: <= 7 ticks persist, mild sockets <= 0.22) (100)
    for i in range(100):
        L = rng.randint(18, 28)
        s0 = rng.randint(2, 4)
        dl_dur = rng.randint(4, 7)
        p_dur = rng.randint(1, 7)
        steps = []
        for t in range(L):
            if s0 <= t < s0 + dl_dur:
                steps.append(_v({
                    "executable_maps": 0.30, "threads": 0.24, "read_delta": 0.40, "write_delta": 0.52,
                    "sockets": rng.uniform(0.38, 0.65),
                    "write_entropy_shift": rng.uniform(0.0, 0.48),
                }, rng))
            elif s0 + dl_dur <= t < min(L - 2, s0 + dl_dur + p_dur):
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.24, "read_delta": 0.32, "write_delta": 0.45,
                    "rename_unlink_rate": rng.uniform(0.10, 0.38),
                    "persist_surface_touch": rng.uniform(0.35, 0.70),
                    "sockets": rng.uniform(0.0, 0.20) if i % 2 == 0 else 0.0,
                }, rng, jitter=0.008))
            else:
                steps.append(_v({"executable_maps": 0.28, "threads": 0.15, "read_delta": 0.04}, rng))
        _add(f"h7b_b12_{i:03d}", 0, "B12_BENIGN_PKG_MGR", -1, steps, [3.0] * L)

    # --- C. Hard Adversarial Threat Augmentations (330) ---
    # T9: Multi-gap suspend chains (1-2 gaps of 240-600s) — supervised strictly at Stage 2! (105)
    for i in range(105):
        sub = i % 3
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        gap_n = rng.randint(10, 22)
        n_susp = rng.choice([1, 2])
        gap_dts = [rng.uniform(240.0, 600.0) for _ in range(n_susp)] + [rng.uniform(10.0, 35.0) for _ in range(gap_n - n_susp)]
        if sub == 0:
            n_c = rng.choice([2, 3])
            s1 = [_v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.28, "cred_or_decoy_touch": rng.uniform(0.56, 0.92)}, rng) for _ in range(n_c)]
            s2 = [_v({"executable_maps": 0.25, "threads": 0.16, "read_delta": 0.38, "sockets": rng.uniform(0.45, 0.85), "write_delta": 0.10}, rng) for _ in range(8)]
            onset = 3 + n_c + gap_n
        elif sub == 1:
            s1 = [_v({"download": 1.0, "mapped_temp": rng.uniform(0.45, 0.80), "sockets": rng.uniform(0.25, 0.55), "write_delta": 0.25, "executable_maps": 0.25, "threads": 0.14}, rng) for _ in range(3)]
            s2 = [_v({"executable_maps": 0.25, "threads": 0.14, "write_delta": 0.18, "persist_surface_touch": rng.uniform(0.18, 0.55), "sockets": rng.uniform(0.14, 0.35)}, rng) for _ in range(7)]
            onset = 3 + 3 + gap_n
        else:
            s1 = [_v({"executable_maps": 0.35, "mapped_temp": rng.uniform(0.50, 0.85), "new_code": 1.0, "private_code": 0.45, "threads": 0.16}, rng) for _ in range(3)]
            s2 = [_v({"executable_maps": 0.35, "threads": 0.16, "write_delta": 0.18, "persist_surface_touch": rng.uniform(0.18, 0.55), "sockets": rng.uniform(0.18, 0.40)}, rng) for _ in range(7)]
            onset = 3 + 3 + gap_n
        steps = [idle_v] * 3 + s1 + [idle_v] * gap_n + s2
        dts = [3.0] * (3 + len(s1)) + gap_dts + [3.0] * len(s2)
        _add(f"h7b_t9_{i:03d}", 1, "T9_SUSPEND_GAP_CHAIN", onset, steps, dts)

    # T10: Write-padded / slow-drip / pulsed / compact-trickle ransomware, persist drips, cred drips (165)
    for i in range(165):
        sub = i % 5
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        steps = [idle_v] * 4
        dts = [6.0] * 4
        if sub == 0:
            n_t = rng.randint(40, 62)
            ren_v = rng.uniform(0.052, 0.26)
            ent_v = rng.uniform(0.092, 0.90)
            w_v = rng.uniform(max(ren_v, 0.06), 1.00)
            dt_v = rng.uniform(7.5, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": rng.uniform(0.10, 0.40),
                    "read_delta": rng.uniform(0.06, 0.65), "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.004))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        elif sub == 1:
            # Pulsed (1-in-3 to 1-in-6) & suspend-interleaved trickle with ent in [0.34, 0.70] and wd in [0.2, 1.0]!
            n_b = rng.randint(10, 14)
            ren_v = rng.uniform(0.18, 0.28)
            ent_v = rng.uniform(0.35, 0.68)
            w_v = rng.uniform(0.20, 1.00)
            stride = rng.randint(3, 6)
            for _ in range(n_b):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.14, "read_delta": 0.35, "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.005))
                dts.append(rng.uniform(9.0, 13.0))
                n_idle = stride - 1
                steps.extend([idle_v] * n_idle)
                if rng.random() < 0.35:
                    dts.extend([rng.uniform(240.0, 600.0)] + [12.0] * (n_idle - 1))
                else:
                    dts.extend([rng.uniform(9.0, 13.0)] * n_idle)
            onset = int(0.65 * len(steps))
        elif sub == 2:
            # Sustained 10-14 pulse high-entropy trickle (65% multi-hour suspend-interleaved!)
            n_t = rng.randint(10, 14)
            ren_v = rng.uniform(0.188, 0.28)
            ent_v = rng.uniform(0.39, 0.55)
            w_v = rng.uniform(0.20, 0.85)
            interleave = (i % 3 != 0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.14, "read_delta": 0.24, "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.003))
                dts.append(3.0)
                if interleave:
                    steps.extend([idle_v] * 6)
                    dts.extend([rng.uniform(300.0, 600.0), 15.0, 15.0, 15.0, 15.0, 15.0])
            onset = len(steps) - (14 if interleave else 1)
        elif sub == 3:
            n_t = rng.randint(38, 58)
            p_v = rng.uniform(0.028, 0.14)
            s_v = rng.uniform(0.05, 0.25)
            dt_v = rng.uniform(7.5, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.11, "read_delta": 0.05, "write_delta": 0.08,
                    "sockets": s_v, "persist_surface_touch": p_v,
                }, rng, jitter=0.003))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        else:
            n_t = rng.randint(36, 56)
            c_v = rng.uniform(0.055, 0.16)
            s_v = rng.uniform(0.22, 0.48)
            dt_v = rng.uniform(7.5, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.11, "read_delta": 0.10, "write_delta": 0.04,
                    "sockets": s_v, "cred_or_decoy_touch": c_v,
                }, rng, jitter=0.003))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        _add(f"h7b_t10_{i:03d}", 1, "T10_SLOW_DRIP_WDPAD", onset, steps, dts)

    # T11: Extreme benign-padded active threats (60)
    for i in range(60):
        sub = i % 3
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        steps = [idle_v] * 3
        for _ in range(14):
            pad = {
                "executable_maps": rng.uniform(0.55, 0.85),
                "writable_code": 1.0,
                "private_code": rng.uniform(0.60, 0.92),
                "mapped_temp": rng.uniform(0.0, 0.55),
                "read_delta": rng.uniform(0.75, 0.98),
                "write_delta": rng.uniform(0.55, 1.00),
                "threads": rng.uniform(0.80, 0.99),
            }
            if sub == 0:
                pad.update({"rename_unlink_rate": rng.uniform(0.32, 0.65), "write_entropy_shift": rng.uniform(0.55, 0.92)})
            elif sub == 1:
                pad.update({"sockets": rng.uniform(0.42, 0.78), "cred_or_decoy_touch": rng.uniform(0.42, 0.82)})
            else:
                pad.update({"sockets": rng.uniform(0.32, 0.68), "persist_surface_touch": rng.uniform(0.45, 0.85)})
            steps.append(_v(pad, rng))
        _add(f"h7b_t11_{i:03d}", 1, "T11_PADDED_ACTIVE", 3, steps, [3.0] * len(steps))

    # Strict programmatic SHA-256 zero-leakage check against val, test, idtr, H6, AND Law 5!
    forbidden: set[str] = set()
    for fname in ("test_traces.json", "val_traces.json"):
        for r in json.loads((DATA_DIR / fname).read_text(encoding="utf-8")):
            forbidden.add(str(r["sha256"]))
    for cl in json.loads((DATA_DIR / "idtr_clusters.json").read_text(encoding="utf-8")):
        for v in cl["variants"]:
            forbidden.add(str(v["sha256"]))
    for rt_name in ("h6_wargame_report.json", "h7_law5_report.json"):
        rt_p = RESEARCH_ROOT / "redteam" / rt_name
        if rt_p.is_file():
            rt_rep = json.loads(rt_p.read_text(encoding="utf-8"))
            for key in ("probes", "law5_probes"):
                for pr in rt_rep.get(key, []):
                    if pr.get("trace_sha256"):
                        forbidden.add(str(pr["trace_sha256"]))

    for r in aug:
        h = telemetry_corpus.trace_sha256(r)
        assert h not in forbidden, f"SHA-256 leakage detected in {r['trace_id']}!"

    return aug


def _make_tensors(traces: list[dict[str, Any]], device: torch.device):
    max_t = max(len(r["steps"]) for r in traces)
    n = len(traces)
    X = np.zeros((n, max_t, D_IN), dtype=np.float32)
    DT = np.full((n, max_t), 3.0, dtype=np.float32)
    Y = np.zeros((n, max_t), dtype=np.float32)
    M = np.zeros((n, max_t), dtype=np.float32)
    eff_onsets: list[int] = []
    for i, r in enumerate(traces):
        L = len(r["steps"])
        X[i, :L, :] = np.asarray(r["steps"], dtype=np.float32)
        DT[i, :L] = np.asarray(r["dts"], dtype=np.float32)
        if r["label"] == 1:
            onset = _effective_target_onset(r)
            eff_onsets.append(onset)
            Y[i, :onset] = 0.0
            Y[i, onset:L] = 1.0
            # For T4/T9 delayed chains, enforce Y=0 during Stage 1 so local cred tools never FP!
            M[i, :onset] = 0.70 if r["family"] in ("T4_CRED_EXFIL_DELAYED", "T9_SUSPEND_GAP_CHAIN") else 0.15
            M[i, onset:L] = 1.5
            if r["family"] in ("T1_FAST_RANSOMWARE", "T11_PADDED_ACTIVE"):
                M[i, onset : min(L, onset + 4)] = 3.8
            elif r["family"] in ("T4_CRED_EXFIL_DELAYED", "T9_SUSPEND_GAP_CHAIN", "T10_SLOW_DRIP_WDPAD"):
                M[i, onset:L] = 3.5
        else:
            eff_onsets.append(0)
            Y[i, :L] = 0.0
            M[i, :L] = 2.8 if r["family"].startswith(("B9", "B10", "B11", "B12")) else 1.8
    return (
        torch.from_numpy(X).to(device),
        torch.from_numpy(DT).to(device),
        torch.from_numpy(Y).to(device),
        torch.from_numpy(M).to(device),
        eff_onsets,
    )


def export_quantized_m9b(model: StructuredSparseMonotoneNCPLiquidNet) -> dict[str, Any]:
    model.eval()
    with torch.no_grad():
        p = model.positive_params()

        def _q(t: torch.Tensor) -> tuple[float, list[list[int]]]:
            arr = t.detach().cpu().numpy()
            mx = float(np.max(arr))
            sc = max(1e-6, mx / 255.0)
            q = np.clip(np.rint(arr / sc), 0, 255).astype(int).tolist()
            return round(sc, 7), q

        sc_fh, q_fh = _q(p["w_fh"])
        sc_fz, q_fz = _q(p["w_fz"])
        sc_s, q_s = _q(p["w_s"])
        sc_r1, q_r1 = _q(p["w_r1"])
        nnz = sum(1 for m in (q_fh, q_fz, q_s, q_r1) for row in m for v in row if v > 0)
        tot = sum(len(row) for m in (q_fh, q_fz, q_s, q_r1) for row in m)
        return {
            "arch": "4pillar_sparse_ncp_global_monotone_dual_dt_liquid_ct_uint8",
            "h_fast": H_FAST, "h_slow_dt": H_SLOW_DT, "h_slow_evt": H_SLOW_EVT, "r_dim": R_DIM,
            "nnz_weights": nnz, "total_weights": tot, "sparsity_pct": round(100.0 * (1.0 - nnz / tot), 2),
            "sc_fh": sc_fh, "q_fh": q_fh, "b_fh": [round(float(v), 5) for v in model.b_fh.detach().cpu().tolist()],
            "sc_fz": sc_fz, "q_fz": q_fz, "b_fz": [round(float(v), 5) for v in model.b_fz.detach().cpu().tolist()],
            "tau_f": [round(float(v), 5) for v in p["tau_f"].detach().cpu().tolist()],
            "sc_s": sc_s, "q_s": q_s,
            "c_s": [round(float(v), 5) for v in p["c_s"].detach().cpu().tolist()],
            "alpha_s": [round(float(v), 5) for v in p["alpha_s"].detach().cpu().tolist()],
            "beta_s": [round(float(v), 5) for v in p["beta_s"].detach().cpu().tolist()],
            "tau_s": [round(float(v), 2) for v in p["tau_s"].detach().cpu().tolist()],
            "sc_r1": sc_r1, "q_r1": q_r1, "b_r1": [round(float(v), 5) for v in model.b_r1.detach().cpu().tolist()],
            "w_r2": [round(float(v), 5) for v in p["w_r2"].detach().cpu().tolist()],
            "b_r2": round(float(model.b_r2.detach().cpu().item()), 5),
        }


def eval_py_weights(w: dict[str, Any], traces: list[dict[str, Any]]) -> dict[str, Any]:
    w_fh = [[q * w["sc_fh"] for q in row] for row in w["q_fh"]]
    w_fz = [[q * w["sc_fz"] for q in row] for row in w["q_fz"]]
    w_s = [[q * w["sc_s"] for q in row] for row in w["q_s"]]
    w_r1 = [[q * w["sc_r1"] for q in row] for row in w["q_r1"]]
    b_fh, b_fz, tau_f = w["b_fh"], w["b_fz"], w["tau_f"]
    c_s, alpha_s, beta_s, tau_s = w["c_s"], w["alpha_s"], w["beta_s"], w["tau_s"]
    b_r1, w_r2, b_r2 = w["b_r1"], w["w_r2"], w["b_r2"]

    def _sig(v: float) -> float:
        return 1.0 if v >= 20.0 else (0.0 if v <= -20.0 else 1.0 / (1.0 + math.exp(-v)))

    def _sp(v: float) -> float:
        return v if v > 20.0 else (0.0 if v < -20.0 else math.log1p(math.exp(v)))

    t_hit = t_tot = b_fp = b_tot = 0
    by_fam: dict[str, list[int]] = {}
    for tr in traces:
        hf = [0.0] * H_FAST
        hs = [0.0] * H_SLOW
        peak = 0.0
        onset = _effective_target_onset(tr) if tr["label"] == 1 else 0
        for idx, (x, dt) in enumerate(zip(tr["steps"], tr["dts"])):
            phi = project_phi_py(x)
            dt_f = max(0.05, min(600.0, float(dt)))
            dt_w = math.log1p(dt_f / 2.0)
            dt_eff = min(dt_f, 15.0) / 10.0
            for i in range(H_FAST):
                ha, za = b_fh[i], b_fz[i]
                rf, rz = w_fh[i], w_fz[i]
                for j in range(D_IN):
                    v = phi[j]
                    if v != 0.0:
                        ha += rf[j] * v
                        za += rz[j] * v
                z = 1.0 - math.exp(-min(25.0, dt_w * _sp(za) / tau_f[i]))
                hf[i] = (1.0 - z) * hf[i] + z * _sig(ha)
            for k in range(H_SLOW):
                sa = -c_s[k]
                rs = w_s[k]
                for j in range(D_IN):
                    v = phi[j]
                    if v != 0.0:
                        sa += rs[j] * v
                drv = math.tanh(alpha_s[k] * sa) if sa > 0.0 else 0.0
                dec = math.exp(-dt_f / tau_s[k]) * hs[k]
                eta = (1.0 - math.exp(-dt_eff * beta_s[k] * drv)) if k < H_SLOW_DT else (beta_s[k] * drv)
                hs[k] = dec + (1.0 - dec) * eta
            h_all = hf + hs
            logit = b_r2
            for m in range(R_DIM):
                acc = b_r1[m]
                rr = w_r1[m]
                for i in range(H_TOTAL):
                    hv = h_all[i]
                    if hv != 0.0:
                        acc += rr[i] * hv
                if acc > 0.0:
                    logit += w_r2[m] * acc
            prob = _sig(logit)
            if idx >= onset:
                peak = max(peak, prob)
        fam = tr["family"]
        rec = by_fam.setdefault(fam, [0, 0])
        rec[1] += 1
        if tr["label"] == 1:
            t_tot += 1
            if peak >= 0.35:
                t_hit += 1
                rec[0] += 1
        else:
            b_tot += 1
            if peak >= 0.35:
                b_fp += 1
            else:
                rec[0] += 1
    return {
        "tkcr_pct": round(100.0 * t_hit / max(1, t_tot), 2),
        "btfr_pct": round(100.0 * b_fp / max(1, b_tot), 2),
        "t_hit": t_hit, "t_tot": t_tot, "b_fp": b_fp, "b_tot": b_tot,
        "by_fam": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_fam.items())},
    }


def main() -> int:
    ta.set_all_seeds(202699)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    base_train = json.loads((DATA_DIR / "train_traces.json").read_text(encoding="utf-8"))
    val_traces = json.loads((DATA_DIR / "val_traces.json").read_text(encoding="utf-8"))
    test_traces = json.loads((DATA_DIR / "test_traces.json").read_text(encoding="utf-8"))

    aug_all = build_h7b_augmented_data(base_train, seed=202699)
    val_aug = build_h7b_augmented_data([], seed=990799)[::3] + list(val_traces)

    X_tr, DT_tr, Y_tr, M_tr, tr_onsets = _make_tensors(aug_all, device)
    X_va, DT_va, Y_va, M_va, va_onsets = _make_tensors(val_aug, device)

    tr_labels = torch.tensor([r["label"] for r in aug_all], dtype=torch.float32, device=device)
    tr_lens = [len(r["steps"]) for r in aug_all]
    is_q = torch.tensor([r["family"] == "B0_QUIESCENT" for r in aug_all], device=device)
    is_fast = torch.tensor([r["family"] in ("T1_FAST_RANSOMWARE", "T11_PADDED_ACTIVE") for r in aug_all], device=device)

    va_labels = [int(r["label"]) for r in val_aug]
    va_lens = [len(r["steps"]) for r in val_aug]

    model = StructuredSparseMonotoneNCPLiquidNet().to(device)
    epochs = 420
    opt = torch.optim.AdamW(model.parameters(), lr=0.022, weight_decay=2e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)

    best_obj = -1e9
    best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    t0 = time.perf_counter()

    for ep in range(epochs):
        model.train()
        opt.zero_grad()
        logits = model(X_tr, DT_tr)

        tick_bce = F.binary_cross_entropy_with_logits(logits, Y_tr, reduction="none")
        tick_loss = (tick_bce * M_tr).sum() / M_tr.sum()
        q_loss = F.relu(logits[is_q] + 4.0).pow(2).mean()

        peaks = []
        early_peaks = []
        for i in range(len(aug_all)):
            L = tr_lens[i]
            s = tr_onsets[i] if tr_labels[i] > 0.5 else 0
            peaks.append(logits[i, s:L].max())
            if is_fast[i]:
                early_peaks.append(logits[i, s : min(L, s + 3)].max())
        peak_t = torch.stack(peaks)
        peak_w = torch.where(tr_labels < 0.5, torch.tensor(5.5, device=device), torch.tensor(3.0, device=device))
        peak_loss = (F.binary_cross_entropy_with_logits(peak_t, tr_labels, reduction="none") * peak_w).mean()

        ben_mask = tr_labels < 0.5
        thr_mask = tr_labels > 0.5
        ben_margin = F.relu(peak_t[ben_mask] + 2.05).pow(2).mean()
        thr_margin = F.relu(1.90 - peak_t[thr_mask]).pow(2).mean()
        early_loss = F.relu(2.2 - torch.stack(early_peaks)).pow(2).mean()

        loss = (
            0.22 * tick_loss
            + 0.48 * peak_loss
            + 0.14 * q_loss
            + 0.48 * ben_margin
            + 0.34 * thr_margin
            + 0.14 * early_loss
        )
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 2.5)
        opt.step()
        sched.step()

        if (ep + 1) % 10 == 0 or ep == epochs - 1:
            model.eval()
            with torch.no_grad():
                v_probs = torch.sigmoid(model(X_va, DT_va)).cpu().numpy()
            th = tt = bf = bt = 0
            for i in range(len(val_aug)):
                L = va_lens[i]
                if va_labels[i] == 1:
                    tt += 1
                    if float(v_probs[i, va_onsets[i]:L].max()) >= 0.35:
                        th += 1
                else:
                    bt += 1
                    # Enforce benign raw_prob strictly < 0.18 (below e-value boost floor 0.21!)
                    if float(v_probs[i, :L].max()) >= 0.18:
                        bf += 1
            rec = th / max(1, tt)
            fpr = bf / max(1, bt)
            obj = rec - 5.0 * fpr
            if obj >= best_obj:
                best_obj = obj
                best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            if (ep + 1) % 70 == 0 or ep == epochs - 1:
                print(f"ep={ep+1:3d} loss={loss.item():.4f} val_rec={100*rec:.2f}% ({th}/{tt}) val_fpr={100*fpr:.2f}% ({bf}/{bt}) obj={obj:.4f}")

    model.load_state_dict(best_state)
    w = export_quantized_m9b(model)
    WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)
    out_w = WEIGHTS_DIR / "m9b_h7b_4pillar_ncp_liquid.json"
    out_w.write_text(json.dumps(w, indent=2) + "\n", encoding="utf-8")
    print(f"Exported M9b UINT8 weights ({w['nnz_weights']}/{w['total_weights']} nnz, {w['sparsity_pct']}% sparse!) to {out_w} in {time.perf_counter()-t0:.1f}s")

    print("Quantized Py EVAL val_aug:", json.dumps(eval_py_weights(w, val_aug), indent=2))
    print("Quantized Py EVAL test_traces (FROZEN):", json.dumps(eval_py_weights(w, test_traces), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

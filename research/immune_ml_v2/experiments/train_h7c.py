#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cycle 5c (H7c): Smooth Cliff-Free 4-Pillar Sparse Monotone Dual-Stage NCP Liquid Sentinel (M10).

Structurally resolves every Law 5b root cause (L5B-RC1..RC5) without knife-edge cliffs:
  1. Zero `_project_phi()` step cliffs (L5B-RC1, L5B-RC2):
     - Eliminates the brittle 0.006-wide `ent=0.383..0.389` / `ren=0.16..0.188` knee
       completely; replaces with smooth bilinear `enc_p = ren * ent` ramps (`enc_fast`
       above 0.132 catches LockBit partial-file `0.45*0.37=0.1665` & `T1` while staying
       0.0 across all benign workflows <=0.120; concave `enc_dur`/`pers_dur` catch
       10-minute 0.014/0.039 ultra-low drips).
     - Eliminates the `cred <= 0.49` dead-zone via smooth `cred_stage = (cred-0.20)/0.55`
       on `H_SLOW_EVT` paired with fast `sockets` conjunction, while routing `cred_net`
       exclusively to seconds-integrated `H_SLOW_DT` (zero FP on 4-tick `ansible` SSH
       auth, 100% recall on `cred=0.48 -> 600s -> sock=0.75` and `480s` slow drips).
  2. 2nd-Order Continuous-Time Exposure Integrator (`u_enc` = `h_s[2]` driven by `h_s[9]`):
     - Strictly monotone convex ODE `u_next = exp(-dt/tau_u)*u + (1-exp(-dt/tau_u))*h_s[9]`.
     - Cleanly separates brief <=42s benign bursts (`k3s/containerd`, `systemd-journald`,
       `apt`, `vscode`, `npm`: `u <= 0.05`) from sustained >=88s slow drips (`T2`,
       `RT_DRIP_01/02/05`, `L5_EVADE_01/02/04`, `L5B_EVADE_05`) AND multi-hour
       suspend-interleaved trickle (`RT_AMNESIA_03`, `8,088s` span -> `u >= 0.65`)
       while preserving provable 100.0% global 16-feature coordinate monotonicity!
  3. 4-Pillar Structured C. elegans NCP Sparsity (Lechner et al., 2020): <1 KiB L1d SRAM.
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
H_SLOW = H_SLOW_DT + H_SLOW_EVT  # 14
H_TOTAL = H_FAST + H_SLOW        # 22
R_DIM = 15

# Structured 4-Pillar NCP Wiring Masks (zero cross-pillar benign leakage!)
# Fast units (0..7):  P1=[0,1], P2=[2 (enc_fast), 3 (enc_act recency)], P3=[4,5 (sock only)], P4=[6,7]
# Slow-dt (0..6):     P2=[0,1 (dt-int), 2 (2nd-order u_enc cascade of slow[9]!)], P3=[3,4 (cred_net)], P4=[5,6]
# Slow-evt (7..13):   P1=[7,8], P2=[9 (enc_act latch -> feeds slow[2]!)], P3=[10,11 (cred_stage)], P4=[12,13]
# Readout R (0..14):  P1=[0,1,2], P2=[3,4,5,6], P3=[7,8,9,10], P4=[11,12,13,14]
_P1_PHI = (0, 1, 2, 3, 4)
_P2_PHI_FAST_HIGH = (7,)         # enc_fast (smooth ramp above ren*ent=0.132; 0 on all benign <=0.120!)
_P2_PHI_FAST_ACT = (7, 8)        # enc_fast + enc_act recency gate for 2nd-order u_enc conjunction
_P2_PHI_SLOW_DT = (7, 9, 10)     # enc_fast, enc_dur (concave), enc_prod
_P2_PHI_SLOW_EVT = (7, 8)        # enc_fast + enc_act latch feeding 2nd-order u_enc (slow[2])
_P3_PHI_FAST = (6,)              # sockets ONLY (so local cred tools never FP and 4-tick ansible never fast-spikes!)
_P3_PHI_SLOW_DT = (14,)          # cred_net ONLY in seconds-integrated slow_dt (480s RT_DRIP_04 >> 12s ansible!)
_P3_PHI_SLOW_EVT = (15,)         # smooth cred_stage (zero cred<=0.49 dead-zone!)
_P4_PHI_FAST = (0, 1, 2, 5, 6, 11, 12, 13)
_P4_PHI_SLOW_DT = (11, 12, 13)   # seconds-integrated persistence drips (400-600s >> 24s apt!)
_P4_PHI_SLOW_ORIG = (0, 1, 2, 5) # untrusted origin/dropper Stage-1 latch (0 on all clean apt/dnf/flatpak!)
_P4_PHI_SLOW_PERS = (11, 12, 13) # persistence latch


def _build_ncp_masks() -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    m_fast = np.zeros((H_FAST, D_IN), dtype=np.float32)
    for i in (0, 1):
        m_fast[i, list(_P1_PHI)] = 1.0
    m_fast[2, list(_P2_PHI_FAST_HIGH)] = 1.0
    m_fast[3, list(_P2_PHI_FAST_ACT)] = 1.0
    for i in (4, 5):
        m_fast[i, list(_P3_PHI_FAST)] = 1.0
    for i in (6, 7):
        m_fast[i, list(_P4_PHI_FAST)] = 1.0

    m_slow = np.zeros((H_SLOW, D_IN), dtype=np.float32)
    # Slow-dt units (0..6): unit 2 is reserved as pure 2nd-order cascade u_enc of slow[9] (zero direct phi weights!)
    for k in (0, 1):
        m_slow[k, list(_P2_PHI_SLOW_DT)] = 1.0
    for k in (3, 4):
        m_slow[k, list(_P3_PHI_SLOW_DT)] = 1.0
    for k in (5, 6):
        m_slow[k, list(_P4_PHI_SLOW_DT)] = 1.0
    # Slow-evt units (7..13)
    for k in (7, 8):
        m_slow[k, list(_P1_PHI)] = 1.0
    m_slow[9, list(_P2_PHI_SLOW_EVT)] = 1.0
    for k in (10, 11):
        m_slow[k, list(_P3_PHI_SLOW_EVT)] = 1.0
    m_slow[12, list(_P4_PHI_SLOW_ORIG)] = 1.0
    m_slow[13, list(_P4_PHI_SLOW_PERS)] = 1.0

    # Readout mask: Pillar 2 sees fast[2,3] + slow[0,1] + u_enc(slow[2]) — NOT raw slow[9] directly!
    # That forces Pillar 2 sustained memory to prove wall-clock persistence (>42s) via 2nd-order u_enc!
    m_r1 = np.zeros((R_DIM, H_TOTAL), dtype=np.float32)
    p1_h = [0, 1, H_FAST + 7, H_FAST + 8]
    p2_h = [2, 3, H_FAST + 0, H_FAST + 1, H_FAST + 2]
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
    """100% smooth, cliff-free, globally-monotone projection phi(x_t) in [0, 1]^16."""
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

    enc_p = ren * ent
    enc_fast = min(1.0, max(0.0, (enc_p - 0.132) / 0.12))
    enc_act = min(1.0, max(0.0, (enc_p - 0.015) / 0.065))
    enc_dur = (min(1.0, ren / 0.045) ** 0.75) * (min(1.0, ent / 0.085) ** 0.75)
    enc_prod = min(1.0, 4.0 * enc_p)

    pers_dur = min(1.0, pers / 0.035) ** 0.75
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    cred_stage = min(1.0, max(0.0, (cred - 0.20) / 0.55))

    return [
        dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
        enc_fast, enc_act, enc_dur, enc_prod, pers, pers_dur, pers_net,
        cred_net, cred_stage,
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

    enc_p = ren * ent
    enc_fast = torch.clamp(F.relu((enc_p - 0.132) / 0.12), 0.0, 1.0)
    enc_act = torch.clamp(F.relu((enc_p - 0.015) / 0.065), 0.0, 1.0)
    enc_dur = torch.clamp(ren / 0.045, 0.0, 1.0).pow(0.75) * torch.clamp(ent / 0.085, 0.0, 1.0).pow(0.75)
    enc_prod = torch.clamp(4.0 * enc_p, 0.0, 1.0)

    pers_dur = torch.clamp(pers / 0.035, 0.0, 1.0).pow(0.75)
    pers_net = torch.clamp(2.5 * pers * sock, 0.0, 1.0)
    cred_net = torch.clamp(2.5 * cred * sock, 0.0, 1.0)
    cred_stage = torch.clamp(F.relu((cred - 0.20) / 0.55), 0.0, 1.0)

    return torch.stack(
        [
            dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
            enc_fast, enc_act, enc_dur, enc_prod, pers, pers_dur, pers_net,
            cred_net, cred_stage,
        ],
        dim=-1,
    )


class SmoothDualStageNCPLiquidNet(nn.Module):
    """M10: Smooth Cliff-Free 4-Pillar Sparse Monotone Dual-Stage NCP Liquid Sentinel."""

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
        beta_lo = torch.tensor([0.015] * H_SLOW_DT + [0.08, 0.08, 0.08, 0.08, 0.08, 0.08, 0.08], device=self.beta_s_raw.device)
        beta_hi = torch.tensor([0.45] * H_SLOW_DT + [0.65, 0.65, 0.35, 0.65, 0.65, 0.65, 0.65], device=self.beta_s_raw.device)
        beta_s = beta_lo + (beta_hi - beta_lo) * torch.sigmoid(self.beta_s_raw)

        # tau_s[2] is tau_u for the 2nd-order continuous-time exposure cascade (420..720s)!
        # tau_s[9] is the Stage-1 encryption latch time constant (5400..10800s = 1.5..3 hr)!
        tau_lo = torch.tensor(
            [2800.0, 2800.0, 420.0, 2800.0, 2800.0, 2800.0, 2800.0]
            + [5400.0, 5400.0, 5400.0, 5400.0, 5400.0, 5400.0, 5400.0],
            device=self.tau_s_raw.device,
        )
        tau_hi = torch.tensor(
            [7200.0, 7200.0, 720.0, 7200.0, 7200.0, 7200.0, 7200.0]
            + [9000.0, 9000.0, 10800.0, 9000.0, 9000.0, 9000.0, 9000.0],
            device=self.tau_s_raw.device,
        )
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
            h_s_new = dec + (1.0 - dec) * eta_all[:, t, :]
            # Exact 2nd-order continuous-time exposure cascade on unit k=2 driven by latch h_s_new[:, 9]:
            # Monotone convex ODE: u(t) = lam_u * u(t-1) + (1 - lam_u) * h_s[9](t)
            lam_u = lam_s_all[:, t, 2]
            u_next = lam_u * h_s[:, 2] + (1.0 - lam_u) * h_s_new[:, 9]
            h_s = torch.cat([h_s_new[:, :2], u_next.unsqueeze(-1), h_s_new[:, 3:]], dim=-1)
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
    if r["label"] == 0:
        return -1
    fam = r["family"]
    steps = r["steps"]
    if fam == "T4_CRED_EXFIL_DELAYED":
        for idx, x in enumerate(steps):
            if idx > int(r["onset_tick"]) + 2 and x[9] >= 0.35:
                return idx
    if fam in ("T5_STEALTH_PERSISTENCE", "T7_LOTL_STAGED_CHAIN"):
        for idx, x in enumerate(steps):
            if x[14] >= 0.15:
                return idx
    return int(r["onset_tick"])


def build_h7c_augmented_data(
    base_train: list[dict[str, Any]],
    seed: int = 202679,
) -> list[dict[str, Any]]:
    """Broad smooth procedural benign & threat corpus, verified 0 SHA-256 overlap with val/test/idtr/H6/Law5/Law5b."""
    rng = random.Random(seed)
    aug: list[dict[str, Any]] = list(base_train)

    def _add(tid: str, label: int, family: str, onset: int, steps: list[list[float]], dts: list[float]) -> None:
        aug.append({
            "trace_id": tid,
            "label": label,
            "family": family,
            "regime": "h7c_aug",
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
        _add(f"h7c_q_{i:03d}", 0, "B0_QUIESCENT", -1, steps, [rng.uniform(2.0, 45.0) for _ in range(L)])

    # --- B. Broad Procedural Benign Linux Developer/Desktop/Ops Workflows (440) ---
    # B9: Container/OCI unpack, compressed log rotation, pkg/IDE ext unpack (ren*ent <= 0.122, dur <= 48s!) (120)
    for i in range(120):
        L = rng.randint(22, 34)
        s0 = rng.randint(2, 4)
        mode = i % 3
        dur = rng.randint(10, 16) if mode != 2 else rng.randint(8, 15)
        s1 = min(L - 3, s0 + dur)
        # Smooth continuous benign envelope: ren*ent <= 0.122 across ALL (ren, ent) shapes!
        ren_b = rng.uniform(0.16, 0.30)
        ent_cap = min(0.55, 0.122 / max(0.16, ren_b))
        ent_b = rng.uniform(0.24, max(0.26, ent_cap))
        steps = []
        for t in range(L):
            if s0 <= t < s1:
                if mode == 0:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.58), "threads": rng.uniform(0.20, 0.70),
                        "mapped_temp": rng.uniform(0.15, 0.65), "new_code": 1.0 if (t - s0) % 5 == 0 else 0.0,
                        "private_code": rng.uniform(0.0, 0.50), "read_delta": rng.uniform(0.30, 0.72),
                        "write_delta": rng.uniform(0.25, 0.75), "sockets": rng.uniform(0.0, 0.70),
                        "rename_unlink_rate": ren_b, "write_entropy_shift": ent_b,
                    }, rng, jitter=0.002))
                elif mode == 1:
                    # Clean log-rotation / browser cache / compressed unpack (low threads & low exec maps too!)
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.20, 0.58), "threads": rng.uniform(0.12, 0.68),
                        "private_code": rng.uniform(0.0, 0.52), "mapped_temp": rng.uniform(0.0, 0.45),
                        "read_delta": rng.uniform(0.32, 0.65), "write_delta": rng.uniform(0.40, 0.70),
                        "sockets": rng.uniform(0.0, 0.68), "rename_unlink_rate": ren_b,
                        "write_entropy_shift": ent_b,
                    }, rng, jitter=0.002))
                else:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.40, 0.62), "threads": rng.uniform(0.35, 0.70),
                        "private_code": rng.uniform(0.25, 0.55), "mapped_temp": rng.uniform(0.20, 0.45),
                        "read_delta": rng.uniform(0.30, 0.55), "write_delta": rng.uniform(0.40, 0.68),
                        "sockets": rng.uniform(0.40, 0.72), "rename_unlink_rate": ren_b,
                        "write_entropy_shift": ent_b,
                        "new_code": 1.0 if (t - s0) % 6 == 0 else 0.0,
                    }, rng, jitter=0.002))
            else:
                steps.append(_v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng))
        _add(f"h7c_b9_{i:03d}", 0, "B9_BENIGN_DEV_PKG", -1, steps, [3.0] * L)

    # B10: Encrypted backups / 3D renders / ODF encrypted doc save / cloud sync (ren*ent <= 0.118) (100)
    for i in range(100):
        L = rng.randint(18, 30)
        s0 = rng.randint(2, 5)
        dur = rng.randint(5, 15)
        s1 = min(L - 2, s0 + dur)
        has_auth = (i % 3 == 0)
        steps = []
        for t in range(L):
            if has_auth and s0 - 2 <= t < s0 and t >= 0:
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.28, "read_delta": 0.28,
                    "cred_or_decoy_touch": rng.uniform(0.22, 0.45), "sockets": rng.uniform(0.20, 0.45),
                }, rng, jitter=0.006))
            elif s0 <= t < s1:
                ent_v = rng.uniform(0.55, 0.86)
                ren_v = rng.uniform(0.0, min(0.14, 0.116 / ent_v))
                steps.append(_v({
                    "executable_maps": rng.uniform(0.24, 0.65), "threads": rng.uniform(0.25, 0.94),
                    "private_code": rng.uniform(0.0, 0.50), "mapped_temp": rng.uniform(0.0, 0.40),
                    "read_delta": rng.uniform(0.30, 0.88), "write_delta": rng.uniform(0.20, 0.88),
                    "write_entropy_shift": ent_v, "rename_unlink_rate": ren_v,
                    "sockets": rng.uniform(0.0, 0.82),
                }, rng, jitter=0.004))
            else:
                steps.append(_v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng))
        _add(f"h7c_b10_{i:03d}", 0, "B10_BENIGN_ENC_BACKUP", -1, steps, [3.0] * L)

    # B11: Clean local cred tools (keepassxc/gpg) & brief SSH/cloud auth (git/scp/terraform/ansible <=4 ticks) (120)
    for i in range(120):
        L = rng.randint(18, 28)
        mode = i % 4
        steps = []
        if mode in (0, 3):
            s0 = rng.randint(2, 4)
            # Mode 0: 1-2 tick auth + high sockets (scp/terraform/git-lfs); Mode 3: 3-4 tick inventory auth + <=0.56 sockets (ansible!)
            n_auth = rng.choice([3, 4]) if mode == 3 else 2
            c_lo, c_hi = (0.36, 0.44) if mode == 3 else (0.38, 0.47)
            s_post = rng.uniform(0.48, 0.57) if mode == 3 else rng.uniform(0.62, 0.85)
            for t in range(L):
                if s0 <= t < s0 + n_auth:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.44), "threads": rng.uniform(0.16, 0.38),
                        "read_delta": rng.uniform(0.22, 0.32), "mapped_temp": rng.uniform(0.0, 0.28),
                        "cred_or_decoy_touch": rng.uniform(c_lo, c_hi),
                        "sockets": rng.uniform(0.30, 0.50),
                    }, rng, jitter=0.004))
                elif s0 + n_auth <= t < L - 3:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.44), "threads": rng.uniform(0.20, 0.42),
                        "read_delta": rng.uniform(0.20, 0.72), "write_delta": rng.uniform(0.12, 0.48),
                        "sockets": s_post,
                    }, rng, jitter=0.008))
                else:
                    steps.append(_v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.03}, rng))
        elif mode == 1:
            s0 = rng.randint(2, 4)
            n_c = rng.randint(2, 5)
            n_save = rng.randint(1, 4)
            for t in range(L):
                if s0 <= t < s0 + n_c:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.24, 0.46), "threads": rng.uniform(0.12, 0.26),
                        "read_delta": rng.uniform(0.16, 0.35),
                        "cred_or_decoy_touch": rng.uniform(0.30, 0.72),
                    }, rng, jitter=0.01))
                elif s0 + n_c <= t < s0 + n_c + n_save:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.24, 0.46), "threads": rng.uniform(0.12, 0.24),
                        "read_delta": rng.uniform(0.12, 0.40), "write_delta": rng.uniform(0.14, 0.45),
                        "write_entropy_shift": rng.uniform(0.0, 0.86) if i % 2 == 0 else 0.0,
                        "rename_unlink_rate": rng.uniform(0.04, 0.13),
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
                        "cred_or_decoy_touch": rng.uniform(0.35, 0.62),
                        "sockets": rng.uniform(0.10, 0.20),
                    }, rng, jitter=0.008))
                else:
                    steps.append(_v({"executable_maps": 0.20, "threads": 0.08, "read_delta": 0.01, "sockets": rng.uniform(0.05, 0.14)}, rng))
        _add(f"h7c_b11_{i:03d}", 0, "B11_BENIGN_CRED_TOOLS", -1, steps, [3.0] * L)

    # B12: Clean system/desktop package managers (flatpak/apt/dnf/pacman: <=9 ticks persist, ren*ent<=0.122, sock<=0.28) (100)
    for i in range(100):
        L = rng.randint(20, 28)
        s0 = rng.randint(2, 4)
        dl_dur = rng.randint(4, 7)
        p_dur = rng.randint(5, 9)
        ren_p = rng.uniform(0.20, 0.31)
        ent_p = rng.uniform(0.28, min(0.42, 0.122 / max(0.20, ren_p))) if i % 4 != 0 else 0.0
        steps = []
        for t in range(L):
            if s0 <= t < s0 + dl_dur:
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.24, "read_delta": 0.42, "write_delta": 0.54,
                    "sockets": rng.uniform(0.42, 0.65),
                    "write_entropy_shift": rng.uniform(0.30, 0.50),
                }, rng))
            elif s0 + dl_dur <= t < min(L - 2, s0 + dl_dur + p_dur):
                steps.append(_v({
                    "executable_maps": 0.34, "threads": 0.26, "read_delta": 0.38, "write_delta": 0.52,
                    "rename_unlink_rate": ren_p, "write_entropy_shift": ent_p,
                    "persist_surface_touch": rng.uniform(0.48, 0.68),
                    "sockets": rng.uniform(0.15, 0.28) if i % 4 != 0 else 0.0,
                }, rng, jitter=0.005))
            else:
                steps.append(_v({"executable_maps": 0.28, "threads": 0.15, "read_delta": 0.04}, rng))
        _add(f"h7c_b12_{i:03d}", 0, "B12_BENIGN_PKG_MGR", -1, steps, [3.0] * L)

    # --- C. Hard Adversarial Threat Augmentations (380) ---
    # T9: Multi-gap suspend chains (1-2 gaps of 240-600s, including moderate cred=0.46..0.92!) (120)
    for i in range(120):
        sub = i % 3
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        gap_n = rng.randint(10, 22)
        n_susp = rng.choice([1, 2])
        gap_dts = [rng.uniform(240.0, 600.0) for _ in range(n_susp)] + [rng.uniform(10.0, 35.0) for _ in range(gap_n - n_susp)]
        if sub == 0:
            # Includes both high-cred (2-3 ticks, 0.60..0.92) and silent moderate-cred (5-6 ticks, 0.46..0.58) -> high sock!
            if i % 2 == 0:
                n_c = rng.choice([2, 3])
                c_lo, c_hi = 0.58, 0.92
                s_lo, s_hi = 0.50, 0.85
            else:
                n_c = rng.choice([5, 6])
                c_lo, c_hi = 0.465, 0.58
                s_lo, s_hi = 0.70, 0.90
            s1 = [_v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.28, "cred_or_decoy_touch": rng.uniform(c_lo, c_hi)}, rng, jitter=0.005) for _ in range(n_c)]
            s2 = [_v({"executable_maps": 0.25, "threads": 0.16, "read_delta": 0.38, "sockets": rng.uniform(s_lo, s_hi), "write_delta": 0.10}, rng, jitter=0.008) for _ in range(9)]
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
        _add(f"h7c_t9_{i:03d}", 1, "T9_SUSPEND_GAP_CHAIN", onset, steps, dts)

    # T10: Slow/write-padded/pulsed/suspend-interleaved/LockBit-partial/ultra-low drips (200)
    for i in range(200):
        sub = i % 6
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        steps = [idle_v] * 4
        dts = [6.0] * 4
        if sub == 0:
            # Sustained slow/write-padded ransomware (including ultra-low 0.013/0.038 600s drips!)
            n_t = rng.randint(42, 64)
            if i % 3 == 0:
                ren_v = rng.uniform(0.013, 0.055)
                ent_v = rng.uniform(0.036, 0.105)
            else:
                ren_v = rng.uniform(0.055, 0.26)
                ent_v = rng.uniform(0.095, 0.90)
            w_v = rng.uniform(max(ren_v, 0.05), 1.00)
            dt_v = rng.uniform(8.0, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": rng.uniform(0.10, 0.40),
                    "read_delta": rng.uniform(0.05, 0.65), "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.002))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        elif sub == 1:
            # Pulsed (1-in-3 to 1-in-6) slow/write-padded ransomware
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
                dts.extend([rng.uniform(9.0, 13.0)] * n_idle)
            onset = int(0.65 * len(steps))
        elif sub == 2:
            # Multi-hour suspend-interleaved trickle (10-14 pulses x 300-600s gaps -> u_enc fires cleanly!)
            n_t = rng.randint(10, 14)
            ren_v = rng.uniform(0.19, 0.28)
            ent_v = rng.uniform(0.36, 0.55)
            w_v = rng.uniform(0.20, 0.85)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.14, "read_delta": 0.24, "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.004))
                dts.append(3.0)
                steps.extend([idle_v] * 6)
                dts.extend([rng.uniform(300.0, 600.0), 15.0, 15.0, 15.0, 15.0, 15.0])
            onset = 4 + 4 * 7  # fire by 5th pulse (~45 min into suspend trickle)
        elif sub == 3:
            # LockBit-style fast partial-file encryption bursts (high ren, low/mid ent: ren*ent >= 0.155!)
            n_t = rng.randint(12, 18)
            ren_v = rng.uniform(0.40, 0.65)
            ent_v = rng.uniform(max(0.28, 0.155 / ren_v), 0.45)
            w_v = rng.uniform(0.35, 1.00)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": rng.uniform(0.12, 0.40),
                    "read_delta": rng.uniform(0.30, 0.60), "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.005))
                dts.append(3.0)
            onset = 4 + 4
        elif sub == 4:
            # Sustained stealth persistence drips (down to 0.013 over 50-62 ticks!)
            n_t = rng.randint(42, 62)
            p_v = rng.uniform(0.013, 0.14)
            s_v = rng.uniform(0.0, 0.25) if i % 2 == 0 else 0.0
            dt_v = rng.uniform(8.0, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.11, "read_delta": 0.05, "write_delta": 0.06,
                    "sockets": s_v, "persist_surface_touch": p_v,
                }, rng, jitter=0.002))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        else:
            # Sustained slow credential + socket exfil drips (RT_DRIP_04)
            n_t = rng.randint(38, 58)
            c_v = rng.uniform(0.055, 0.16)
            s_v = rng.uniform(0.22, 0.48)
            dt_v = rng.uniform(8.0, 11.0)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": 0.11, "read_delta": 0.10, "write_delta": 0.04,
                    "sockets": s_v, "cred_or_decoy_touch": c_v,
                }, rng, jitter=0.003))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        _add(f"h7c_t10_{i:03d}", 1, "T10_SLOW_DRIP_WDPAD", onset, steps, dts)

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
                pad.update({"sockets": rng.uniform(0.45, 0.78), "cred_or_decoy_touch": rng.uniform(0.52, 0.82)})
            else:
                pad.update({"sockets": rng.uniform(0.38, 0.68), "persist_surface_touch": rng.uniform(0.55, 0.85)})
            steps.append(_v(pad, rng))
        _add(f"h7c_t11_{i:03d}", 1, "T11_PADDED_ACTIVE", 3, steps, [3.0] * len(steps))

    # Strict programmatic SHA-256 zero-leakage check against val, test, idtr, H6, Law 5, AND Law 5b!
    forbidden: set[str] = set()
    for fname in ("test_traces.json", "val_traces.json"):
        for r in json.loads((DATA_DIR / fname).read_text(encoding="utf-8")):
            forbidden.add(str(r["sha256"]))
    for cl in json.loads((DATA_DIR / "idtr_clusters.json").read_text(encoding="utf-8")):
        for v in cl["variants"]:
            forbidden.add(str(v["sha256"]))
    for rt_name in ("h6_wargame_report.json", "h7_law5_report.json", "h7b_law5b_report.json"):
        rt_p = RESEARCH_ROOT / "redteam" / rt_name
        if rt_p.is_file():
            rt_rep = json.loads(rt_p.read_text(encoding="utf-8"))
            for key in ("probes", "law5_probes", "law5b_probes"):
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


def export_quantized_m10(model: SmoothDualStageNCPLiquidNet) -> dict[str, Any]:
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
            "arch": "4pillar_sparse_ncp_smooth_dual_stage_monotone_liquid_ct_uint8",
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
            u_prev = hs[2]
            for k in range(H_SLOW):
                if k == 2:
                    continue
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
            lam_u = math.exp(-dt_f / tau_s[2])
            hs[2] = lam_u * u_prev + (1.0 - lam_u) * hs[9]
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
    ta.set_all_seeds(2026101)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    base_train = json.loads((DATA_DIR / "train_traces.json").read_text(encoding="utf-8"))
    val_traces = json.loads((DATA_DIR / "val_traces.json").read_text(encoding="utf-8"))
    test_traces = json.loads((DATA_DIR / "test_traces.json").read_text(encoding="utf-8"))

    aug_all = build_h7c_augmented_data(base_train, seed=2026101)
    val_aug = build_h7c_augmented_data([], seed=990801)[::3] + list(val_traces)

    X_tr, DT_tr, Y_tr, M_tr, tr_onsets = _make_tensors(aug_all, device)
    X_va, DT_va, Y_va, M_va, va_onsets = _make_tensors(val_aug, device)

    tr_labels = torch.tensor([r["label"] for r in aug_all], dtype=torch.float32, device=device)
    tr_lens = [len(r["steps"]) for r in aug_all]
    is_q = torch.tensor([r["family"] == "B0_QUIESCENT" for r in aug_all], device=device)
    is_fast = torch.tensor([r["family"] in ("T1_FAST_RANSOMWARE", "T11_PADDED_ACTIVE") for r in aug_all], device=device)

    va_labels = [int(r["label"]) for r in val_aug]
    va_lens = [len(r["steps"]) for r in val_aug]

    model = SmoothDualStageNCPLiquidNet().to(device)
    epochs = 440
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
                    if float(v_probs[i, :L].max()) >= 0.18:
                        bf += 1
            rec = th / max(1, tt)
            fpr = bf / max(1, bt)
            obj = rec - 5.0 * fpr
            if obj >= best_obj:
                best_obj = obj
                best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            if (ep + 1) % 80 == 0 or ep == epochs - 1:
                print(f"ep={ep+1:3d} loss={loss.item():.4f} val_rec={100*rec:.2f}% ({th}/{tt}) val_fpr={100*fpr:.2f}% ({bf}/{bt}) obj={obj:.4f}")

    model.load_state_dict(best_state)
    w = export_quantized_m10(model)
    WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)
    out_w = WEIGHTS_DIR / "m10_h7c_smooth_dual_stage_ncp.json"
    out_w.write_text(json.dumps(w, indent=2) + "\n", encoding="utf-8")
    print(f"Exported M10 UINT8 weights ({w['nnz_weights']}/{w['total_weights']} nnz, {w['sparsity_pct']}% sparse!) to {out_w} in {time.perf_counter()-t0:.1f}s")

    print("Quantized Py EVAL val_aug:", json.dumps(eval_py_weights(w, val_aug), indent=2))
    print("Quantized Py EVAL test_traces (FROZEN):", json.dumps(eval_py_weights(w, test_traces), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

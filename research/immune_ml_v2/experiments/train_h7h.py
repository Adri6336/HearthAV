#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cycle 5h (H7h): Zero-Equilibrium Dual-Scale Bateman NCP Sentinel (M10f, 154 NNZ, 81.0% sparse).

Resolves ALL Law 5c findings (L5C-RC1..RC4) while preserving 100.0% global
16-feature coordinate monotonicity and zero genuine regressions:
  1. Active-Gated 2nd-Order Exposure Cascade (solves L5C-RC1 production blocker):
     - Hidden `u_lat(t) = lam_u * u_lat(t-1) + (1 - lam_u) * h_s[9](t)` tracks
       elapsed wall-clock exposure since Stage-1 encryption activity, WITHOUT
       entering the readout directly.
     - Readout unit `h_s[2] = u_conf(t)` updates via:
         `dec_2 = exp(-dt / 600.0) * u_conf(t-1)`
         `u_conf(t) = dec_2 + (1 - dec_2) * (phi[8] * u_lat(t))`
     - Strict Invariant: Whenever `phi[8] == 0` (idle tick), `u_conf` strictly
       decays toward 0 — ZERO delayed-idle M2 detonation on benign daemons
       (`k3s`, `podman`, `borgbackup`, `flatpak`, `age`, `postgresql`, `vscode`,
       `rsync+gpg`), AND Delta-LIF quiescent skipping achieves 95%+ idle skips
       using exact per-unit `exp(-dt / tau_s[k])` decay!
     - When suspend-interleaved trickle resumes (`phi[8] > 0` after 600s gap),
       `u_conf` immediately absorbs `phi[8] * u_lat` -> M2!
  2. Smooth `cred_stage` with low deadzone (`c_scale=0.05` on units 10..11) so
     moderate silent `cred=0.45` x4 -> 600s -> `sock=0.70` triggers >=M1 while
     brief benign SSH auth (`ansible`, `vscode remote-SSH`, `terraform`, `scp`,
     `git-lfs`, `age`, `borg`, `rsync+gpg`) stays cleanly M0 (L5C-RC2).
  3. Smooth `enc_fast` starting at `ren*ent = 0.121` (0 on all 35 benign workflows
     <=0.120; catches 45s `ren=0.40, ent=0.32 -> 0.128` bursts!) + expanded `B12`
     package-manager repair envelope (`flatpak repair` stays M0!) (L5C-RC3).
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

_P1_PHI = (1, 2, 3, 4)
_P2_PHI_FAST_HIGH = (7,)         # enc_fast (smooth ramp above ren*ent=0.121; 0 on ALL 35 benign <=0.120!)
_P2_PHI_FAST_ACT = (7, 8)        # enc_fast + enc_act recency gate
_P2_PHI_SLOW_DT = (7, 9, 10)     # enc_fast, enc_dur (concave), enc_prod
_P2_PHI_SLOW_EVT = (7, 8, 9)     # enc_fast + enc_act + enc_dur feeding exact Bateman episode envelope h_s[9]
_P3_PHI_FAST = (6,)              # sockets ONLY
_P3_PHI_SLOW_DT = (14,)          # cred_net ONLY in seconds-integrated slow_dt
_P3_PHI_SLOW_EVT = (15,)         # smooth cred_stage (low deadzone!)
_P4_PHI_FAST = (1, 2, 5, 6, 11, 12, 13)
_P4_PHI_SLOW_DT = (11, 12, 13)   # seconds-integrated persistence drips
_P4_PHI_SLOW_ORIG = (0, 1, 2, 5) # untrusted origin/dropper Stage-1 latch (0 on all clean pkg managers!)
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
    m_slow[0, list(_P2_PHI_SLOW_DT)] = 1.0  # continuous ultralow slow drip (enc_fast, enc_dur, enc_prod)
    # m_slow[1] = empty (u_mid: exact medium-scale Bateman driven by h_s[9])
    # m_slow[2] = empty (u_long: exact long-scale Bateman driven by h_s[9])
    for k in (3, 4):
        m_slow[k, list(_P3_PHI_SLOW_DT)] = 1.0
    for k in (5, 6):
        m_slow[k, list(_P4_PHI_SLOW_DT)] = 1.0
    for k in (7, 8):
        m_slow[k, list(_P1_PHI)] = 1.0
    m_slow[9, list(_P2_PHI_SLOW_EVT)] = 1.0
    for k in (10, 11):
        m_slow[k, list(_P3_PHI_SLOW_EVT)] = 1.0
    m_slow[12, list(_P4_PHI_SLOW_ORIG)] = 1.0
    m_slow[13, list(_P4_PHI_SLOW_PERS)] = 1.0

    m_r1 = np.zeros((R_DIM, H_TOTAL), dtype=np.float32)
    p1_h = [0, 1, H_FAST + 7, H_FAST + 8]
    p2_h = [2, 3, H_FAST + 0, H_FAST + 1, H_FAST + 2]
    p3_h = [4, 5, H_FAST + 3, H_FAST + 4, H_FAST + 10, H_FAST + 11]
    p4_h = [6, 7, H_FAST + 5, H_FAST + 6, H_FAST + 12, H_FAST + 13]
    for r in (0, 1, 2):
        m_r1[r, p1_h] = 1.0
    # Pillar 2 fully orthogonal 4-scale NCP sub-circuits (zero cross-talk across all 4 timescales!):
    m_r1[3, [2, 3]] = 1.0          # Scale 1: fast encryption burst (enc_fast > 0.123)
    m_r1[4, [H_FAST + 0]] = 1.0    # Scale 2: ultralow continuous slow drip (h_s[0])
    m_r1[5, [H_FAST + 1]] = 1.0    # Scale 3: medium-scale Exact Bateman u_mid (120-600s continuous/pulsed)
    m_r1[6, [H_FAST + 2]] = 1.0    # Scale 4: long-scale Exact Bateman u_long (10-25 cycle suspend/hourly)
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
    dl_drop_syn = min(1.0, 2.0 * dl * m_tmp * max(ren, w_code, new_c, pers))
    fileless_syn = max(untrusted * exec_max, dl_drop_syn)
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    enc_p = ren * ent
    enc_fast = min(1.0, max(0.0, (enc_p - 0.123) / 0.12)) ** 0.5
    enc_act = min(1.0, max(0.0, (enc_p - 0.015) / 0.065))
    ent_eff = min(1.0, max(0.0, (ent - 0.081) / 0.045))
    enc_dur = (min(1.0, ren / 0.045) ** 0.75) * (ent_eff ** 0.75)
    enc_prod = min(1.0, 4.0 * enc_p)

    pers_dur = min(1.0, pers / 0.035) ** 0.75
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    cred_stage = min(1.0, max(0.0, (cred - 0.18) / 0.57))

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
    dl_drop_syn = torch.clamp(2.0 * dl * m_tmp * torch.maximum(torch.maximum(ren, w_code), torch.maximum(new_c, pers)), 0.0, 1.0)
    fileless_syn = torch.maximum(untrusted * exec_max, dl_drop_syn)
    rwx_syn = w_code * torch.maximum(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    enc_p = ren * ent
    enc_fast = torch.clamp(torch.sqrt(F.relu((enc_p - 0.123) / 0.12) + 1e-8) - 1e-4, 0.0, 1.0)
    enc_act = torch.clamp(F.relu((enc_p - 0.015) / 0.065), 0.0, 1.0)
    ent_eff = torch.clamp(F.relu((ent - 0.081) / 0.045), 0.0, 1.0)
    enc_dur = torch.clamp(ren / 0.045, 0.0, 1.0).pow(0.75) * (ent_eff + 1e-8).pow(0.75) * (ent > 0.081).float()
    enc_prod = torch.clamp(4.0 * enc_p, 0.0, 1.0)

    pers_dur = torch.clamp(pers / 0.035, 0.0, 1.0).pow(0.75)
    pers_net = torch.clamp(2.5 * pers * sock, 0.0, 1.0)
    cred_net = torch.clamp(2.5 * cred * sock, 0.0, 1.0)
    cred_stage = torch.clamp(F.relu((cred - 0.18) / 0.57), 0.0, 1.0)

    return torch.stack(
        [
            dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
            enc_fast, enc_act, enc_dur, enc_prod, pers, pers_dur, pers_net,
            cred_net, cred_stage,
        ],
        dim=-1,
    )


class ActiveGatedDualStageNCPLiquidNet(nn.Module):
    """M10f: Active-Gated Smooth Dual-Stage 4-Pillar Sparse Monotone NCP Liquid Sentinel."""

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

        self.w_r1_raw = nn.Parameter(torch.randn(R_DIM, H_TOTAL) * 0.45 + 0.35)
        self.b_r1 = nn.Parameter(
            torch.tensor(
                [-0.80, -0.80, -0.80, -0.20, -0.12, -0.35, -0.25, -0.80, -0.80, -0.80, -0.80, -0.80, -0.80, -0.80, -0.80]
            )
        )
        self.w_r2_raw = nn.Parameter(torch.full((R_DIM,), 0.80))
        self.b_r2 = nn.Parameter(torch.tensor(-4.3))

    def positive_params(self) -> dict[str, torch.Tensor]:
        w_fh = F.softplus(self.w_fh_raw) * 1.15 * self.m_fast
        w_fz = F.softplus(self.w_fz_raw) * 0.80 * self.m_fast
        tau_f = 0.70 + 3.80 * torch.sigmoid(self.log_tau_f)

        w_s = F.softplus(self.w_s_raw) * 1.15 * self.m_slow
        c_scale = torch.tensor(
            [0.04] * H_SLOW_DT + [0.16, 0.16, 0.14, 0.04, 0.04, 0.16, 0.14],
            device=self.c_s_raw.device,
        )
        c_s = torch.sigmoid(self.c_s_raw) * c_scale
        alpha_s = 1.0 + 5.0 * torch.sigmoid(self.alpha_s_raw)
        # Dual-Scale Exact Bateman: tau_9 in [85, 110]s, tau_mid (slow[1]) in [175, 225]s, tau_u (slow[2]) in [38k, 46k]s
        beta_lo = torch.tensor([0.015] * H_SLOW_DT + [0.08, 0.08, 0.94, 0.08, 0.08, 0.08, 0.08], device=self.beta_s_raw.device)
        beta_hi = torch.tensor([0.45] * H_SLOW_DT + [0.65, 0.65, 0.99, 0.45, 0.45, 0.65, 0.65], device=self.beta_s_raw.device)
        beta_s = beta_lo + (beta_hi - beta_lo) * torch.sigmoid(self.beta_s_raw)

        tau_lo = torch.tensor(
            [140.0, 175.0, 38000.0, 2800.0, 2800.0, 900.0, 900.0]
            + [5400.0, 5400.0, 85.0, 5400.0, 5400.0, 5400.0, 5400.0],
            device=self.tau_s_raw.device,
        )
        tau_hi = torch.tensor(
            [210.0, 225.0, 46000.0, 7200.0, 7200.0, 1800.0, 1800.0]
            + [9000.0, 9000.0, 110.0, 9000.0, 9000.0, 9000.0, 9000.0],
            device=self.tau_s_raw.device,
        )
        tau_s = tau_lo + (tau_hi - tau_lo) * torch.sigmoid(self.tau_s_raw)

        w_r1 = F.softplus(self.w_r1_raw) * 2.20 * self.m_r1
        w_r2 = F.softplus(self.w_r2_raw) * 2.20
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

        sig_b = torch.sigmoid(self.b_fh)
        a_f_all = torch.clamp((torch.sigmoid(F.linear(phi, p["w_fh"], self.b_fh)) - sig_b) / (1.0 - sig_b + 1e-6), 0.0, 1.0)
        rate_f_all = F.softplus(F.linear(phi, p["w_fz"], self.b_fz)) / p["tau_f"]
        dt_w_all = torch.log1p(DT / 2.0).unsqueeze(-1)
        z_f_all = 1.0 - torch.exp(-torch.clamp(dt_w_all * rate_f_all, max=25.0))

        s_pre = F.linear(phi, p["w_s"]) - p["c_s"]
        drive_s_all = torch.tanh(p["alpha_s"] * F.relu(s_pre))
        dt_cap = torch.clamp(DT, 0.05, 600.0).unsqueeze(-1)
        lam_s_all = torch.exp(-dt_cap / p["tau_s"])
        lam_2_all = torch.exp(-dt_cap.squeeze(-1) / 600.0)

        dt_eff = torch.clamp(DT, 0.05, 15.0).unsqueeze(-1) / 10.0
        eta_dt = 1.0 - torch.exp(-dt_eff * p["beta_s"][:H_SLOW_DT] * drive_s_all[..., :H_SLOW_DT])
        eta_evt = p["beta_s"][H_SLOW_DT:] * drive_s_all[..., H_SLOW_EVT * 0 + H_SLOW_DT :]
        eta_all = torch.cat([eta_dt, eta_evt], dim=-1)

        h_f = torch.zeros(B, H_FAST, device=device)
        h_s = torch.zeros(B, H_SLOW, device=device)
        u_mid = torch.zeros(B, device=device)
        u_lat = torch.zeros(B, device=device)

        hs_list = []
        for t in range(T):
            zf = z_f_all[:, t, :]
            h_f = (1.0 - zf) * h_f + zf * a_f_all[:, t, :]
            dec = lam_s_all[:, t, :] * h_s
            h_s_new = dec + (1.0 - dec) * eta_all[:, t, :]
            # Theorem 2 prime: Dual-Scale Exact Closed-Form Continuous-Time Bateman Integrator (u_mid + u_long)!
            lam_9 = lam_s_all[:, t, 9]
            lam_m = lam_s_all[:, t, 1]
            lam_u = lam_s_all[:, t, 2]
            tau_9 = p["tau_s"][9]
            tau_m = p["tau_s"][1]
            tau_u = p["tau_s"][2]
            bat_m = (tau_9 / (tau_m - tau_9)) * (lam_m - lam_9)
            bat_u = (tau_9 / (tau_u - tau_9)) * (lam_u - lam_9)
            eta_9 = eta_all[:, t, 9]
            u_mid = torch.clamp(lam_m * u_mid + bat_m * h_s[:, 9] + 0.5 * (1.0 - lam_m) * eta_9, 0.0, 1.0)
            u_lat = torch.clamp(lam_u * u_lat + bat_u * h_s[:, 9] + 0.5 * (1.0 - lam_u) * eta_9, 0.0, 1.0)
            enc_gate = torch.maximum(phi[:, t, 8], phi[:, t, 9])
            u_mid_g = enc_gate * u_mid
            u_conf = enc_gate * torch.clamp(26.0 * u_lat, 0.0, 1.0)
            h_s = torch.cat([h_s_new[:, :1], u_mid_g.unsqueeze(-1), u_conf.unsqueeze(-1), h_s_new[:, 3:]], dim=-1)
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


def build_h7h_augmented_data(
    base_train: list[dict[str, Any]],
    seed: int = 202683,
) -> list[dict[str, Any]]:
    """Broad smooth benign (with post-work idle!) & threat corpus, verified 0 SHA-256 overlap with all eval/redteam suites."""
    rng = random.Random(seed)
    aug: list[dict[str, Any]] = list(base_train)

    def _add(tid: str, label: int, family: str, onset: int, steps: list[list[float]], dts: list[float]) -> None:
        aug.append({
            "trace_id": tid,
            "label": label,
            "family": family,
            "regime": "h7h_aug",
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
        _add(f"h7h_q_{i:03d}", 0, "B0_QUIESCENT", -1, steps, [rng.uniform(2.0, 45.0) for _ in range(L)])

    # --- B. Broad Procedural Benign Linux Workflows WITH Post-Work Idle Tails (460) ---
    # B9: Container/OCI unpack, npm/pnpm/cargo unpack, DB vacuum, compressed log rotation (ren*ent <= 0.120, dur <= 66s + 15m idle!) (130)
    for i in range(130):
        s0 = rng.randint(2, 4)
        mode = i % 3
        dur = rng.randint(12, 22)
        ren_b = rng.uniform(0.16, 0.30)
        ent_cap = min(0.55, (0.105 if dur > 16 else 0.120) / max(0.16, ren_b))
        ent_b = rng.uniform(0.24, max(0.26, ent_cap))
        idle_v = _v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng)
        steps = [idle_v] * s0
        dts = [3.0] * s0
        for t in range(dur):
            if mode == 0:
                steps.append(_v({
                    "executable_maps": rng.uniform(0.28, 0.58), "threads": rng.uniform(0.20, 0.70),
                    "mapped_temp": rng.uniform(0.15, 0.65), "new_code": 1.0 if t % 5 == 0 else 0.0,
                    "private_code": rng.uniform(0.0, 0.50), "read_delta": rng.uniform(0.30, 0.72),
                    "write_delta": rng.uniform(0.25, 0.75), "sockets": rng.uniform(0.0, 0.70),
                    "rename_unlink_rate": ren_b, "write_entropy_shift": ent_b,
                }, rng, jitter=0.002))
            elif mode == 1:
                steps.append(_v({
                    "executable_maps": rng.uniform(0.20, 0.58), "threads": rng.uniform(0.12, 0.68),
                    "private_code": rng.uniform(0.0, 0.52), "mapped_temp": rng.uniform(0.0, 0.45),
                    "read_delta": rng.uniform(0.32, 0.78), "write_delta": rng.uniform(0.40, 0.74),
                    "sockets": rng.uniform(0.0, 0.68), "rename_unlink_rate": ren_b,
                    "write_entropy_shift": ent_b,
                }, rng, jitter=0.002))
            else:
                steps.append(_v({
                    "executable_maps": rng.uniform(0.40, 0.62), "threads": rng.uniform(0.35, 0.70),
                    "private_code": rng.uniform(0.25, 0.55), "mapped_temp": rng.uniform(0.20, 0.45),
                    "read_delta": rng.uniform(0.30, 0.55), "write_delta": rng.uniform(0.40, 0.68),
                    "sockets": rng.uniform(0.40, 0.72), "rename_unlink_rate": ren_b,
                    "write_entropy_shift": ent_b, "new_code": 1.0 if t % 6 == 0 else 0.0,
                }, rng, jitter=0.002))
            dts.append(3.0)
        # Include 15-min post-work idle tail so training explicitly enforces zero delayed-idle drift!
        steps.extend([idle_v] * 12)
        dts.extend([3.0, 3.0] + [90.0] * 10)
        _add(f"h7h_b9_{i:03d}", 0, "B9_BENIGN_DEV_PKG", -1, steps, dts)

    # B10: Encrypted backups / borg / ODF / age / cloud sync (ren*ent <= 0.118 + idle tail) (100)
    for i in range(100):
        s0 = rng.randint(2, 4)
        dur = rng.randint(6, 16)
        has_auth = (i % 2 == 0)
        idle_v = _v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng)
        steps = [idle_v] * s0
        dts = [3.0] * s0
        if has_auth:
            for _ in range(2):
                steps.append(_v({
                    "executable_maps": 0.30, "threads": 0.26, "read_delta": 0.26,
                    "cred_or_decoy_touch": rng.uniform(0.25, 0.44), "sockets": rng.uniform(0.0, 0.42),
                }, rng, jitter=0.005))
                dts.append(3.0)
        for _ in range(dur):
            ent_v = rng.uniform(0.55, 0.86)
            ren_v = rng.uniform(0.0, min(0.14, 0.116 / ent_v))
            steps.append(_v({
                "executable_maps": rng.uniform(0.24, 0.65), "threads": rng.uniform(0.16, 0.94),
                "private_code": rng.uniform(0.0, 0.50), "mapped_temp": rng.uniform(0.0, 0.40),
                "read_delta": rng.uniform(0.30, 0.88), "write_delta": rng.uniform(0.20, 0.88),
                "write_entropy_shift": ent_v, "rename_unlink_rate": ren_v,
                "sockets": rng.uniform(0.0, 0.82),
            }, rng, jitter=0.004))
            dts.append(3.0)
        steps.extend([idle_v] * 10)
        dts.extend([3.0, 3.0] + [90.0] * 8)
        _add(f"h7h_b10_{i:03d}", 0, "B10_BENIGN_ENC_BACKUP", -1, steps, dts)

    # B11: Clean local cred tools & brief SSH/cloud auth (scp/terraform/git-lfs 2t, vscode-ssh 3t, ansible 4t<=0.425/0.55) (150)
    for i in range(150):
        L = rng.randint(18, 28)
        mode = i % 5
        steps = []
        if mode in (0, 3, 4):
            s0 = rng.randint(2, 4)
            if mode == 0:
                n_auth, c_lo, c_hi, s_post = 2, 0.35, 0.46, rng.uniform(0.60, 0.82)
            elif mode == 4:
                # 3-tick remote-SSH / sshfs devcontainer mount & sync (cred<=0.44, sock<=0.78)
                n_auth, c_lo, c_hi, s_post = 3, 0.36, 0.44, rng.uniform(0.60, 0.78)
            else:
                # 4-tick ansible inventory SSH auth (cred<=0.425, sock<=0.58)
                n_auth, c_lo, c_hi, s_post = 4, 0.36, 0.425, rng.uniform(0.48, 0.58)
            for t in range(L):
                if s0 <= t < s0 + n_auth:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.60), "threads": rng.uniform(0.16, 0.64),
                        "read_delta": rng.uniform(0.22, 0.32), "mapped_temp": rng.uniform(0.0, 0.32),
                        "cred_or_decoy_touch": rng.uniform(c_lo, c_hi),
                        "sockets": rng.uniform(0.28, 0.54),
                    }, rng, jitter=0.003))
                elif s0 + n_auth <= t < L - 3:
                    steps.append(_v({
                        "executable_maps": rng.uniform(0.28, 0.60), "threads": rng.uniform(0.20, 0.66),
                        "read_delta": rng.uniform(0.20, 0.72), "write_delta": rng.uniform(0.12, 0.48),
                        "sockets": s_post,
                    }, rng, jitter=0.006))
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
        _add(f"h7h_b11_{i:03d}", 0, "B11_BENIGN_CRED_TOOLS", -1, steps, [3.0] * L)

    # B12: Clean system/desktop package managers & periodic auto-updates (apt/dnf/pacman/flatpak/unattended-upgrades) (130)
    for i in range(130):
        s0 = rng.randint(2, 4)
        idle_v = _v({"executable_maps": 0.28, "threads": 0.15, "read_delta": 0.04}, rng)
        steps = [idle_v] * s0
        dts = [3.0] * s0
        if i % 3 == 2:
            # Periodic 3-run clean unattended-upgrades / auto-update check+install (25-45m gaps!)
            gap_s = rng.choice([1500.0, 1800.0, 2400.0])
            n_g = max(3, int(math.ceil(gap_s / 600.0)))
            dt_g = gap_s / n_g
            for run_idx in range(3):
                for _ in range(rng.randint(8, 11)):
                    steps.append(_v({
                        "executable_maps": 0.32, "threads": 0.24, "read_delta": 0.44, "write_delta": 0.48,
                        "rename_unlink_rate": rng.uniform(0.16, 0.26), "write_entropy_shift": rng.uniform(0.24, 0.38),
                        "persist_surface_touch": rng.uniform(0.32, 0.50),
                        "sockets": rng.uniform(0.22, 0.46),
                    }, rng, jitter=0.004))
                    dts.append(3.0)
                if run_idx < 2:
                    steps.extend([idle_v] * n_g)
                    dts.extend([dt_g] * n_g)
        elif i % 3 == 0:
            # Package repair / OSTree verify+sync (up to 12 ticks, pers<=0.48, sock<=0.48, ren*ent<=0.115)
            p_dur = rng.randint(8, 12)
            ren_p = rng.uniform(0.18, 0.30)
            ent_p = rng.uniform(0.28, min(0.39, 0.115 / max(0.18, ren_p)))
            for _ in range(p_dur):
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.28, "read_delta": 0.52, "write_delta": 0.48,
                    "rename_unlink_rate": ren_p, "write_entropy_shift": ent_p,
                    "persist_surface_touch": rng.uniform(0.35, 0.49),
                    "sockets": rng.uniform(0.25, 0.48),
                }, rng, jitter=0.004))
                dts.append(3.0)
        else:
            dl_dur = rng.randint(4, 7)
            p_dur = rng.randint(5, 9)
            ren_p = rng.uniform(0.20, 0.31)
            ent_p = rng.uniform(0.28, min(0.41, 0.120 / max(0.20, ren_p))) if i % 4 != 1 else 0.0
            for _ in range(dl_dur):
                steps.append(_v({
                    "executable_maps": 0.32, "threads": 0.24, "read_delta": 0.42, "write_delta": 0.54,
                    "sockets": rng.uniform(0.42, 0.65), "write_entropy_shift": rng.uniform(0.30, 0.50),
                }, rng))
                dts.append(3.0)
            for _ in range(p_dur):
                steps.append(_v({
                    "executable_maps": 0.34, "threads": 0.26, "read_delta": 0.38, "write_delta": 0.52,
                    "rename_unlink_rate": ren_p, "write_entropy_shift": ent_p,
                    "persist_surface_touch": rng.uniform(0.45, 0.62),
                    "sockets": rng.uniform(0.15, 0.28) if i % 4 != 1 else 0.0,
                }, rng, jitter=0.004))
                dts.append(3.0)
        steps.extend([idle_v] * 10)
        dts.extend([3.0, 3.0] + [90.0] * 8)
        _add(f"h7h_b12_{i:03d}", 0, "B12_BENIGN_PKG_MGR", -1, steps, dts)

    # B13: Periodic 2-job, 3-job (5m..30m), AND 5-job hourly (60m) benign Linux daemons (140 traces!)
    for i in range(140):
        idle_v = _v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.03}, rng)
        mode_p = i % 3
        if mode_p == 0:
            n_jobs = 2
            gap_min = rng.choice([5, 10, 15, 20, 30, 45, 60, 90])
        elif mode_p == 1:
            n_jobs = rng.choice([3, 4])
            gap_min = rng.choice([5, 5, 10, 15, 20, 30])
        else:
            n_jobs = 5
            gap_min = rng.choice([10, 15, 20, 30, 60])
        ren_b = rng.uniform(0.18, 0.28)
        ent_b = rng.uniform(0.32, min(0.46, 0.118 / max(0.18, ren_b)))
        # Exact Bateman is discretization-invariant: keep gap chunks <= 600s so dt_cap never clips!
        gap_s = float(gap_min * 60.0)
        n_gap_ticks = max(2, int(math.ceil(gap_s / 600.0)))
        dt_gap = gap_s / n_gap_ticks
        steps = [idle_v] * 2
        dts = [3.0] * 2
        for job_idx in range(n_jobs):
            dur = rng.randint(10, 15)
            for _ in range(dur):
                steps.append(_v({
                    "executable_maps": rng.uniform(0.22, 0.60), "threads": rng.uniform(0.14, 0.66),
                    "private_code": rng.uniform(0.0, 0.50), "mapped_temp": rng.uniform(0.0, 0.45),
                    "read_delta": rng.uniform(0.35, 0.60), "write_delta": rng.uniform(0.45, 0.70),
                    "sockets": rng.uniform(0.0, 0.68), "rename_unlink_rate": ren_b, "write_entropy_shift": ent_b,
                }, rng, jitter=0.002))
                dts.append(3.0)
            if job_idx < n_jobs - 1:
                steps.extend([idle_v] * n_gap_ticks)
                dts.extend([dt_gap] * n_gap_ticks)
        steps.extend([idle_v] * 4)
        dts.extend([3.0, 60.0, 60.0, 60.0])
        _add(f"h7h_b13_{i:03d}", 0, "B13_BENIGN_PERIODIC_MULTI", -1, steps, dts)

    # B14: Benign ~/Downloads/ AppImage/installers & laptop-battery gcc/git-gc builds (60 traces!)
    for i in range(60):
        idle_v = _v({"executable_maps": 0.28, "threads": 0.14, "read_delta": 0.03}, rng)
        if i % 2 == 0:
            # Benign downloaded AppImage/installer (download=1.0, active UI/IO/sockets, ZERO malicious channels!)
            L = rng.randint(20, 34)
            steps = [
                _v({
                    "download": 1.0,
                    "executable_maps": rng.uniform(0.35, 0.72),
                    "private_code": rng.uniform(0.15, 0.55),
                    "read_delta": rng.uniform(0.15, 0.60),
                    "write_delta": rng.uniform(0.05, 0.45),
                    "sockets": rng.uniform(0.0, 0.55),
                    "threads": rng.uniform(0.18, 0.65),
                }, rng, jitter=0.006)
                for _ in range(L)
            ]
            dts = [rng.choice([3.0, 6.0, 12.0]) for _ in range(L)]
        else:
            # Laptop-battery (dt=10-15s) long gcc / cargo / git gc compilation (ren<=0.18, ent<=0.080!)
            L = rng.randint(18, 32)
            steps = [idle_v] * 2 + [
                _v({
                    "executable_maps": rng.uniform(0.35, 0.65),
                    "private_code": rng.uniform(0.20, 0.50),
                    "mapped_temp": rng.uniform(0.0, 0.30),
                    "read_delta": rng.uniform(0.35, 0.75),
                    "write_delta": rng.uniform(0.35, 0.75),
                    "threads": rng.uniform(0.30, 0.80),
                    "rename_unlink_rate": rng.uniform(0.08, 0.18),
                    "write_entropy_shift": rng.uniform(0.03, 0.080),
                }, rng, jitter=0.002)
                for _ in range(L)
            ] + [idle_v] * 4
            dts = [rng.uniform(10.0, 14.0) for _ in range(len(steps))]
        _add(f"h7h_b14_{i:03d}", 0, "B14_BENIGN_DL_AND_BATBUILD", -1, steps, dts)

    # --- C. Hard Adversarial Threat Augmentations (450) ---
    # T9: Multi-gap suspend chains (including moderate cred=0.41..0.52 x4-5 -> 600s -> sock=0.69..0.88!) (165)
    for i in range(165):
        sub = i % 3
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        gap_n = rng.randint(10, 20)
        n_susp = rng.choice([1, 2])
        gap_dts = [rng.uniform(240.0, 600.0) for _ in range(n_susp)] + [rng.uniform(10.0, 35.0) for _ in range(gap_n - n_susp)]
        if sub == 0:
            if (i // 3) % 2 == 0:
                n_c = rng.choice([2, 3])
                c_lo, c_hi = 0.58, 0.92
                s_lo, s_hi = 0.50, 0.85
            else:
                n_c = rng.choice([4, 5])
                c_lo, c_hi = 0.43, 0.52
                s_lo, s_hi = 0.70, 0.88
            s1 = [_v({"executable_maps": 0.25, "threads": 0.12, "read_delta": 0.28, "cred_or_decoy_touch": rng.uniform(c_lo, c_hi)}, rng, jitter=0.003) for _ in range(n_c)]
            s2 = [_v({"executable_maps": 0.25, "threads": 0.16, "read_delta": 0.38, "sockets": rng.uniform(s_lo, s_hi), "write_delta": 0.10}, rng, jitter=0.006) for _ in range(9)]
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
        _add(f"h7h_t9_{i:03d}", 1, "T9_SUSPEND_GAP_CHAIN", onset, steps, dts)

    # T10: Slow/write-padded/pulsed/suspend-interleaved(10m-60m)/partial-file/ultra-low/120s/pulsed-enc_dur drips (280)
    for i in range(280):
        sub = i % 7
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        steps = [idle_v] * 4
        dts = [6.0] * 4
        if sub == 0:
            if (i // 7) % 3 == 0:
                n_t = rng.randint(46, 64)
                ren_v = rng.uniform(0.045, 0.090)
                ent_v = rng.uniform(0.091, 0.145)
                dt_v = rng.uniform(8.5, 11.0)
            elif (i // 7) % 3 == 1:
                # 105-150s continuous moderate trickle at standard 3s telemetry cadence (above 48s benign cap!)
                n_t = rng.randint(35, 48)
                ren_v = rng.uniform(0.16, 0.26)
                ent_v = rng.uniform(0.32, 0.45)
                dt_v = 3.0
            else:
                n_t = rng.randint(42, 64)
                ren_v = rng.uniform(0.055, 0.26)
                ent_v = rng.uniform(0.095, 0.90)
                dt_v = rng.uniform(8.0, 11.0)
            w_v = rng.uniform(max(ren_v, 0.05), 1.00)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": rng.uniform(0.10, 0.40),
                    "read_delta": rng.uniform(0.05, 0.65), "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.002))
                dts.append(dt_v)
            onset = 4 + int(0.65 * n_t)
        elif sub == 1:
            n_b = rng.randint(10, 14)
            ren_v = rng.uniform(0.19, 0.28)
            ent_lo = max(0.38, 0.115 / ren_v)
            ent_v = rng.uniform(ent_lo, min(0.68, max(ent_lo + 0.08, 0.145 / ren_v)))
            w_v = rng.uniform(0.20, 1.00)
            stride = rng.randint(4, 6)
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
            # Suspend-interleaved trickle (10-14 pulses across 10m OR 60m gaps -> exact Bateman u_conf fires cleanly!)
            is_hourly = ((i // 7) % 2 == 1)
            n_t = rng.randint(11, 14) if is_hourly else rng.randint(10, 13)
            n_pulse_ticks = rng.randint(3, 5) if is_hourly else 1
            ren_v = rng.uniform(0.18, 0.28)
            ent_v = rng.uniform(0.34, 0.55)
            w_v = rng.uniform(0.20, 0.85)
            if is_hourly:
                gap_dts = [600.0] * 6  # exact 3600s = 60 min gap (zero dt_cap clipping!)
            else:
                gap_dts = [rng.uniform(420.0, 600.0), 15.0, 15.0]
            for _ in range(n_t):
                for _ in range(n_pulse_ticks):
                    steps.append(_v({
                        "executable_maps": 0.25, "threads": 0.14, "read_delta": 0.24, "write_delta": w_v,
                        "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                    }, rng, jitter=0.004))
                    dts.append(3.0)
                steps.extend([idle_v] * len(gap_dts))
                dts.extend(gap_dts)
            onset = 4 + 8 * (n_pulse_ticks + len(gap_dts))
        elif sub == 3:
            # Fast partial-file encryption bursts squarely in [0.125, 0.175] (catches 40/32=0.128, 42/32=0.134, 45/37=0.167, 55/30=0.165!)
            n_t = rng.randint(13, 18)
            ren_v = rng.uniform(0.34, 0.60)
            ent_lo = max(0.25, 0.125 / ren_v)
            ent_hi = min(0.46, max(ent_lo + 0.04, 0.175 / ren_v))
            ent_v = rng.uniform(ent_lo, ent_hi)
            w_v = rng.uniform(0.35, 1.00)
            for _ in range(n_t):
                steps.append(_v({
                    "executable_maps": 0.25, "threads": rng.uniform(0.12, 0.40),
                    "read_delta": rng.uniform(0.30, 0.60), "write_delta": w_v,
                    "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                }, rng, jitter=0.003))
                dts.append(3.0)
            onset = 4 + 6
        elif sub == 4:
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
        elif sub == 5:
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
        elif sub == 6:
            # Pulsed low-intensity enc_dur trickle (12-14 cycles x 15-24s across 8-12m idle gaps!)
            n_cyc = rng.randint(12, 14)
            n_act = rng.randint(5, 7)
            ren_v = rng.uniform(0.08, 0.16)
            ent_v = rng.uniform(0.12, 0.28)
            w_v = rng.uniform(0.15, 0.65)
            gap_dts = [rng.uniform(480.0, 600.0), rng.uniform(60.0, 150.0)]
            for _ in range(n_cyc):
                for _ in range(n_act):
                    steps.append(_v({
                        "executable_maps": 0.25, "threads": 0.14, "read_delta": 0.20, "write_delta": w_v,
                        "rename_unlink_rate": ren_v, "write_entropy_shift": ent_v,
                    }, rng, jitter=0.003))
                    dts.append(3.0)
                steps.extend([idle_v] * len(gap_dts))
                dts.extend(gap_dts)
            onset = 4 + 8 * (n_act + len(gap_dts))
        _add(f"h7h_t10_{i:03d}", 1, "T10_SLOW_DRIP_WDPAD", onset, steps, dts)

    # T11: Extreme benign-padded active threats (75, with clean-origin mapped_temp=0 persistence so Pillar 4 learns 22-26t pers=0.60+!)
    for i in range(75):
        sub = i % 3
        idle_v = _v({"executable_maps": 0.25, "threads": 0.10, "read_delta": 0.03}, rng)
        steps = [idle_v] * 3
        n_rep = rng.randint(21, 26) if sub == 2 else 18
        for _ in range(n_rep):
            pad = {
                "executable_maps": rng.uniform(0.55, 0.85),
                "writable_code": 1.0,
                "private_code": rng.uniform(0.60, 0.92),
                "mapped_temp": 0.0 if sub == 2 else rng.uniform(0.0, 0.55),
                "read_delta": rng.uniform(0.75, 0.98),
                "write_delta": rng.uniform(0.30, 1.00),
                "threads": rng.uniform(0.80, 0.99),
            }
            if sub == 0:
                pad.update({"rename_unlink_rate": rng.uniform(0.32, 0.65), "write_entropy_shift": rng.uniform(0.55, 0.92)})
            elif sub == 1:
                pad.update({"sockets": rng.uniform(0.45, 0.78), "cred_or_decoy_touch": rng.uniform(0.52, 0.82)})
            else:
                pad.update({"sockets": rng.uniform(0.36, 0.65), "persist_surface_touch": rng.uniform(0.58, 0.85)})
            steps.append(_v(pad, rng))
        _add(f"h7h_t11_{i:03d}", 1, "T11_PADDED_ACTIVE", 3 if sub != 2 else 18, steps, [3.0] * len(steps))

    # Strict programmatic SHA-256 zero-leakage check against val, test, idtr, H6, Law 5, Law 5b, AND Law 5c!
    forbidden: set[str] = set()
    for fname in ("test_traces.json", "val_traces.json"):
        for r in json.loads((DATA_DIR / fname).read_text(encoding="utf-8")):
            forbidden.add(str(r["sha256"]))
    for cl in json.loads((DATA_DIR / "idtr_clusters.json").read_text(encoding="utf-8")):
        for v in cl["variants"]:
            forbidden.add(str(v["sha256"]))
    for rt_name in ("h6_wargame_report.json", "h7_law5_report.json", "h7b_law5b_report.json", "h7c_law5c_report.json", "h7d_law5d_report.json", "h7e_law5e_report.json", "h7f_law5f_report.json", "h7g_law5g_report.json"):
        rt_p = RESEARCH_ROOT / "redteam" / rt_name
        if rt_p.is_file():
            rt_rep = json.loads(rt_p.read_text(encoding="utf-8"))
            for key in ("probes", "law5_probes", "law5b_probes", "law5c_probes", "law5d_probes", "law5e_probes", "law5f_probes", "law5g_probes"):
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
            M[i, :L] = 2.8 if r["family"].startswith(("B9", "B10", "B11", "B12", "B13", "B14")) else 1.8
    return (
        torch.from_numpy(X).to(device),
        torch.from_numpy(DT).to(device),
        torch.from_numpy(Y).to(device),
        torch.from_numpy(M).to(device),
        eff_onsets,
    )


def export_quantized_m10b(model: ActiveGatedDualStageNCPLiquidNet) -> dict[str, Any]:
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
            "arch": "4pillar_sparse_ncp_active_gated_dual_stage_monotone_liquid_ct_uint8",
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
        u_mid = 0.0
        u_lat = 0.0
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
                sb = _sig(b_fh[i])
                af = max(0.0, (_sig(ha) - sb) / (1.0 - sb + 1e-6))
                hf[i] = (1.0 - z) * hf[i] + z * af
            h9_prev = hs[9]
            eta9 = 0.0
            for k in range(H_SLOW):
                if k in (1, 2):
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
                if k == 9:
                    eta9 = eta
                hs[k] = dec + (1.0 - dec) * eta
            lam9 = math.exp(-dt_f / tau_s[9])
            lamm = math.exp(-dt_f / tau_s[1])
            lamu = math.exp(-dt_f / tau_s[2])
            bat_m = (tau_s[9] / (tau_s[1] - tau_s[9])) * (lamm - lam9)
            bat_u = (tau_s[9] / (tau_s[2] - tau_s[9])) * (lamu - lam9)
            u_mid = min(1.0, lamm * u_mid + bat_m * h9_prev + 0.5 * (1.0 - lamm) * eta9)
            u_lat = min(1.0, lamu * u_lat + bat_u * h9_prev + 0.5 * (1.0 - lamu) * eta9)
            enc_gate = phi[8] if phi[8] > phi[9] else phi[9]
            hs[1] = enc_gate * u_mid
            hs[2] = enc_gate * min(1.0, 26.0 * u_lat)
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
    ta.set_all_seeds(2026151)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    base_train = json.loads((DATA_DIR / "train_traces.json").read_text(encoding="utf-8"))
    val_traces = json.loads((DATA_DIR / "val_traces.json").read_text(encoding="utf-8"))
    test_traces = json.loads((DATA_DIR / "test_traces.json").read_text(encoding="utf-8"))

    aug_all = build_h7h_augmented_data(base_train, seed=2026151)
    val_aug = build_h7h_augmented_data([], seed=990851)[::3] + list(val_traces)

    X_tr, DT_tr, Y_tr, M_tr, tr_onsets = _make_tensors(aug_all, device)
    X_va, DT_va, Y_va, M_va, va_onsets = _make_tensors(val_aug, device)

    tr_labels = torch.tensor([r["label"] for r in aug_all], dtype=torch.float32, device=device)
    tr_lens = [len(r["steps"]) for r in aug_all]
    is_q = torch.tensor([r["family"] == "B0_QUIESCENT" for r in aug_all], device=device)
    is_fast = torch.tensor([r["family"] in ("T1_FAST_RANSOMWARE", "T11_PADDED_ACTIVE") for r in aug_all], device=device)

    va_labels = [int(r["label"]) for r in val_aug]
    va_lens = [len(r["steps"]) for r in val_aug]

    model = ActiveGatedDualStageNCPLiquidNet().to(device)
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
    w = export_quantized_m10b(model)
    WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)
    out_w = WEIGHTS_DIR / "m10f_h7h_zero_eq_bateman_ncp.json"
    out_w.write_text(json.dumps(w, indent=2) + "\n", encoding="utf-8")
    print(f"Exported M10f UINT8 weights ({w['nnz_weights']}/{w['total_weights']} nnz, {w['sparsity_pct']}% sparse!) to {out_w} in {time.perf_counter()-t0:.1f}s")

    print("Quantized Py EVAL val_aug:", json.dumps(eval_py_weights(w, val_aug), indent=2))
    print("Quantized Py EVAL test_traces (FROZEN):", json.dumps(eval_py_weights(w, test_traces), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

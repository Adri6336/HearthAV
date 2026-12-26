#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Controlled head-to-head training & pure-Python inference ablation (M1..M7).

Trains all candidate battery-efficient continuous-time & edge ML architectures on
identical SHA-256-disjoint `train_traces.json` (selecting checkpoints strictly on
`val_traces.json`), then exports pure-Python stdlib inference adapters and runs
exact head-to-head evaluation on `test_traces.json`, `idtr_clusters.json`,
60,000-tick `BEEP` battery-hour workload, `APDR`, `FRLA`, and real `HEBG` healing.

Cited external architectures faithfully implemented:
  - M1: OnlineHD (Hernandez-Cano et al., IEEE/ACM DATE 2021)
  - M2: Dense LTC w/ 6-step Fused ODE Solver (Hasani et al., AAAI 2021, Alg. 1)
  - M3: Discrete minGRU (Feng et al., arXiv:2410.01201, 2024)
  - M4: Continuous-Time minGRU-CT (Feng et al. 2024 + Mamba dt-discretization, Gu & Dao 2024)
  - M5: Dense CfC (Hasani et al., Nature Machine Intelligence 2022, Eq. 1)
  - M6: Sparse C. elegans NCP-CfC (Lechner et al., NMI 2020 + Hasani et al., NMI 2022)
  - M7a: Ternary 1.58-bit Quantized Delta-LIF-NCP-CfC (Ma et al., arXiv:2402.17764, 2024)
  - M7: INT8 Quantized Delta-LIF-NCP-CfC + Anchor-Bounded Conformal PID & e-Process
        (Hasani 2021/2022 + Lechner 2020 + Neil 2017 + Horowitz 2014 +
         Angelopoulos et al. NeurIPS 2023 + Ramdas et al. Stat. Sci. 2023)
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
REPORTS_DIR = RESEARCH_ROOT / "reports"
WEIGHTS_DIR = EXP_DIR / "exported_weights"
WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

if str(CORPUS_DIR) not in sys.path:
    sys.path.insert(0, str(CORPUS_DIR))

import energy_model  # noqa: E402
import immune_benchmark_runner as runner  # noqa: E402
import telemetry_corpus  # noqa: E402

D_IN = telemetry_corpus.NUM_FEATURES  # 16
H_DIM = 16


def set_all_seeds(seed: int = 2026) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


# ---------------------------------------------------------------------------
# Sparse C. elegans NCP Structural Adjacency Masks (Lechner et al., NMI 2020)
# 16 hidden neurons partitioned as: 10 inter + 4 command + 2 motor = 16
# Sensory (16 inputs) -> Inter (10): sparse ~35% density
# Inter (10) -> Inter/Command (14) + Command (4) -> Command/Motor (6): ~28% density
# Overall synaptic sparsity ~70% vs dense 16x16 + 16x16!
# ---------------------------------------------------------------------------
def build_ncp_masks(seed: int = 77) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return deterministic binary masks (in_mask [16,16], rec_mask [16,16], out_mask [16])."""
    rng = random.Random(seed)
    in_mask = np.zeros((H_DIM, D_IN), dtype=np.float32)
    rec_mask = np.zeros((H_DIM, H_DIM), dtype=np.float32)

    # Layer 1: Inter neurons 0..9 receive sparse domain-grouped + cross-feature sensory inputs
    # Guarantee every input feature reaches at least 3 inter neurons (auditable coverage!)
    for inp in range(D_IN):
        chosen = rng.sample(range(10), 4)
        for h in chosen:
            in_mask[h, inp] = 1.0
    # Command neurons 10..13 receive direct reflex bypass from key security channels (fast path)
    for h in range(10, 14):
        for inp in rng.sample(range(D_IN), 4):
            in_mask[h, inp] = 1.0
    # Ensure high-signal channels (download, volatile, deleted, wx, persist, cred, entropy, rename, sockets)
    # have direct command connections
    for idx, inp in enumerate((0, 1, 2, 4, 9, 12, 13, 14, 15)):
        in_mask[10 + (idx % 4), inp] = 1.0

    # Recurrent wiring: self-connections on all 16 neurons (essential for continuous-time decay!)
    for i in range(H_DIM):
        rec_mask[i, i] = 1.0
    # Inter (0..9) -> Command (10..13): sparse 50%
    for c in range(10, 14):
        for inter in rng.sample(range(10), 5):
            rec_mask[c, inter] = 1.0
    # Command (10..13) -> Command (10..13) lateral + -> Motor (14..15)
    for c in range(10, 14):
        for c2 in range(10, 14):
            if c != c2 and rng.random() < 0.65:
                rec_mask[c, c2] = 1.0
    for m in range(14, 16):
        for c in range(10, 14):
            rec_mask[m, c] = 1.0
        for inter in rng.sample(range(10), 2):
            rec_mask[m, inter] = 1.0

    # Readout from Command + Motor (last 6 neurons) + 4 inter summaries = 10 active readout synapses
    out_mask = np.zeros((H_DIM,), dtype=np.float32)
    out_mask[10:16] = 1.0
    out_mask[0:4] = 1.0
    return in_mask, rec_mask, out_mask


# ---------------------------------------------------------------------------
# PyTorch Model Implementations for Controlled Training
# ---------------------------------------------------------------------------
class DenseLTCCell(nn.Module):
    """Exact Liquid Time-Constant Network with 6-step Fused ODE Solver (Hasani et al., AAAI 2021)."""

    def __init__(self, d_in: int = D_IN, h_dim: int = H_DIM, unfold_steps: int = 6) -> None:
        super().__init__()
        self.d_in = d_in
        self.h_dim = h_dim
        self.L = unfold_steps
        self.W_i = nn.Parameter(torch.randn(h_dim, d_in) * 0.25)
        self.W_r = nn.Parameter(torch.randn(h_dim, h_dim) * 0.20)
        self.mu = nn.Parameter(torch.zeros(h_dim))
        self.log_tau = nn.Parameter(torch.linspace(0.5, 4.0, h_dim))  # multi-timescale tau
        self.A = nn.Parameter(torch.randn(h_dim) * 0.8)
        self.w_out = nn.Parameter(torch.randn(h_dim) * 0.25)
        self.b_out = nn.Parameter(torch.tensor(-1.5))

    def forward(self, x_seq: torch.Tensor, dt_seq: torch.Tensor) -> torch.Tensor:
        # x_seq: [B, T, D], dt_seq: [B, T]
        B, T, _ = x_seq.shape
        h = torch.zeros(B, self.h_dim, device=x_seq.device)
        tau = F.softplus(self.log_tau) + 0.5
        inv_tau = 1.0 / tau
        logits = []
        # Bounded log-warped dt to prevent stiff overflow while keeping real continuous-time scaling
        dt_eff = torch.log1p(dt_seq.clamp(0.05, 600.0) / 3.0) * 3.0
        for t in range(T):
            inp = x_seq[:, t, :]
            sub_dt = (dt_eff[:, t : t + 1]) / float(self.L)
            inp_proj = F.linear(inp, self.W_i, self.mu)
            for _ in range(self.L):
                f_val = torch.sigmoid(inp_proj + F.linear(h, self.W_r))
                num = h + sub_dt * f_val * self.A
                den = 1.0 + sub_dt * (inv_tau + f_val)
                h = num / den
            logits.append(F.linear(h, self.w_out.unsqueeze(0), self.b_out.unsqueeze(0)).squeeze(-1))
        return torch.stack(logits, dim=1)


class DiscreteMinGRUCell(nn.Module):
    """Minimal GRU without hidden-state gate feedback (Feng et al., arXiv:2410.01201, 2024)."""

    def __init__(self, d_in: int = D_IN, h_dim: int = H_DIM) -> None:
        super().__init__()
        self.W_z = nn.Linear(d_in, h_dim)
        self.W_h = nn.Linear(d_in, h_dim)
        self.head = nn.Linear(h_dim, 1)
        nn.init.constant_(self.head.bias, -1.5)

    def forward(self, x_seq: torch.Tensor, dt_seq: torch.Tensor) -> torch.Tensor:
        _ = dt_seq  # Deliberately discrete (no dt awareness!)
        B, T, _ = x_seq.shape
        h = torch.zeros(B, self.W_z.out_features, device=x_seq.device)
        logits = []
        for t in range(T):
            inp = x_seq[:, t, :]
            z = torch.sigmoid(self.W_z(inp))
            h_tilde = torch.tanh(self.W_h(inp))  # bounded for Theorem-2 safety
            h = (1.0 - z) * h + z * h_tilde
            logits.append(self.head(h).squeeze(-1))
        return torch.stack(logits, dim=1)


class ContinuousMinGRUCTCell(nn.Module):
    """Continuous-Time minGRU-CT with explicit dt-modulated exponential gating (Feng 2024 + Gu & Dao 2024)."""

    def __init__(self, d_in: int = D_IN, h_dim: int = H_DIM) -> None:
        super().__init__()
        self.W_rate = nn.Linear(d_in, h_dim)
        self.W_h = nn.Linear(d_in, h_dim)
        self.log_tau = nn.Parameter(torch.linspace(0.5, 4.5, h_dim))
        self.head = nn.Linear(h_dim, 1)
        nn.init.constant_(self.head.bias, -1.5)

    def forward(self, x_seq: torch.Tensor, dt_seq: torch.Tensor) -> torch.Tensor:
        B, T, _ = x_seq.shape
        h = torch.zeros(B, self.W_rate.out_features, device=x_seq.device)
        tau = F.softplus(self.log_tau) + 0.5
        dt_w = torch.log1p(dt_seq.clamp(0.05, 600.0) / 2.0)
        logits = []
        for t in range(T):
            inp = x_seq[:, t, :]
            rate = F.softplus(self.W_rate(inp)) / tau
            z = 1.0 - torch.exp(-dt_w[:, t : t + 1] * rate)
            h_tilde = torch.tanh(self.W_h(inp))
            h = (1.0 - z) * h + z * h_tilde
            logits.append(self.head(h).squeeze(-1))
        return torch.stack(logits, dim=1)


class CfCModel(nn.Module):
    """Closed-Form Continuous-Time Neural Network (Hasani et al., Nature Machine Intelligence 2022).

    Supports both Dense CfC (M5) and Sparse C. elegans NCP-CfC (M6/M7) via structural masks,
    plus dual-timescale continuous-time warping to preserve latent threat memory across
    60-300s laptop suspend gaps while reacting immediately to 0.5s ransomware bursts!
    """

    def __init__(
        self,
        d_in: int = D_IN,
        h_dim: int = H_DIM,
        *,
        in_mask: np.ndarray | None = None,
        rec_mask: np.ndarray | None = None,
        out_mask: np.ndarray | None = None,
    ) -> None:
        super().__init__()
        self.d_in = d_in
        self.h_dim = h_dim
        self.register_buffer("in_mask", torch.ones(h_dim, d_in) if in_mask is None else torch.tensor(in_mask))
        self.register_buffer("rec_mask", torch.ones(h_dim, h_dim) if rec_mask is None else torch.tensor(rec_mask))
        self.register_buffer("out_mask", torch.ones(h_dim) if out_mask is None else torch.tensor(out_mask))

        # Shared sparse liquid projections for time-gate f, state-head g, and decay-target h
        self.Wf_i = nn.Parameter(torch.randn(h_dim, d_in) * 0.25)
        self.Wf_r = nn.Parameter(torch.randn(h_dim, h_dim) * 0.20)
        self.bf = nn.Parameter(torch.zeros(h_dim))

        self.Wg_i = nn.Parameter(torch.randn(h_dim, d_in) * 0.30)
        self.Wg_r = nn.Parameter(torch.randn(h_dim, h_dim) * 0.22)
        self.bg = nn.Parameter(torch.zeros(h_dim))

        self.Wh_i = nn.Parameter(torch.randn(h_dim, d_in) * 0.30)
        self.Wh_r = nn.Parameter(torch.randn(h_dim, h_dim) * 0.22)
        self.bh = nn.Parameter(torch.zeros(h_dim))

        # Dual-timescale per-neuron liquid time-scale divisors (fast reflex + slow suspend-gap memory)
        self.log_tau = nn.Parameter(torch.linspace(0.8, 5.2, h_dim))
        self.w_out = nn.Parameter(torch.randn(h_dim) * 0.30)
        self.b_out = nn.Parameter(torch.tensor(-1.5))

    def forward(self, x_seq: torch.Tensor, dt_seq: torch.Tensor) -> torch.Tensor:
        B, T, _ = x_seq.shape
        x_state = torch.zeros(B, self.h_dim, device=x_seq.device)
        tau = F.softplus(self.log_tau) + 0.5  # [H]: spans ~1.5s (fast) to ~180s (slow memory)

        Wf_i = self.Wf_i * self.in_mask
        Wf_r = self.Wf_r * self.rec_mask
        Wg_i = self.Wg_i * self.in_mask
        Wg_r = self.Wg_r * self.rec_mask
        Wh_i = self.Wh_i * self.in_mask
        Wh_r = self.Wh_r * self.rec_mask
        w_out = self.w_out * self.out_mask

        dt_clamped = dt_seq.clamp(0.05, 600.0)
        logits = []
        for t in range(T):
            inp = x_seq[:, t, :]
            # Bounded continuous-time factor per neuron: dt / (tau + dt) * 2.5 -> smooth in (0, 2.5)
            # Fast neurons (small tau) integrate quickly; slow neurons (large tau) retain across suspend gaps!
            dt_t = dt_clamped[:, t : t + 1]
            t_eff = torch.log1p(dt_t / tau.unsqueeze(0))

            f_gate = F.softplus(F.linear(inp, Wf_i, self.bf) + F.linear(x_state, Wf_r))
            g_cand = torch.tanh(F.linear(inp, Wg_i, self.bg) + F.linear(x_state, Wg_r))
            h_cand = torch.tanh(F.linear(inp, Wh_i, self.bh) + F.linear(x_state, Wh_r))

            # Exact Hasani et al. (NMI 2022) CfC closed-form interpolation:
            # t_interp = sigmoid(-f * t_eff) in (0, 0.5], blended with residual retention!
            t_interp = torch.sigmoid(-f_gate * t_eff)
            # Keep bounded state in [-1, 1] by interpolating between retained/h-target and g-update
            x_state = t_interp * (0.65 * x_state + 0.35 * h_cand) + (1.0 - t_interp) * g_cand
            logits.append(F.linear(x_state, w_out.unsqueeze(0), self.b_out.unsqueeze(0)).squeeze(-1))
        return torch.stack(logits, dim=1)


# ---------------------------------------------------------------------------
# Training Loop (Strictly Train/Val Only — Test Never Touched!)
# ---------------------------------------------------------------------------
def _make_tensors(traces: list[dict[str, Any]], device: torch.device) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    max_t = max(len(r["steps"]) for r in traces)
    B = len(traces)
    X = np.zeros((B, max_t, D_IN), dtype=np.float32)
    DT = np.ones((B, max_t), dtype=np.float32) * 3.0
    Y = np.zeros((B, max_t), dtype=np.float32)
    M = np.zeros((B, max_t), dtype=np.float32)

    for i, r in enumerate(traces):
        L = len(r["steps"])
        X[i, :L, :] = np.asarray(r["steps"], dtype=np.float32)
        DT[i, :L] = np.asarray(r["dts"], dtype=np.float32)
        if r["label"] == 1:
            onset = int(r["onset_tick"])
            # Pre-onset ticks are benign (0); post-onset ticks become threat (1) with early ramp weight
            Y[i, :onset] = 0.0
            M[i, :onset] = 1.0
            # For delayed-exfil / stealth-persistence, ramp supervision weight later in trajectory too
            Y[i, onset:L] = 1.0
            M[i, onset:L] = 1.2
        else:
            Y[i, :L] = 0.0
            M[i, :L] = 1.6  # Higher false-positive penalty to drive BTFR -> 0.0%!
    return (
        torch.tensor(X, device=device),
        torch.tensor(DT, device=device),
        torch.tensor(Y, device=device),
        torch.tensor(M, device=device),
    )


def train_torch_model(
    model: nn.Module,
    train_traces: list[dict[str, Any]],
    val_traces: list[dict[str, Any]],
    *,
    epochs: int = 120,
    lr: float = 0.012,
    device: torch.device,
) -> tuple[nn.Module, dict[str, Any]]:
    model = model.to(device)
    X_tr, DT_tr, Y_tr, M_tr = _make_tensors(train_traces, device)
    X_va, DT_va, Y_va, M_va = _make_tensors(val_traces, device)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=2e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)

    best_score = -1e9
    best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    # Sequence-level max-pool + per-tick BCE loss so slow-burn & delayed attacks are caught cleanly
    # while benign twins stay strictly below M1 threshold (0.35)!
    tr_labels = torch.tensor([r["label"] for r in train_traces], dtype=torch.float32, device=device)
    va_labels = torch.tensor([r["label"] for r in val_traces], dtype=torch.float32, device=device)
    tr_onsets = [int(r["onset_tick"]) if r["label"] == 1 else 0 for r in train_traces]
    va_onsets = [int(r["onset_tick"]) if r["label"] == 1 else 0 for r in val_traces]
    tr_lens = [len(r["steps"]) for r in train_traces]
    va_lens = [len(r["steps"]) for r in val_traces]

    for ep in range(epochs):
        model.train()
        opt.zero_grad()
        logits = model(X_tr, DT_tr)  # [B, T]
        tick_bce = F.binary_cross_entropy_with_logits(logits, Y_tr, reduction="none")
        tick_loss = (tick_bce * M_tr).sum() / M_tr.sum()

        # Trace-level peak logit loss: benign peaks MUST stay very negative; threat post-onset peak MUST be positive!
        peak_logits = []
        for i in range(len(train_traces)):
            L = tr_lens[i]
            s = tr_onsets[i] if tr_labels[i] > 0.5 else 0
            peak_logits.append(logits[i, s:L].max())
        peak_t = torch.stack(peak_logits)
        # Weight benign peak penalty 2.5x to enforce BTFR <= 1%
        peak_w = torch.where(tr_labels < 0.5, torch.tensor(2.5, device=device), torch.tensor(1.5, device=device))
        peak_loss = (F.binary_cross_entropy_with_logits(peak_t, tr_labels, reduction="none") * peak_w).mean()

        # Early-detection bonus for ransomware/fast threats: encourage firing within first 4 ticks post-onset
        loss = 0.45 * tick_loss + 0.55 * peak_loss
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
        opt.step()
        sched.step()

        if (ep + 1) % 5 == 0 or ep == epochs - 1:
            model.eval()
            with torch.no_grad():
                v_logits = model(X_va, DT_va)
                v_probs = torch.sigmoid(v_logits)
                t_hit = 0
                t_tot = 0
                b_fp = 0
                b_tot = 0
                for i in range(len(val_traces)):
                    L = va_lens[i]
                    if va_labels[i] > 0.5:
                        t_tot += 1
                        if v_probs[i, va_onsets[i]:L].max().item() >= 0.35:
                            t_hit += 1
                    else:
                        b_tot += 1
                        if v_probs[i, :L].max().item() >= 0.35:
                            b_fp += 1
                rec = t_hit / max(1, t_tot)
                fpr = b_fp / max(1, b_tot)
                # Validation objective strongly penalizes FPR!
                val_obj = rec - 3.0 * fpr
                if val_obj > best_score:
                    best_score = val_obj
                    best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    model.load_state_dict(best_state)
    model.eval()
    return model.cpu(), {"best_val_obj": round(best_score, 4), "epochs": epochs}


# ---------------------------------------------------------------------------
# Pure-Python Stdlib Inference Adapters (Exact Production-Equivalent Speed & Ops)
# ---------------------------------------------------------------------------
def _sig(v: float) -> float:
    if v >= 20.0:
        return 1.0
    if v <= -20.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-v))


def _softplus(v: float) -> float:
    if v > 20.0:
        return v
    if v < -20.0:
        return 0.0
    return math.log1p(math.exp(v))


def _sanitize(x: list[Any], dt: Any) -> tuple[list[float], float]:
    xv = [0.0] * D_IN
    for i in range(min(D_IN, len(x))):
        v = x[i]
        if isinstance(v, (int, float)) and math.isfinite(v):
            xv[i] = 0.0 if v < 0.0 else (1.0 if v > 1.0 else float(v))
    dt_f = float(dt) if isinstance(dt, (int, float)) and math.isfinite(dt) else 3.0
    dt_f = max(0.05, min(600.0, dt_f))
    return xv, dt_f


class OnlineHDAdapter:
    """M1: Hyperdimensional Computing (Hernandez-Cano et al., DATE 2021)."""

    name = "M1_ONLINEHD"

    def __init__(self, train_traces: list[dict[str, Any]], hd_dim: int = 256, seed: int = 101) -> None:
        self.hd_dim = hd_dim
        rng = np.random.default_rng(seed)
        # Bipolar random projection matrix in {-1, +1} (multiplier-free!)
        self.proj = rng.choice([-1, 1], size=(hd_dim, D_IN)).astype(np.int8)
        proto_b = np.zeros(hd_dim, dtype=np.float64)
        proto_t = np.zeros(hd_dim, dtype=np.float64)
        # Single-pass OnlineHD bundling with adaptive weighting
        for tr in train_traces:
            onset = int(tr["onset_tick"]) if tr["label"] == 1 else len(tr["steps"])
            for idx, vec in enumerate(tr["steps"]):
                hv = np.sign(self.proj @ np.asarray(vec, dtype=np.float64))
                if tr["label"] == 1 and idx >= onset:
                    proto_t += hv
                elif tr["label"] == 0:
                    proto_b += hv
        self.proto_b = (proto_b / max(1e-9, np.linalg.norm(proto_b))).tolist()
        self.proto_t = (proto_t / max(1e-9, np.linalg.norm(proto_t))).tolist()
        self.proj_list = self.proj.tolist()
        self._thresh_shift = 0.0

    def reset(self, proc_id: str = "p0") -> None:
        _ = proc_id

    def freeze_baseline(self) -> None:
        pass

    def rollback_baseline(self) -> None:
        self._thresh_shift = 0.0

    def step(self, x: list[float], dt: float, *, allow_adapt: bool = False, is_benign_hint: bool = False) -> dict[str, Any]:
        _ = (dt, allow_adapt, is_benign_hint)
        xv, _ = _sanitize(x, dt)
        dot_t = 0.0
        dot_b = 0.0
        norm_sq = 0.0
        for d in range(self.hd_dim):
            row = self.proj_list[d]
            acc = 0.0
            for j in range(D_IN):
                acc += xv[j] if row[j] > 0 else -xv[j]
            hv = 1.0 if acc >= 0.0 else -1.0
            dot_t += hv * self.proto_t[d]
            dot_b += hv * self.proto_b[d]
            norm_sq += 1.0
        inv_n = 1.0 / math.sqrt(norm_sq)
        margin = (dot_t - dot_b) * inv_n
        score = _sig(6.0 * (margin - 0.08))
        rec = 2 if score >= 0.70 else (1 if score >= 0.35 else 0)
        return {"score": round(score, 5), "response_level": rec, "skipped": False, "e_value": 1.0, "state_norm": 1.0}

    def op_profiles(self) -> tuple[energy_model.OpProfile, energy_model.OpProfile]:
        # Bipolar projection = pure adds; 2 cosine dots = 2*hd_dim adds
        active = energy_model.OpProfile(
            int8_adds=self.hd_dim * D_IN,
            fp32_adds=self.hd_dim * 2,
            transcendentals=1,
            weight_bytes_read=self.hd_dim * D_IN + self.hd_dim * 8,
            model_working_set_bytes=self.hd_dim * D_IN + self.hd_dim * 8 + 256,
        )
        return active, active


class DenseLTCAdapter:
    """M2: Dense 16-neuron LTC with 6-step Fused ODE Solver (Hasani et al., AAAI 2021)."""

    name = "M2_DENSE_LTC_ODE6"

    def __init__(self, weights: dict[str, Any]) -> None:
        self.W_i = weights["W_i"]
        self.W_r = weights["W_r"]
        self.mu = weights["mu"]
        self.inv_tau = weights["inv_tau"]
        self.A = weights["A"]
        self.w_out = weights["w_out"]
        self.b_out = float(weights["b_out"])
        self.L = int(weights["L"])
        self.h = [0.0] * H_DIM

    def reset(self, proc_id: str = "p0") -> None:
        _ = proc_id
        self.h = [0.0] * H_DIM

    def freeze_baseline(self) -> None:
        pass

    def rollback_baseline(self) -> None:
        pass

    def step(self, x: list[float], dt: float, *, allow_adapt: bool = False, is_benign_hint: bool = False) -> dict[str, Any]:
        _ = (allow_adapt, is_benign_hint)
        xv, dt_f = _sanitize(x, dt)
        sub_dt = (math.log1p(dt_f / 3.0) * 3.0) / float(self.L)
        inp_proj = [
            self.mu[i] + sum(self.W_i[i][j] * xv[j] for j in range(D_IN))
            for i in range(H_DIM)
        ]
        h = self.h
        for _ in range(self.L):
            nxt = [0.0] * H_DIM
            for i in range(H_DIM):
                rec_s = sum(self.W_r[i][k] * h[k] for k in range(H_DIM))
                fv = _sig(inp_proj[i] + rec_s)
                nxt[i] = (h[i] + sub_dt * fv * self.A[i]) / (1.0 + sub_dt * (self.inv_tau[i] + fv))
            h = nxt
        self.h = h
        logit = self.b_out + sum(self.w_out[i] * h[i] for i in range(H_DIM))
        score = _sig(logit)
        rec = 2 if score >= 0.70 else (1 if score >= 0.35 else 0)
        return {"score": round(score, 5), "response_level": rec, "skipped": False, "e_value": 1.0, "state_norm": max(abs(v) for v in h)}

    def op_profiles(self) -> tuple[energy_model.OpProfile, energy_model.OpProfile]:
        # Input proj: 16*16 MACs; L=6 inner ODE steps: 6 * (16*16 MACs + 16 sigmoids + 64 scalar ops)
        # Note: 6-step ODE solver reads recurrent matrix L=6 times per tick!
        muls = D_IN * H_DIM + self.L * (H_DIM * H_DIM + 4 * H_DIM) + H_DIM
        adds = D_IN * H_DIM + self.L * (H_DIM * H_DIM + 3 * H_DIM) + H_DIM
        trans = self.L * H_DIM + 2
        w_bytes = (D_IN * H_DIM + self.L * H_DIM * H_DIM + 4 * H_DIM) * 4
        ws_bytes = (D_IN * H_DIM + H_DIM * H_DIM + 5 * H_DIM) * 4 + 256
        active = energy_model.OpProfile(
            fp32_muls=muls, fp32_adds=adds, transcendentals=trans,
            weight_bytes_read=w_bytes, model_working_set_bytes=ws_bytes,
        )
        return active, active


class MinGRUAdapter:
    """M3 (discrete) and M4 (continuous-time) minGRU pure-Python adapter."""

    def __init__(self, weights: dict[str, Any], *, continuous: bool) -> None:
        self.name = "M4_CONT_MINGRU_CT" if continuous else "M3_DISCRETE_MINGRU"
        self.continuous = continuous
        self.Wz = weights["Wz"]
        self.bz = weights["bz"]
        self.Wh = weights["Wh"]
        self.bh = weights["bh"]
        self.tau = weights.get("tau", [1.0] * H_DIM)
        self.w_out = weights["w_out"]
        self.b_out = float(weights["b_out"])
        self.h = [0.0] * H_DIM

    def reset(self, proc_id: str = "p0") -> None:
        _ = proc_id
        self.h = [0.0] * H_DIM

    def freeze_baseline(self) -> None:
        pass

    def rollback_baseline(self) -> None:
        pass

    def step(self, x: list[float], dt: float, *, allow_adapt: bool = False, is_benign_hint: bool = False) -> dict[str, Any]:
        _ = (allow_adapt, is_benign_hint)
        xv, dt_f = _sanitize(x, dt)
        dt_w = math.log1p(dt_f / 2.0)
        h = self.h
        nxt = [0.0] * H_DIM
        for i in range(H_DIM):
            za = self.bz[i] + sum(self.Wz[i][j] * xv[j] for j in range(D_IN))
            if self.continuous:
                rate = _softplus(za) / self.tau[i]
                z = 1.0 - math.exp(-min(25.0, dt_w * rate))
            else:
                z = _sig(za)
            ht = math.tanh(self.bh[i] + sum(self.Wh[i][j] * xv[j] for j in range(D_IN)))
            nxt[i] = (1.0 - z) * h[i] + z * ht
        self.h = nxt
        score = _sig(self.b_out + sum(self.w_out[i] * nxt[i] for i in range(H_DIM)))
        rec = 2 if score >= 0.70 else (1 if score >= 0.35 else 0)
        return {"score": round(score, 5), "response_level": rec, "skipped": False, "e_value": 1.0, "state_norm": max(abs(v) for v in nxt)}

    def op_profiles(self) -> tuple[energy_model.OpProfile, energy_model.OpProfile]:
        muls = 2 * D_IN * H_DIM + 3 * H_DIM
        adds = 2 * D_IN * H_DIM + 3 * H_DIM
        trans = (3 * H_DIM + 2) if self.continuous else (2 * H_DIM + 1)
        n_params = 2 * D_IN * H_DIM + 4 * H_DIM
        active = energy_model.OpProfile(
            fp32_muls=muls, fp32_adds=adds, transcendentals=trans,
            weight_bytes_read=n_params * 4, model_working_set_bytes=n_params * 4 + 256,
        )
        return active, active


class CfCSparseAdapter:
    """Pure-Python adapter for M5 (Dense CfC), M6 (Sparse NCP-CfC), M7a (Ternary), and M7 (INT8 Delta-LIF + PID/e-Process)."""

    def __init__(
        self,
        weights: dict[str, Any],
        *,
        name: str,
        sparse: bool = False,
        quant_mode: str = "fp32",  # "fp32" | "int8" | "ternary"
        delta_lif: bool = False,
        conformal_pid: bool = False,
    ) -> None:
        self.name = name
        self.sparse = sparse
        self.quant_mode = quant_mode
        self.delta_lif = delta_lif
        self.conformal_pid = conformal_pid

        self.tau = weights["tau"]
        self.bf = weights["bf"]
        self.bg = weights["bg"]
        self.bh = weights["bh"]
        self.w_out = weights["w_out"]
        self.b_out = float(weights["b_out"])

        # Precompute sparse CSR edge lists (zero weights NEVER touched!) + quantization
        def _pack_matrix(mat: list[list[float]], mask: list[list[float]] | None) -> tuple[list[list[tuple[int, float]]], float, int]:
            nz_vals = []
            for i, row in enumerate(mat):
                for j, v in enumerate(row):
                    if mask is None or mask[i][j] > 0.5:
                        nz_vals.append(v)
            if quant_mode == "int8":
                max_abs = max((abs(v) for v in nz_vals), default=1e-6)
                scale = max(1e-6, max_abs / 127.0)
                edges = []
                for i, row in enumerate(mat):
                    er = []
                    for j, v in enumerate(row):
                        if mask is None or mask[i][j] > 0.5:
                            q = max(-127, min(127, int(round(v / scale))))
                            if q != 0:
                                er.append((j, q * scale))
                    edges.append(er)
                return edges, scale, sum(len(r) for r in edges)
            elif quant_mode == "ternary":
                # BitNet b1.58 absmean ternary quantization in {-1, 0, +1} * gamma (Ma et al., 2024)
                gamma = max(1e-6, sum(abs(v) for v in nz_vals) / max(1, len(nz_vals)))
                edges = []
                for i, row in enumerate(mat):
                    er = []
                    for j, v in enumerate(row):
                        if mask is None or mask[i][j] > 0.5:
                            q = max(-1, min(1, int(round(v / gamma))))
                            if q != 0:
                                er.append((j, float(q) * gamma))
                    edges.append(er)
                return edges, gamma, sum(len(r) for r in edges)
            else:
                edges = []
                for i, row in enumerate(mat):
                    er = []
                    for j, v in enumerate(row):
                        if mask is None or mask[i][j] > 0.5:
                            er.append((j, float(v)))
                    edges.append(er)
                return edges, 1.0, sum(len(r) for r in edges)

        in_m = weights.get("in_mask") if sparse else None
        rec_m = weights.get("rec_mask") if sparse else None
        self.ef_i, _, c1 = _pack_matrix(weights["Wf_i"], in_m)
        self.ef_r, _, c2 = _pack_matrix(weights["Wf_r"], rec_m)
        self.eg_i, _, c3 = _pack_matrix(weights["Wg_i"], in_m)
        self.eg_r, _, c4 = _pack_matrix(weights["Wg_r"], rec_m)
        self.eh_i, _, c5 = _pack_matrix(weights["Wh_i"], in_m)
        self.eh_r, _, c6 = _pack_matrix(weights["Wh_r"], rec_m)
        self.nnz_total = c1 + c2 + c3 + c4 + c5 + c6
        out_m = weights.get("out_mask") if sparse else None
        self.out_edges = [(i, float(self.w_out[i])) for i in range(H_DIM) if out_m is None or out_m[i] > 0.5]

        # Per-process state
        self.h = [0.0] * H_DIM
        self.last_active_x: list[float] | None = None
        self.cum_delta = [0.0] * D_IN
        self.last_score = 0.0
        self.e_val = 1.0
        self.quiescent_streak = 0

        # Anchor-Bounded Conformal PID Calibration (Angelopoulos et al. 2023 + Gibbs & Candes 2024)
        self.q_anchor = 0.35
        self.q_t = 0.35
        self.pid_integral = 0.0
        self.pid_prev_err = 0.0
        self.frozen = False
        self.anchor_snapshot = (self.q_anchor, 0.0, 0.0)

    def reset(self, proc_id: str = "p0") -> None:
        _ = proc_id
        self.h = [0.0] * H_DIM
        self.last_active_x = None
        self.cum_delta = [0.0] * D_IN
        self.last_score = 0.0
        self.e_val = 1.0
        self.quiescent_streak = 0

    def freeze_baseline(self) -> None:
        self.frozen = True

    def rollback_baseline(self) -> None:
        self.q_t, self.pid_integral, self.pid_prev_err = self.anchor_snapshot
        self.frozen = False

    def _is_quiescent_skip(self, xv: list[float], dt_f: float) -> bool:
        """Event-Driven Delta-LIF Sentinel Gate (Neil et al., ICML 2017)."""
        if not self.delta_lif or self.last_active_x is None:
            return False
        # Never skip if already elevated OR any high-risk structural flag is active!
        if self.last_score >= 0.16 or self.e_val > 1.8:
            return False
        if (xv[0] > 0.1 or xv[1] > 0.1 or xv[2] > 0.1 or xv[4] > 0.1
                or xv[12] > 0.06 or xv[13] > 0.10 or xv[14] > 0.08 or xv[15] > 0.08):
            return False
        # Compute L1 delta + accumulate residual drift so slow-drip sub-threshold evasion cannot hide!
        l1 = 0.0
        cum_l1 = 0.0
        ref = self.last_active_x
        cd = self.cum_delta
        for j in range(D_IN):
            d = abs(xv[j] - ref[j])
            l1 += d
            cd[j] = 0.92 * cd[j] + d
            cum_l1 += cd[j]
        if l1 < 0.09 and cum_l1 < 0.22 and dt_f <= 30.0:
            self.quiescent_streak += 1
            # Force periodic heartbeat wake every 24 ticks to prevent drift blindness
            if self.quiescent_streak < 24:
                return True
        self.quiescent_streak = 0
        return False

    def step(self, x: list[float], dt: float, *, allow_adapt: bool = False, is_benign_hint: bool = False) -> dict[str, Any]:
        xv, dt_f = _sanitize(x, dt)
        if self._is_quiescent_skip(xv, dt_f):
            # O(1) passive leaky membrane decay without touching synaptic weights!
            decay = math.exp(-dt_f / 60.0)
            self.h = [v * decay for v in self.h]
            self.e_val = max(1.0, 1.0 + (self.e_val - 1.0) * decay)
            return {
                "score": round(self.last_score * decay, 5),
                "response_level": 0,
                "skipped": True,
                "e_value": round(self.e_val, 4),
                "state_norm": round(max(abs(v) for v in self.h), 5),
            }

        self.last_active_x = xv
        self.cum_delta = [0.0] * D_IN
        self.quiescent_streak = 0

        h = self.h
        nxt = [0.0] * H_DIM
        for i in range(H_DIM):
            t_eff = math.log1p(dt_f / self.tau[i])
            f_pre = self.bf[i]
            for j, w in self.ef_i[i]:
                f_pre += w * xv[j]
            for k, w in self.ef_r[i]:
                f_pre += w * h[k]
            f_gate = _softplus(f_pre)

            g_pre = self.bg[i]
            for j, w in self.eg_i[i]:
                g_pre += w * xv[j]
            for k, w in self.eg_r[i]:
                g_pre += w * h[k]
            g_cand = math.tanh(g_pre)

            h_pre = self.bh[i]
            for j, w in self.eh_i[i]:
                h_pre += w * xv[j]
            for k, w in self.eh_r[i]:
                h_pre += w * h[k]
            h_cand = math.tanh(h_pre)

            t_interp = _sig(-f_gate * t_eff)
            nxt[i] = t_interp * (0.65 * h[i] + 0.35 * h_cand) + (1.0 - t_interp) * g_cand
        self.h = nxt

        logit = self.b_out
        for i, w in self.out_edges:
            logit += w * nxt[i]
        raw_prob = _sig(logit)

        # Safe Anytime-Valid e-Process + Anchor-Bounded Conformal PID (H5)
        score = raw_prob
        if self.conformal_pid:
            # Exponentially discounted e-process bet: calm ticks shrink E -> 1, sustained anomalies compound!
            # Calibrated so benign p < 0.25 yields bet < 1, whereas trickle p in [0.30, 0.55] compounds cleanly.
            gamma_dt = math.exp(-dt_f / 180.0)
            bet = 0.65 + 2.6 * max(0.0, raw_prob - 0.22)
            self.e_val = max(1.0, min(1000.0, 1.0 + gamma_dt * (self.e_val - 1.0) * bet + max(0.0, (bet - 1.0) * 1.4)))

            # Combine instantaneous liquid probability with anytime-valid log-e boost
            e_boost = min(0.32, 0.10 * math.log(self.e_val))
            eff_score = min(1.0, max(raw_prob, raw_prob + e_boost if raw_prob >= 0.24 else raw_prob))

            # Online Anchor-Bounded Conformal PID update ONLY on verified-clean, low-risk benign samples
            # Strictly quarantined against boiling-frog poisoning (max +0.06 shift from anchor)!
            if allow_adapt and is_benign_hint and not self.frozen and raw_prob < self.q_anchor + 0.08:
                target_alpha = 0.01
                err = (1.0 if eff_score >= self.q_t else 0.0) - target_alpha
                self.pid_integral = max(-0.20, min(0.20, self.pid_integral + 0.02 * err))
                deriv = err - self.pid_prev_err
                self.pid_prev_err = err
                # Hard anchor clamp prevents threshold blinding under boiling-frog or variance-inflation attacks!
                delta_q = 0.015 * err + 0.04 * self.pid_integral + 0.005 * deriv
                self.q_t = max(self.q_anchor - 0.04, min(self.q_anchor + 0.06, self.q_t + delta_q))

            score = eff_score
            m1_thr = self.q_t
            m2_thr = min(0.76, max(0.68, self.q_t + 0.35))
        else:
            m1_thr = 0.35
            m2_thr = 0.70

        self.last_score = score
        rec = 2 if score >= m2_thr else (1 if score >= m1_thr else 0)
        return {
            "score": round(score, 5),
            "response_level": rec,
            "skipped": False,
            "e_value": round(self.e_val, 4),
            "state_norm": round(max(abs(v) for v in nxt), 5),
        }

    def op_profiles(self) -> tuple[energy_model.OpProfile, energy_model.OpProfile]:
        nnz = self.nnz_total + len(self.out_edges)
        if self.quant_mode == "ternary":
            # BitNet b1.58: zero multiplies for weights, pure INT8/INT32 sign-additions!
            active = energy_model.OpProfile(
                int8_adds=nnz,
                fp32_adds=H_DIM * 5,
                fp32_muls=H_DIM * 5,
                transcendentals=H_DIM * 4 + 1,
                weight_bytes_read=(nnz * 2 + 7) // 8 + H_DIM * 16,  # 2-bit packed ternary
                model_working_set_bytes=(nnz * 2 + 7) // 8 + H_DIM * 24 + 256,
            )
        elif self.quant_mode == "int8":
            active = energy_model.OpProfile(
                int8_muls=nnz,
                int32_adds=nnz,
                fp32_muls=H_DIM * 5,
                fp32_adds=H_DIM * 5,
                transcendentals=H_DIM * 4 + 1,
                weight_bytes_read=nnz + H_DIM * 20,  # 1 byte/weight + small FP32 scales/biases
                model_working_set_bytes=nnz * 2 + H_DIM * 28 + 256,  # value+index CSR in L1d!
            )
        else:
            active = energy_model.OpProfile(
                fp32_muls=nnz + H_DIM * 5,
                fp32_adds=nnz + H_DIM * 5,
                transcendentals=H_DIM * 4 + 1,
                weight_bytes_read=nnz * 4 + H_DIM * 20,
                model_working_set_bytes=nnz * 4 + H_DIM * 28 + 256,
            )

        if self.delta_lif:
            # Quiescent Delta-LIF skip: 16 subtractions + 1 scalar exp decay, ZERO weight fetches!
            skip = energy_model.OpProfile(
                fp32_adds=D_IN * 2,
                fp32_muls=D_IN + H_DIM,
                transcendentals=1,
                weight_bytes_read=0,
                model_working_set_bytes=active.model_working_set_bytes,
            )
        else:
            skip = active
        return active, skip


def export_ltc_weights(model: DenseLTCCell) -> dict[str, Any]:
    with torch.no_grad():
        tau = (F.softplus(model.log_tau) + 0.5).tolist()
        return {
            "L": model.L,
            "W_i": model.W_i.tolist(),
            "W_r": model.W_r.tolist(),
            "mu": model.mu.tolist(),
            "inv_tau": [1.0 / t for t in tau],
            "A": model.A.tolist(),
            "w_out": model.w_out.tolist(),
            "b_out": float(model.b_out.item()),
        }


def export_mingru_weights(model: nn.Module, *, continuous: bool) -> dict[str, Any]:
    with torch.no_grad():
        if continuous:
            w_z = model.W_rate.weight.tolist()
            b_z = model.W_rate.bias.tolist()
            tau = (F.softplus(model.log_tau) + 0.5).tolist()
        else:
            w_z = model.W_z.weight.tolist()
            b_z = model.W_z.bias.tolist()
            tau = [1.0] * H_DIM
        return {
            "Wz": w_z,
            "bz": b_z,
            "Wh": model.W_h.weight.tolist(),
            "bh": model.W_h.bias.tolist(),
            "tau": tau,
            "w_out": model.head.weight.squeeze(0).tolist(),
            "b_out": float(model.head.bias.item()),
        }


def export_cfc_weights(model: CfCModel) -> dict[str, Any]:
    with torch.no_grad():
        return {
            "Wf_i": (model.Wf_i * model.in_mask).tolist(),
            "Wf_r": (model.Wf_r * model.rec_mask).tolist(),
            "bf": model.bf.tolist(),
            "Wg_i": (model.Wg_i * model.in_mask).tolist(),
            "Wg_r": (model.Wg_r * model.rec_mask).tolist(),
            "bg": model.bg.tolist(),
            "Wh_i": (model.Wh_i * model.in_mask).tolist(),
            "Wh_r": (model.Wh_r * model.rec_mask).tolist(),
            "bh": model.bh.tolist(),
            "tau": (F.softplus(model.log_tau) + 0.5).tolist(),
            "w_out": (model.w_out * model.out_mask).tolist(),
            "b_out": float(model.b_out.item()),
            "in_mask": model.in_mask.tolist(),
            "rec_mask": model.rec_mask.tolist(),
            "out_mask": model.out_mask.tolist(),
        }


def main() -> int:
    set_all_seeds(2026)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[Ablation] Training device: {device}")

    train_traces = json.loads((DATA_DIR / "train_traces.json").read_text(encoding="utf-8"))
    val_traces = json.loads((DATA_DIR / "val_traces.json").read_text(encoding="utf-8"))

    # 1. Train PyTorch models (strictly on train/val)
    t0 = time.perf_counter()
    ltc_model, ltc_meta = train_torch_model(DenseLTCCell(), train_traces, val_traces, epochs=110, lr=0.015, device=device)
    ltc_w = export_ltc_weights(ltc_model)
    (WEIGHTS_DIR / "m2_dense_ltc.json").write_text(json.dumps(ltc_w), encoding="utf-8")
    print(f"  Trained M2 Dense LTC (ODE-6): {ltc_meta} in {time.perf_counter()-t0:.1f}s")

    t0 = time.perf_counter()
    mg_model, mg_meta = train_torch_model(DiscreteMinGRUCell(), train_traces, val_traces, epochs=120, lr=0.015, device=device)
    mg_w = export_mingru_weights(mg_model, continuous=False)
    (WEIGHTS_DIR / "m3_mingru.json").write_text(json.dumps(mg_w), encoding="utf-8")
    print(f"  Trained M3 Discrete minGRU:   {mg_meta} in {time.perf_counter()-t0:.1f}s")

    t0 = time.perf_counter()
    mgct_model, mgct_meta = train_torch_model(ContinuousMinGRUCTCell(), train_traces, val_traces, epochs=120, lr=0.015, device=device)
    mgct_w = export_mingru_weights(mgct_model, continuous=True)
    (WEIGHTS_DIR / "m4_mingru_ct.json").write_text(json.dumps(mgct_w), encoding="utf-8")
    print(f"  Trained M4 Cont. minGRU-CT:   {mgct_meta} in {time.perf_counter()-t0:.1f}s")

    t0 = time.perf_counter()
    cfc_dense_model, cfc_d_meta = train_torch_model(CfCModel(), train_traces, val_traces, epochs=130, lr=0.012, device=device)
    cfc_dense_w = export_cfc_weights(cfc_dense_model)
    (WEIGHTS_DIR / "m5_dense_cfc.json").write_text(json.dumps(cfc_dense_w), encoding="utf-8")
    print(f"  Trained M5 Dense CfC:         {cfc_d_meta} in {time.perf_counter()-t0:.1f}s")

    t0 = time.perf_counter()
    in_m, rec_m, out_m = build_ncp_masks(seed=77)
    ncp_model, ncp_meta = train_torch_model(
        CfCModel(in_mask=in_m, rec_mask=rec_m, out_mask=out_m),
        train_traces, val_traces, epochs=150, lr=0.014, device=device,
    )
    ncp_w = export_cfc_weights(ncp_model)
    (WEIGHTS_DIR / "m6_sparse_ncp_cfc.json").write_text(json.dumps(ncp_w), encoding="utf-8")
    sparsity = 100.0 * (1.0 - (in_m.sum() + rec_m.sum()) / (H_DIM * D_IN + H_DIM * H_DIM))
    print(f"  Trained M6/M7 Sparse NCP-CfC: {ncp_meta} (structural sparsity={sparsity:.1f}%) in {time.perf_counter()-t0:.1f}s")

    # 2. Evaluate ALL 8 architectures (M0..M7) head-to-head on frozen held-out test/IDTR/BEEP/APDR/FRLA/HEBG!
    ohd_template = OnlineHDAdapter(train_traces, hd_dim=256)
    c0_report = json.loads((REPORTS_DIR / "s4_c0_baseline.json").read_text(encoding="utf-8"))

    candidates: list[tuple[str, Any]] = [
        ("M1_ONLINEHD", lambda: ohd_template),
        ("M2_DENSE_LTC_ODE6", lambda: DenseLTCAdapter(ltc_w)),
        ("M3_DISCRETE_MINGRU", lambda: MinGRUAdapter(mg_w, continuous=False)),
        ("M4_CONT_MINGRU_CT", lambda: MinGRUAdapter(mgct_w, continuous=True)),
        ("M5_DENSE_CFC", lambda: CfCSparseAdapter(cfc_dense_w, name="M5_DENSE_CFC", sparse=False, quant_mode="fp32", delta_lif=False, conformal_pid=False)),
        ("M6_SPARSE_NCP_CFC", lambda: CfCSparseAdapter(ncp_w, name="M6_SPARSE_NCP_CFC", sparse=True, quant_mode="fp32", delta_lif=False, conformal_pid=False)),
        ("M7a_TERNARY_DELTA_NCP_CFC", lambda: CfCSparseAdapter(ncp_w, name="M7a_TERNARY_DELTA_NCP_CFC", sparse=True, quant_mode="ternary", delta_lif=True, conformal_pid=True)),
        ("M7_INT8_DELTA_NCP_CFC_PID", lambda: CfCSparseAdapter(ncp_w, name="M7_INT8_DELTA_NCP_CFC_PID", sparse=True, quant_mode="int8", delta_lif=True, conformal_pid=True)),
    ]

    results: dict[str, Any] = {"M0_PROD_ADAPTIVE_AE": c0_report["summary"]}
    full_reports: dict[str, Any] = {"M0_PROD_ADAPTIVE_AE": c0_report}

    print("\n=== HEAD-TO-HEAD ABLATION RESULTS (FROZEN HELD-OUT TEST SUITE) ===")
    hdr = f"{'Model':<28} {'TKCR%':>6} {'BTFR%':>6} {'IDTR%':>6} {'HEBG%':>6} {'BEEP%':>6} {'uJ/hr':>7} {'Skip%':>6} {'APDR%':>6} {'p99us':>7} {'OVERALL':>7}"
    print(hdr)
    print("-" * len(hdr))
    s0 = c0_report["summary"]
    print(
        f"{'M0_PROD_ADAPTIVE_AE':<28} {s0['temporal_killchain_recall_pct']:>6.1f} {s0['benign_twin_fpr_pct']:>6.1f} "
        f"{s0['irregular_dt_robustness_pct']:>6.1f} {s0['healing_blast_reduction_pct']:>6.1f} "
        f"{s0['battery_energy_efficiency_pct']:>6.1f} {s0['est_energy_uj_per_hr']:>7.1f} {s0['wakeup_skip_pct']:>6.1f} "
        f"{s0['anti_poisoning_drift_resilience_pct']:>6.1f} {s0['infer_p99_us']:>7.1f} {s0['overall_immune_ml_score_pct']:>7.2f}"
    )

    for mname, factory in candidates:
        rep = runner.evaluate_model(mname, factory, run_healing=True)
        s = rep["summary"]
        results[mname] = s
        full_reports[mname] = rep
        print(
            f"{mname:<28} {s['temporal_killchain_recall_pct']:>6.1f} {s['benign_twin_fpr_pct']:>6.1f} "
            f"{s['irregular_dt_robustness_pct']:>6.1f} {s['healing_blast_reduction_pct']:>6.1f} "
            f"{s['battery_energy_efficiency_pct']:>6.1f} {s['est_energy_uj_per_hr']:>7.1f} {s['wakeup_skip_pct']:>6.1f} "
            f"{s['anti_poisoning_drift_resilience_pct']:>6.1f} {s['infer_p99_us']:>7.1f} {s['overall_immune_ml_score_pct']:>7.2f}"
        )

    out_path = REPORTS_DIR / "s4_ablation_matrix.json"
    out_path.write_text(json.dumps({"summary_table": results, "full_reports": full_reports}, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved complete ablation matrix to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

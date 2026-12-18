# SPDX-License-Identifier: GPL-2.0-only
"""Small, CPU-friendly next-event prediction experiment. No production hooks."""
from copy import deepcopy
import math

import torch
from torch import nn
from torch.nn import functional as F


WIDTH = 256
INNER = 2 * WIDTH
HEAD = 32
HEADS = INNER // HEAD
STATE = 16
PROJECTION = 64


class SelectiveState(nn.Module):
    """Single-group Mamba-2 style block with an explicit three-step scan.

    Each head has a learned negative scalar A and its own positive time
    step. The input-dependent B and C projections are shared across heads.
    There is no dependency on a CUDA kernel or on prior inference calls.
    """

    def __init__(self):
        super().__init__()
        self.norm = nn.LayerNorm(WIDTH)
        channels = INNER + 2 * STATE
        self.in_proj = nn.Linear(WIDTH, INNER + channels + HEADS, bias=False)
        self.conv = nn.Conv1d(channels, channels, 3, groups=channels)
        self.log_rate = nn.Parameter(torch.arange(1, HEADS + 1).float().log())
        self.dt_bias = nn.Parameter(torch.full((HEADS,), -2.))
        self.skip = nn.Parameter(torch.ones(HEADS))
        self.gain = nn.Parameter(torch.ones(INNER))
        self.out_proj = nn.Linear(INNER, WIDTH, bias=False)

    def forward(self, tokens):
        projected = self.in_proj(self.norm(tokens))
        gate, xbc, delta = projected.split((INNER, INNER + 2 * STATE, HEADS), -1)
        # Causal left padding. No future token is visible at an earlier step.
        padded = F.pad(xbc.transpose(1, 2), (2, 0))
        xbc = F.silu(self.conv(padded).transpose(1, 2))
        values, b, c = xbc.split((INNER, STATE, STATE), -1)
        values = values.reshape(-1, 3, HEADS, HEAD)
        step = F.softplus(delta + self.dt_bias)
        decay = torch.exp(-step * self.log_rate.exp())
        memory = 0.
        output = []
        for t in range(3):
            x = values[:, t]
            drive = step[:, t, :, None] * x
            memory = memory * decay[:, t, :, None, None] + drive[..., None] * b[:, t, None, None, :]
            y = (memory * c[:, t, None, None, :]).sum(-1)
            output.append(y + self.skip[:, None] * x)
        joined = torch.stack(output, dim=1).flatten(2) * F.silu(gate)
        normalized = joined * torch.rsqrt(joined.square().mean(-1, keepdim=True) + 1e-5)
        return tokens + self.out_proj(self.gain * normalized)


class EventEncoder(nn.Module):
    """Encode only the fields withheld from the context network."""

    def __init__(self):
        super().__init__()
        self.verb = nn.Embedding(20, WIDTH)
        self.target = nn.Embedding(13, WIDTH)
        self.network = nn.Embedding(9, WIDTH)
        self.project = nn.Sequential(nn.LayerNorm(WIDTH), nn.Linear(WIDTH, WIDTH),
                                     nn.GELU(), nn.Linear(WIDTH, PROJECTION))

    def forward(self, rows):
        combined = self.verb(rows[:, 2]) + self.target(rows[:, 3]) + self.network(rows[:, 4])
        return self.project(combined / math.sqrt(3))


class Experiment(nn.Module):
    """Three tokens per node. Two observed lineage lags precede a query."""

    def __init__(self):
        super().__init__()
        self.role = nn.Embedding(8, WIDTH)
        self.edge = nn.Linear(WIDTH, WIDTH, bias=False)
        self.hour = nn.Embedding(9, WIDTH)
        self.idle = nn.Embedding(3, WIDTH)
        self.zone = nn.Embedding(2, WIDTH)
        self.elapsed = nn.Embedding(64, WIDTH)
        self.history = nn.Embedding(21, WIDTH)
        self.ssm = nn.Sequential(*(SelectiveState() for _ in range(5)))
        self.predict = nn.Sequential(nn.LayerNorm(WIDTH), nn.Linear(WIDTH, WIDTH),
                                     nn.GELU(), nn.Linear(WIDTH, PROJECTION))
        self.online = EventEncoder()
        self.teacher = deepcopy(self.online).requires_grad_(False)

    @torch.no_grad()
    def update_teacher(self):
        for frozen, trainable in zip(self.teacher.parameters(), self.online.parameters(), strict=True):
            frozen.lerp_(trainable, .01)

    def context(self, rows):
        # Only the parent's role is available on the one-hop spawn edge.
        # A zero role is unknown. Never infer edges from neighboring CSV rows.
        actor = self.role(rows[:, 0])
        parent = self.edge(self.role(rows[:, 1])) * (rows[:, 1:2] != 0)
        node = actor + parent
        query = (self.hour(rows[:, 5]) + self.idle(rows[:, 6]) +
                 self.zone(rows[:, 7]) + self.elapsed(rows[:, 8])) * .5
        tokens = torch.stack((self.history(rows[:, 10]), self.history(rows[:, 9]), query), dim=1)
        return self.predict(self.ssm(tokens + node[:, None, :])[:, -1])

    def forward(self, rows):
        """Uncalibrated per-row prediction error, without classifier labels."""
        return (self.context(rows) - self.teacher(rows)).square().mean(dim=-1)

    def loss(self, rows):
        prediction = self.context(rows)
        online = self.online(rows)
        alignment = F.mse_loss(prediction, self.teacher(rows)) + .25 * F.mse_loss(prediction, online)
        return 25 * alignment + dispersion(online) + dispersion(prediction)


def dispersion(z):
    """VICReg variance floor plus off-diagonal covariance penalty."""
    centered = z - z.mean(0)
    covariance = (centered.T @ centered) / (z.shape[0] - 1)
    diagonal = covariance.diagonal()
    variance = F.relu(1 - torch.sqrt(diagonal + 1e-4)).mean()
    off_diagonal = covariance - torch.diag(diagonal)
    return 25 * variance + off_diagonal.square().sum() / z.shape[1]

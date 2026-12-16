# SPDX-License-Identifier: GPL-2.0-only
"""Tiny local online autoencoders. Decisions here can request review only."""
from collections import Counter, OrderedDict
import math
import random
import threading
import time

FILE = (
    "binary",
    "script",
    "executable",
    "size",
    "entropy",
    "remote",
    "execution",
    "secrets",
    "persistence",
    "encoding",
    "launcher",
    "transfer",
)
PROCESS = (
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
)
D, H = len(FILE), 5
MODEL = "baseline-v1.json"
WARM = 128
MIN_AGE = 1800
THRESHOLDS = {"sensitive": (3.0, 0.055), "balanced": (4.0, 0.085), "cautious": (5.0, 0.13)}
ALERT = "Unusual combination of file properties for this device"
LIVE = "Unusual process activity for this device"


def scale(n, bits=24):
    return min(1.0, math.log2(1 + max(0, n)) / bits)


def entropy(sample):
    if not sample:
        return 0.0
    n = len(sample)
    return (math.log2(n) - sum(c * math.log2(c) for c in Counter(sample).values()) / n) / 8


def file_features(path, data, st):
    from scanner import REMOTE, EXEC, SECRETS, PERSIST, DECODE, OUTBOUND, SCRIPT

    sample = data[:8192]
    binary = sample.startswith((b"\x7fELF", b"MZ"))
    script = sample.startswith(b"#!") or path.suffix.lower() in SCRIPT
    text = b"" if binary else sample.lower()
    return [
        float(binary),
        float(script),
        float(bool(st.st_mode & 0o111)),
        scale(st.st_size, 28),
        entropy(sample[:4096]),
        *[float(bool(pattern.search(text))) for pattern in (REMOTE, EXEC, SECRETS, PERSIST, DECODE)],
        float(path.suffix in (".service", ".desktop")),
        float(bool(OUTBOUND.search(text))),
    ]


def activate(x):
    return 1 / (1 + math.exp(-max(-25.0, min(25.0, x))))


def layer(matrix, values):
    return [activate(row[-1] + sum(a * b for a, b in zip(row, values))) for row in matrix]


class Model:
    def __init__(self, state=None):
        rng = random.Random(760)
        self.encoder = [[rng.uniform(-0.25, 0.25) for _ in range(D + 1)] for _ in range(H)]
        self.decoder = [[rng.uniform(-0.25, 0.25) for _ in range(H + 1)] for _ in range(D)]
        self.samples = self.alerts = 0
        self.age = self.mean = self.variance = 0.0
        if state is not None:
            if type(state) is not dict or state.keys() != vars(self).keys():
                raise ValueError("Unexpected baseline schema")
            for k, r, c in (("encoder", H, D + 1), ("decoder", D, H + 1)):
                m = state[k]
                if (
                    not isinstance(m, list)
                    or len(m) != r
                    or any(
                        not isinstance(row, list)
                        or len(row) != c
                        or any(type(x) not in (float, int) or not -8 <= x <= 8 for x in row)
                        for row in m
                    )
                ):
                    raise ValueError("Invalid neural weights")
            for k in ("samples", "alerts", "mean", "age", "variance"):
                v = state[k]
                if type(v) is not type(getattr(self, k)) or not 0 <= v <= (
                    1 if k in ("mean", "variance") else 2 ** 52
                ):
                    raise ValueError("Invalid baseline statistics")
            vars(self).update(state)

    def ready(self):
        return self.samples >= WARM and self.age >= MIN_AGE

    def observe(self, x, safe, sensitivity):
        if len(x) != D or any(not 0 <= a <= 1 for a in x):
            raise ValueError("Invalid feature vector")
        h = layer(self.encoder, x)
        y = layer(self.decoder, h)
        errors = [a - b for a, b in zip(x, y)]
        loss = sum(e * e for e in errors) / D
        sigma, floor = THRESHOLDS[sensitivity]
        threshold = max(floor, self.mean + sigma * math.sqrt(self.variance))
        novel = self.ready() and loss > threshold
        if novel:
            self.alerts += 1
        # No reinforcement from alerts, failed scans or large outliers after warmup.
        if safe and not novel:
            self.samples += 1
            rate = max(0.004, 1 / min(self.samples, 250))
            delta = loss - self.mean
            self.mean += rate * delta
            self.variance = (1 - rate) * (self.variance + rate * delta * delta)
            # One bounded SGD step through a 12 -> 5 -> 12 sigmoid bottleneck.
            dy = [e * b * (1 - b) for e, b in zip(errors, y)]
            dh = [
                a * (1 - a) * sum(v * row[i] for v, row in zip(dy, self.decoder))
                for i, a in enumerate(h)
            ]
            for matrix, gradients, values in ((self.encoder, dh, x), (self.decoder, dy, h)):
                for row, grad in zip(matrix, gradients):
                    for j, value in enumerate([*values, 1]):
                        row[j] = min(8.0, max(-8.0, row[j] + 0.18 * grad * value))
        return novel, loss, threshold, sorted(range(D), key=lambda i: -abs(errors[i]))[:3]


class Baseline:
    def __init__(self, state=None):
        if state is not None and (
            type(state) is not dict or set(state) != {"file", "process"} or None in state.values()
        ):
            raise ValueError("Invalid profile")
        self.models = {k: Model(None if state is None else state[k]) for k in ("file", "process")}
        self.lock = threading.Lock()
        self.seen = OrderedDict()
        self.last = self.period = time.monotonic()
        self.used = Counter()
        self.last_alert = {}
        self.last_score = {}
        self.dirty = False

    def score(self, kind, identity, vector, safe, sensitivity):
        now = time.monotonic()
        with self.lock:
            if now - self.period >= 60:
                self.used.clear()
                self.period = now
            key = (kind, identity)
            if now - self.seen.get(key, -1000) < 60:
                return False
            self.seen[key] = now
            self.seen.move_to_end(key)
            if len(self.seen) > 4096:
                self.seen.popitem(last=False)
            model = self.models[kind]
            train = safe and self.used[kind] < 64
            novel, loss, threshold, ranks = model.observe(vector, train, sensitivity)
            if train:
                self.used[kind] += 1
            self.dirty |= train or novel
            if novel and now - self.last_alert.get(kind, -1000) >= 60:
                self.last_alert[kind] = now
                labels = FILE if kind == "file" else PROCESS
                self.last_score[kind] = dict(
                    error=round(loss, 5),
                    threshold=round(threshold, 5),
                    factors=[labels[i] for i in ranks],
                )
                return True
            return False

    def checkpoint(self, enabled):
        import events

        now = time.monotonic()
        with self.lock:
            elapsed, self.last = max(0.0, min(185.0, now - self.last)), now
            if not enabled:
                return
            for m in self.models.values():
                if m.samples:
                    m.age += elapsed
                    self.dirty = True
            if self.dirty:
                events.save(MODEL, {k: vars(m) for k, m in self.models.items()})
                self.dirty = False

    def summary(self):
        with self.lock:
            return {
                k: dict(
                    samples=v.samples,
                    alerts=v.alerts,
                    ready=v.ready(),
                    seconds=int(v.age),
                    last=self.last_score.get(k),
                )
                for k, v in self.models.items()
            }

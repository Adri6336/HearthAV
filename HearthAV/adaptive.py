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
FILE_GROUP_LIMIT = 16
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

    binary = data.startswith((b"\x7fELF", b"MZ"))
    script = data.startswith(b"#!") or path.suffix.lower() in SCRIPT
    executable = bool(st.st_mode & 0o111)
    # The observer already has the scanner's head sample. Spend up to 16 KiB
    # on code and keep the existing text budget for other files.
    if binary or script or executable:
        if len(data) > 16384:
            mid = len(data) // 2
            windows = (data[:8192], data[mid:mid+4096], data[-4096:])
        else:
            windows = (data,)
        spread = entropy(b"".join(windows))
    else:
        windows = (data[:8192],)
        spread = entropy(data[:4096])
    # Match independently so gaps cannot become part of a token.
    # Embedded string indicators in a binary are hints, never proof of behavior.
    texts = tuple(window.lower() for window in windows)

    def present(pattern):
        return float(any(pattern.search(text) for text in texts))

    return [
        float(binary),
        float(script),
        float(executable),
        scale(st.st_size, 28),
        spread,
        *[present(pattern) for pattern in (REMOTE, EXEC, SECRETS, PERSIST, DECODE)],
        float(path.suffix.lower() in (".service", ".desktop")),
        present(OUTBOUND),
    ]


def _corroborated_file(x):
    # A target plus remote access, decoding or transfer. Invoking a process
    # alone is common in local service management scripts.
    _, script, executable, _, _, remote, _, secrets, persist, decode, _, transfer = x
    return bool((script or executable) and (secrets or persist) and
                (remote or decode or transfer))


def _check_vector(x):
    if len(x) != D or any(not 0 <= a <= 1 for a in x):
        raise ValueError("Invalid feature vector")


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

    def observe(self, x, safe, sensitivity, *, corroborated=False):
        _check_vector(x)
        h = layer(self.encoder, x)
        y = layer(self.decoder, h)
        errors = [a - b for a, b in zip(x, y)]
        loss = sum(e * e for e in errors) / D
        sigma, floor = THRESHOLDS[sensitivity]
        # In a corroborated context, early training errors or a drifting
        # workload must not inflate the review threshold above its fixed floor.
        threshold = floor if corroborated else max(floor, self.mean + sigma * math.sqrt(self.variance))
        outlier = self.samples >= WARM and loss > threshold
        novel = self.ready() and outlier
        if novel:
            self.alerts += 1
        # Withhold high-loss observations even while waiting for the age gate.
        if safe and not outlier and not corroborated:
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
        self.file_groups = Counter()
        self.last_alert = {}
        self.last_score = {}
        self.dirty = False
        self.paused = False

    def pause(self, paused):
        """Keep review scoring active, but do not train or age through a gap."""
        with self.lock:
            if paused != self.paused:
                self.paused = paused
                self.last = time.monotonic()

    def score(self, kind, identity, vector, safe, sensitivity):
        _check_vector(vector)
        now = time.monotonic()
        with self.lock:
            if now - self.period >= 60:
                self.used.clear()
                self.file_groups.clear()
                self.period = now
            key = (kind, identity)
            if now - self.seen.get(key, -1000) < 60:
                return False
            self.seen[key] = now
            self.seen.move_to_end(key)
            if len(self.seen) > 4096:
                self.seen.popitem(last=False)
            model = self.models[kind]
            train = safe and not self.paused and self.used[kind] < 64
            group = None
            corroborated = kind == "file" and _corroborated_file(vector)
            if kind == "file" and train:
                # Reserve space for different file types within the same minute.
                # Only actual updates allocate counters, so at most 64 are live.
                group = tuple(round(v * 8) for v in vector[:5])
                # After a conservative warm-up, learn isolated everyday features
                # on clean scans. Keep secrets, persistence, transfers and all
                # combinations out of training, even below the outlier threshold.
                ordinary = (model.ready() and sum(bool(v) for v in vector[5:]) == 1
                            and not (vector[7] or vector[8] or vector[11]))
                train = (not any(vector[5:]) or ordinary) and self.file_groups[group] < FILE_GROUP_LIMIT
            before = model.samples
            novel, loss, threshold, ranks = model.observe(vector, train, sensitivity,
                                                          corroborated=corroborated)
            updated = model.samples != before
            if updated:
                self.used[kind] += 1
                if group is not None:
                    self.file_groups[group] += 1
            self.dirty |= updated or novel
            if novel and now - self.last_alert.get(kind, -1000) >= 60:
                self.last_alert[kind] = now
                labels = FILE if kind == "file" else PROCESS
                self.last_score[kind] = dict(
                    error=round(loss, 5),
                    threshold=round(threshold, 5),
                    factors=[labels[i] for i in ranks],
                )
                if corroborated:
                    self.last_score[kind]["corroborated"] = True
                return True
            return False

    def checkpoint(self, enabled):
        import events

        now = time.monotonic()
        with self.lock:
            elapsed, self.last = max(0.0, min(185.0, now - self.last)), now
            if not enabled or self.paused:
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

# SPDX-License-Identifier: GPL-2.0-only
"""Tiny local online autoencoders. Decisions here can request review only."""
from collections import Counter, OrderedDict
import hashlib
import hmac
import json
import math
import os
import random
import secrets
import stat
import tempfile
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
MODEL_MAC = "baseline-v1.mac"
KEY_FILE = "baseline-v1.key"
MAX_MEAN = 0.25
MAX_VARIANCE = 0.15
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


def canonical_state(state):
    return json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sign_state(state, key):
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("Invalid integrity key")
    return hmac.new(bytes(key), canonical_state(state), hashlib.sha256).hexdigest()


def verify_state(state, tag, key):
    return isinstance(tag, str) and len(tag) == 64 and hmac.compare_digest(sign_state(state, key), tag)


def _private_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_size > limit):
            raise ValueError("Unsafe baseline integrity file")
        return os.pread(fd, limit + 1, 0)
    finally:
        os.close(fd)


def _load_or_create_key(state_dir, *, create=False):
    path = state_dir / KEY_FILE
    try:
        key = _private_read(path, 64)
        if len(key) != 32:
            raise ValueError("Invalid baseline integrity key")
        return key
    except FileNotFoundError:
        if not create:
            raise
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


def _write_mac(state_dir, state):
    key = _load_or_create_key(state_dir, create=True)
    tag = sign_state(state, key)
    with tempfile.NamedTemporaryFile(mode="w", dir=state_dir, delete=False) as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(tag)
    os.replace(tmp.name, state_dir / MODEL_MAC)


def _verify_disk_mac(state_dir, state, *, required=False):
    mac_path = state_dir / MODEL_MAC
    if not os.path.lexists(mac_path):
        if required:
            raise ValueError("Missing baseline integrity tag")
        return
    try:
        key = _load_or_create_key(state_dir, create=False)
        tag = _private_read(mac_path, 128).decode("ascii").strip()
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("Baseline integrity verification failed") from exc
    if not verify_state(state, tag, key):
        raise ValueError("Baseline integrity verification failed")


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
            limits = {"samples": 2 ** 52, "alerts": 2 ** 52, "age": 2 ** 52,
                      "mean": MAX_MEAN, "variance": MAX_VARIANCE}
            for k, upper in limits.items():
                v = state[k]
                if type(v) is not type(getattr(self, k)) or not 0 <= v <= upper:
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
            self.mean = min(MAX_MEAN, max(0.0, self.mean + rate * delta))
            self.variance = min(MAX_VARIANCE, max(0.0, (1 - rate) * (self.variance + rate * delta * delta)))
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
    def __init__(self, state=None, *, verify_mac=False, mac=None, key=None):
        if state is not None and (
            type(state) is not dict or set(state) != {"file", "process"} or None in state.values()
        ):
            raise ValueError("Invalid profile")
        self.models = {k: Model(None if state is None else state[k]) for k in ("file", "process")}
        if state is not None:
            if mac is not None or key is not None:
                if not (mac is not None and key is not None and verify_state(state, mac, key)):
                    raise ValueError("Baseline integrity verification failed")
            else:
                import events
                if verify_mac:
                    _verify_disk_mac(events.STATE, state, required=True)
                elif os.path.lexists(events.STATE / MODEL_MAC) and os.path.lexists(events.STATE / MODEL):
                    try:
                        disk = json.loads(_private_read(events.STATE / MODEL, 65536))
                    except (OSError, ValueError):
                        disk = None
                    if disk == state:
                        _verify_disk_mac(events.STATE, state, required=True)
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
                payload = {k: vars(m) for k, m in self.models.items()}
                events.save(MODEL, payload)
                try:
                    if os.path.lexists(events.STATE / MODEL):
                        disk = json.loads(_private_read(events.STATE / MODEL, 65536))
                        if disk == payload:
                            _write_mac(events.STATE, payload)
                except (OSError, ValueError):
                    pass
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

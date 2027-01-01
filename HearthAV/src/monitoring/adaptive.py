# SPDX-License-Identifier: GPL-2.0-only
"""Tiny local online autoencoders. Decisions here can request review only."""
from collections import Counter, OrderedDict, deque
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
import weakref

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
CHECKPOINT_VERSION = 3
MAX_MEAN = 0.25
MAX_VARIANCE = 0.15
WARM = 128
MIN_AGE = 1800
FILE_GROUP_LIMIT = 16
THRESHOLDS = {"sensitive": (3.0, 0.055), "balanced": (4.0, 0.085), "cautious": (5.0, 0.13)}
# Hard alert-threshold ceilings strictly below the [0,1]^D MSE saturation region (< 1.0),
# making threshold-saturation blinding mathematically impossible.
THRESHOLD_CEILINGS = {"sensitive": 0.22, "balanced": 0.28, "cautious": 0.34}
ROBUST_WINDOW = 128
WARM_GUARD = 32
MIN_ROBUST_SCALE = 0.012
WINSOR_MULT = 3.0
QUARANTINE_SCALE_MULT = 2.5
MAX_STEP_NORM_WARMUP = 0.35
MAX_STEP_NORM_POST_WARM = 0.025
DRIFT_WINDOW_UPDATES = 64
MAX_WINDOW_DRIFT_L2 = 0.15
MAX_ANCHOR_DRIFT_L2 = 0.45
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
    return isinstance(tag, str) and tag.isascii() and len(tag) == 64 and hmac.compare_digest(sign_state(state, key), tag)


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
    # Publish a complete key once, even if another monitor starts concurrently.
    with tempfile.NamedTemporaryFile(dir=state_dir) as tmp:
        tmp.write(key)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)
    return key


def activate(x):
    return 1 / (1 + math.exp(-max(-25.0, min(25.0, x))))


def layer(matrix, values):
    return [activate(row[-1] + sum(a * b for a, b in zip(row, values))) for row in matrix]


def _copy_matrix(matrix):
    return [list(row) for row in matrix]


def _checked_matrix(matrix, rows, columns):
    if (not isinstance(matrix, list) or len(matrix) != rows or any(
            not isinstance(row, list) or len(row) != columns
            or any(type(x) not in (float, int) or not -8 <= x <= 8 for x in row)
            for row in matrix)):
        raise ValueError("Invalid neural weights")
    return _copy_matrix(matrix)


def _matrices_l2(enc, dec):
    total = 0.0
    for matrix in (enc, dec):
        for row in matrix:
            for v in row:
                total += v * v
    return math.sqrt(total)


def _weights_l2_diff(enc_a, dec_a, enc_b, dec_b):
    total = 0.0
    for ma, mb in ((enc_a, enc_b), (dec_a, dec_b)):
        for ra, rb in zip(ma, mb):
            for xa, xb in zip(ra, rb):
                d = xa - xb
                total += d * d
    return math.sqrt(total)


def _project_l2_ball(enc, dec, ref_enc, ref_dec, radius):
    dist = _weights_l2_diff(enc, dec, ref_enc, ref_dec)
    if dist <= radius or dist <= 0.0:
        return dist, False
    scale_factor = radius / dist
    for cur, ref in ((enc, ref_enc), (dec, ref_dec)):
        for r_cur, r_ref in zip(cur, ref):
            for j in range(len(r_cur)):
                r_cur[j] = min(8.0, max(-8.0, r_ref[j] + (r_cur[j] - r_ref[j]) * scale_factor))
    return radius, True


def _quantile(sorted_vals, q):
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_vals[0]
    pos = max(0.0, min(1.0, q)) * (n - 1)
    lo = int(math.floor(pos))
    hi = min(n - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class _GuardState:
    """Numeric calibration and drift bounds kept separate from the seven model fields."""

    SAVED = (
        "loss_window",
        "anchor_frozen",
        "anchor_encoder",
        "anchor_decoder",
        "anchor_mean",
        "anchor_scale",
        "window_encoder",
        "window_decoder",
        "window_updates",
        "quarantined_updates",
        "drift_clamped_updates",
        "peak_drift_l2",
    )
    __slots__ = SAVED + ("_calibration",)

    def __init__(self):
        self.loss_window = deque(maxlen=ROBUST_WINDOW)
        self._calibration = None
        self.anchor_frozen = False
        self.anchor_encoder = None
        self.anchor_decoder = None
        self.anchor_mean = 0.0
        self.anchor_scale = MIN_ROBUST_SCALE
        self.window_encoder = None
        self.window_decoder = None
        self.window_updates = 0
        self.quarantined_updates = 0
        self.drift_clamped_updates = 0
        self.peak_drift_l2 = 0.0

    def snapshot(self, model):
        # A checkpoint can itself complete the age gate. Freeze at the same
        # weights and scale the next observation would have used.
        if model.ready() and not self.anchor_frozen:
            median, mad, _ = self.robust_stats(model.mean, model.variance)
            self.freeze_anchor(model.encoder, model.decoder, model.mean, median + 1.4826 * mad)
        state = {key: getattr(self, key) for key in self.SAVED}
        state["loss_window"] = list(self.loss_window)
        return state

    @classmethod
    def restore(cls, model, state):
        if type(state) is not dict or state.keys() != set(cls.SAVED):
            raise ValueError("Invalid calibration schema")
        guard = cls()
        losses = state["loss_window"]
        if (type(losses) is not list or len(losses) > min(model.samples, ROBUST_WINDOW)
                or any(type(x) not in (int, float) or not 0 <= x <= 1 for x in losses)):
            raise ValueError("Invalid calibration window")
        guard.loss_window.extend(float(x) for x in losses)
        if state["anchor_frozen"] is not model.ready():
            raise ValueError("Inconsistent calibration state")
        guard.anchor_frozen = model.ready()
        for key, lower, upper in (("anchor_mean", 0, MAX_MEAN),
                                  ("anchor_scale", MIN_ROBUST_SCALE, 1 + 1.4826),
                                  ("window_updates", 0, DRIFT_WINDOW_UPDATES - 1),
                                  ("quarantined_updates", 0, 2**52),
                                  ("drift_clamped_updates", 0, model.samples),
                                  ("peak_drift_l2", 0, MAX_ANCHOR_DRIFT_L2)):
            value = state[key]
            default = getattr(guard, key)
            if isinstance(default, float):
                if type(value) not in (int, float):
                    raise ValueError("Invalid calibration statistics")
                value = float(value)
            elif type(value) is not type(default):
                raise ValueError("Invalid calibration statistics")
            if (not lower <= value <= upper
                    or (not guard.anchor_frozen and key != "quarantined_updates" and value != default)):
                raise ValueError("Invalid calibration statistics")
            setattr(guard, key, value)
        for prefix, limit in (("anchor", MAX_ANCHOR_DRIFT_L2), ("window", MAX_WINDOW_DRIFT_L2)):
            enc, dec = state[prefix + "_encoder"], state[prefix + "_decoder"]
            if not guard.anchor_frozen:
                if enc is not None or dec is not None:
                    raise ValueError("Unexpected calibration weights")
                continue
            enc = _checked_matrix(enc, H, D + 1)
            dec = _checked_matrix(dec, D, H + 1)
            if _weights_l2_diff(model.encoder, model.decoder, enc, dec) > limit + 1e-9:
                raise ValueError("Inconsistent calibration weights")
            setattr(guard, prefix + "_encoder", enc)
            setattr(guard, prefix + "_decoder", dec)
        return guard

    def freeze_anchor(self, encoder, decoder, mean, scale):
        self.anchor_encoder = _copy_matrix(encoder)
        self.anchor_decoder = _copy_matrix(decoder)
        self.anchor_mean = float(mean)
        self.anchor_scale = max(MIN_ROBUST_SCALE, float(scale))
        self.window_encoder = _copy_matrix(encoder)
        self.window_decoder = _copy_matrix(decoder)
        self.window_updates = 0
        self.anchor_frozen = True

    def add_loss(self, loss):
        self.loss_window.append(loss)
        self._calibration = None

    def robust_stats(self, fallback_mean, fallback_variance):
        n = len(self.loss_window)
        if n < 16:
            std = math.sqrt(max(0.0, fallback_variance))
            return fallback_mean, std / 1.4826, fallback_mean + 2.0 * std
        # With a full enough window the fallback statistics no longer
        # participate. Repeated scoring can reuse these three numbers.
        if self._calibration is not None:
            return self._calibration
        ordered = sorted(self.loss_window)
        med = _quantile(ordered, 0.5)
        abs_dev = sorted(abs(v - med) for v in ordered)
        mad = _quantile(abs_dev, 0.5)
        q95 = _quantile(ordered, 0.95)
        self._calibration = med, mad, q95
        return self._calibration


_GUARD_STATE = weakref.WeakKeyDictionary()


def _aux(model):
    state = _GUARD_STATE.get(model)
    if state is None:
        state = _GuardState()
        if model.ready():
            med, mad, _ = state.robust_stats(model.mean, model.variance)
            state.freeze_anchor(model.encoder, model.decoder, model.mean, med + 1.4826 * mad)
        _GUARD_STATE[model] = state
    return state


_PROCESS_RISKY_INDICES = (0, 1, 2, 4, 5, 6, 11)
# Exclude index 11 (new_code) so routine JIT/dlopen warmups never spike single-flip loss.
_SALIENT_BINARY_INDICES = (0, 1, 2, 4, 5, 6)


def _salient_loss(x, errors, salient_indices=()):
    mse = sum(e * e for e in errors) / D
    if not salient_indices:
        return mse
    salient_sq = max((e * e for i, e in enumerate(errors) if i in salient_indices and x[i] >= 0.5), default=0.0)
    return max(mse, 0.40 * salient_sq)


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
            state = state.copy()
            state["encoder"] = _checked_matrix(state["encoder"], H, D + 1)
            state["decoder"] = _checked_matrix(state["decoder"], D, H + 1)
            limits = {"samples": 2 ** 52, "alerts": 2 ** 52, "age": 2 ** 52,
                      "mean": MAX_MEAN, "variance": MAX_VARIANCE}
            for k, upper in limits.items():
                v = state[k]
                if type(v) is not type(getattr(self, k)) or not 0 <= v <= upper:
                    raise ValueError("Invalid baseline statistics")
            vars(self).update(state)
        aux = _GuardState()
        if self.ready():
            med, mad, _ = aux.robust_stats(self.mean, self.variance)
            aux.freeze_anchor(self.encoder, self.decoder, self.mean, med + 1.4826 * mad)
        _GUARD_STATE[self] = aux

    @property
    def anchor_weights(self):
        aux = _aux(self)
        if not aux.anchor_frozen:
            return None
        return {
            "encoder": _copy_matrix(aux.anchor_encoder),
            "decoder": _copy_matrix(aux.anchor_decoder),
            "mean": aux.anchor_mean,
        }

    def drift_telemetry(self):
        aux = _aux(self)
        med, mad, q95 = aux.robust_stats(self.mean, self.variance)
        mad_sigma = 1.4826 * mad
        robust_scale = max(MIN_ROBUST_SCALE, med + mad_sigma)
        if aux.anchor_frozen:
            anchor_drift = _weights_l2_diff(
                self.encoder, self.decoder, aux.anchor_encoder, aux.anchor_decoder
            )
            window_drift = _weights_l2_diff(
                self.encoder, self.decoder, aux.window_encoder, aux.window_decoder
            )
            mean_drift = self.mean - aux.anchor_mean
        else:
            anchor_drift = window_drift = mean_drift = 0.0
        return {
            "anchor_frozen": aux.anchor_frozen,
            "anchor_mean": round(aux.anchor_mean, 6),
            "mean_drift": round(mean_drift, 6),
            "anchor_drift_l2": round(anchor_drift, 6),
            "max_anchor_drift_l2": MAX_ANCHOR_DRIFT_L2,
            "window_drift_l2": round(window_drift, 6),
            "max_window_drift_l2": MAX_WINDOW_DRIFT_L2,
            "peak_drift_l2": round(aux.peak_drift_l2, 6),
            "quarantined_updates": aux.quarantined_updates,
            "drift_clamped_updates": aux.drift_clamped_updates,
            "robust_median": round(med, 6),
            "robust_mad": round(mad, 6),
            "robust_q95": round(q95, 6),
            "robust_scale": round(robust_scale, 6),
            "window_samples": len(aux.loss_window),
        }

    def ready(self):
        return self.samples >= WARM and self.age >= MIN_AGE

    def observe(self, x, safe, sensitivity, *, corroborated=False, salient_indices=()):
        _check_vector(x)
        aux = _aux(self)
        h = layer(self.encoder, x)
        y = layer(self.decoder, h)
        errors = [a - b for a, b in zip(x, y)]
        loss = _salient_loss(x, errors, salient_indices)
        sigma, floor = THRESHOLDS[sensitivity]
        ceiling = THRESHOLD_CEILINGS[sensitivity]
        med, mad, q95 = aux.robust_stats(self.mean, self.variance)
        mad_sigma = 1.4826 * mad
        robust_scale = max(MIN_ROBUST_SCALE, med + mad_sigma)
        # Freeze the warm-up anchor snapshot as soon as the model completes warm-up (ready()).
        if not aux.anchor_frozen and self.ready():
            aux.freeze_anchor(self.encoder, self.decoder, self.mean, robust_scale)
        ewma_threshold = self.mean + sigma * math.sqrt(self.variance)
        if len(aux.loss_window) >= 16:
            quantile_cap = max(floor, q95 + sigma * mad_sigma)
            raw_threshold = min(ewma_threshold, quantile_cap)
        else:
            raw_threshold = ewma_threshold
        # In a corroborated context, early training errors or a drifting
        # workload must not inflate the review threshold above its fixed floor.
        # Otherwise, strictly enforce the hard anti-saturation ceiling.
        threshold = floor if corroborated else min(ceiling, max(floor, raw_threshold))
        outlier = self.samples >= WARM and loss > threshold
        novel = self.ready() and outlier
        if novel:
            self.alerts += 1
        # Withhold high-loss observations even while waiting for the age gate.
        if safe and not outlier and not corroborated:
            # Self-quarantine high-residual samples so variance spikes or boiling-frog
            # conditioning cannot pull the autoencoder manifold toward attack space.
            if aux.anchor_frozen:
                # Anchor-bounded scale prevents boiling-frog conditioning from inflating the gate.
                effective_scale = min(robust_scale, 1.5 * aux.anchor_scale)
                quarantine_limit = QUARANTINE_SCALE_MULT * effective_scale
                if loss > quarantine_limit:
                    aux.quarantined_updates += 1
                    return novel, loss, threshold, sorted(range(D), key=lambda i: -abs(errors[i]))[:3]
            elif self.samples >= WARM_GUARD:
                # During cold-start warm-up, quarantine extreme burst spikes without
                # rejecting legitimate multimodal benign clusters during calibration.
                warmup_limit = max(0.25, QUARANTINE_SCALE_MULT * robust_scale, QUARANTINE_SCALE_MULT * q95)
                if loss > warmup_limit:
                    aux.quarantined_updates += 1
                    return novel, loss, threshold, sorted(range(D), key=lambda i: -abs(errors[i]))[:3]
            self.samples += 1
            rate = max(0.004, 1 / min(self.samples, 250))
            # Winsorize per-sample residual contribution to [0, 3 * current_scale]
            # during statistics updates so variance-inflation spikes cannot blow up threshold.
            current_scale = max(MIN_ROBUST_SCALE, robust_scale, math.sqrt(self.variance))
            winsor_loss = min(loss, WINSOR_MULT * current_scale)
            delta = max(-WINSOR_MULT * current_scale, min(WINSOR_MULT * current_scale, winsor_loss - self.mean))
            self.mean = min(MAX_MEAN, max(0.0, self.mean + rate * delta))
            self.variance = min(MAX_VARIANCE, max(0.0, (1 - rate) * (self.variance + rate * delta * delta)))
            aux.add_loss(winsor_loss)
            # Huber-weighted & L2-norm-clipped SGD step through 12 -> 5 -> 12 bottleneck.
            huber_w = 1.0 if loss <= robust_scale else (robust_scale / loss)
            lr = 0.18 * huber_w * (0.25 if aux.anchor_frozen else 1.0)
            dy = [e * b * (1 - b) for e, b in zip(errors, y)]
            dh = [
                a * (1 - a) * sum(v * row[i] for v, row in zip(dy, self.decoder))
                for i, a in enumerate(h)
            ]
            d_enc = [[lr * grad * value for value in (*x, 1)] for grad in dh]
            d_dec = [[lr * grad * value for value in (*h, 1)] for grad in dy]
            step_norm = _matrices_l2(d_enc, d_dec)
            max_step = MAX_STEP_NORM_POST_WARM if aux.anchor_frozen else MAX_STEP_NORM_WARMUP
            if step_norm > max_step and step_norm > 0.0:
                shrink = max_step / step_norm
                d_enc = [[v * shrink for v in row] for row in d_enc]
                d_dec = [[v * shrink for v in row] for row in d_dec]
            for matrix, deltas in ((self.encoder, d_enc), (self.decoder, d_dec)):
                for row, drow in zip(matrix, deltas):
                    for j, dv in enumerate(drow):
                        row[j] = min(8.0, max(-8.0, row[j] + dv))
            # Enforce L2 drift bounds relative to the frozen warm-up anchor and update window.
            if aux.anchor_frozen:
                _, clamped_win = _project_l2_ball(
                    self.encoder, self.decoder,
                    aux.window_encoder, aux.window_decoder,
                    MAX_WINDOW_DRIFT_L2,
                )
                anchor_dist, clamped_anc = _project_l2_ball(
                    self.encoder, self.decoder,
                    aux.anchor_encoder, aux.anchor_decoder,
                    MAX_ANCHOR_DRIFT_L2,
                )
                if clamped_win or clamped_anc:
                    aux.drift_clamped_updates += 1
                if anchor_dist > aux.peak_drift_l2:
                    aux.peak_drift_l2 = anchor_dist
                aux.window_updates += 1
                if aux.window_updates >= DRIFT_WINDOW_UPDATES:
                    aux.window_encoder = _copy_matrix(self.encoder)
                    aux.window_decoder = _copy_matrix(self.decoder)
                    aux.window_updates = 0
            elif self.ready():
                aux.freeze_anchor(self.encoder, self.decoder, self.mean, robust_scale)
        return novel, loss, threshold, sorted(range(D), key=lambda i: -abs(errors[i]))[:3]


class Baseline:
    @classmethod
    def from_disk(cls, saved):
        """Authenticate the exact object read by the monitor, without reopening it."""
        import events

        if type(saved) is not dict:
            raise ValueError("Invalid baseline")
        version = saved.get("version", 1)
        try:
            if (saved.keys() == {"version", "state", "mac"} and type(version) is int
                    and version in (2, CHECKPOINT_VERSION)):
                state, tag = saved["state"], saved["mac"]
            elif saved.keys() == {"file", "process"}:
                # A pre-integrity baseline has no trustworthy observations.
                # Start cold, never import unsigned weights. Once a key exists,
                # require the corresponding original tag for v1 migration.
                if not any(os.path.lexists(events.STATE / name) for name in (KEY_FILE, MODEL_MAC)):
                    return cls()
                state = saved
                tag = _private_read(events.STATE / MODEL_MAC, 128).decode("ascii").strip()
            else:
                raise ValueError("Unexpected baseline version")
            key = _load_or_create_key(events.STATE)
        except (OSError, UnicodeError) as exc:
            raise ValueError("Baseline integrity verification failed") from exc
        if type(state) is not dict or not verify_state(state, tag, key):
            raise ValueError("Baseline integrity verification failed")
        if version == CHECKPOINT_VERSION:
            if (state.keys() != {"models", "guards"} or type(state["models"]) is not dict
                    or type(state["guards"]) is not dict or state["guards"].keys() != {"file", "process"}):
                raise ValueError("Unexpected calibration payload")
            profile = cls(state["models"])
            for kind, model in profile.models.items():
                _GUARD_STATE[model] = _GuardState.restore(model, state["guards"][kind])
        else:
            # An authenticated legacy model has no recoverable loss history.
            # Anchor once at its saved weights, then migrate on an enabled save.
            profile = cls(state)
            profile.dirty = True
        return profile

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
            elif kind == "process" and train and not model.ready():
                if any(vector[i] > 0.0 for i in _PROCESS_RISKY_INDICES):
                    train = False
            before = model.samples
            novel, loss, threshold, ranks = model.observe(
                vector, train, sensitivity,
                corroborated=corroborated,
                salient_indices=_SALIENT_BINARY_INDICES if kind == "process" else (),
            )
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
                payload = {"models": {k: vars(m) for k, m in self.models.items()},
                           "guards": {k: _aux(m).snapshot(m) for k, m in self.models.items()}}
                key = _load_or_create_key(events.STATE, create=True)
                # Commit calibration, model weights and their authenticator together.
                # Propagate failures to the monitor and keep the profile dirty.
                events.save(MODEL, {"version": CHECKPOINT_VERSION, "state": payload,
                                    "mac": sign_state(payload, key)})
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

    def drift_telemetry(self):
        with self.lock:
            return {k: v.drift_telemetry() for k, v in self.models.items()}

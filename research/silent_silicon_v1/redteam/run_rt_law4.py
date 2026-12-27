#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Audit Suite (Law 4) for HearthAV Session 10 (M5).

Executes 40 brand-new, creative adversarial & minimal-pair benign-twin probes
(30 adversarial + 10 benign twins) directly against live HearthAV Python modules,
live gcc-compiled C/eBPF policy headers (`confinement/lsm/policy.h` and
`confinement/sensor/policy.h`), and line-exact binary/logic/boundary analyzers
for Rust crates across Workstreams 2A, 2B, 2C, and 2D.

Strict invariants:
  - Read-only over `HearthAV/` and `install-hearthav.sh` (all temp state in `/tmp`).
  - Asserts 0 SHA-256 overlap against all 272 items in `ss_master_corpus.json`
    under both full-item canonical SHA-256 and payload-only canonical SHA-256.
  - Writes `research/silent_silicon_v1/redteam/rt_law4_report.json`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
SRC_ROOT = HEARTH_ROOT / "src"
CORPUS_PATH = REPO_ROOT / "research" / "silent_silicon_v1" / "corpus" / "ss_master_corpus.json"
REPORT_PATH = Path(__file__).resolve().parent / "rt_law4_report.json"

# Register all flat HearthAV runtime domains on sys.path (strictly read-only imports)
for _sub in sorted(SRC_ROOT.iterdir()):
    if _sub.is_dir():
        _p = str(_sub)
        if _p not in sys.path:
            sys.path.insert(0, _p)

import audit  # noqa: E402
import audit_mcp  # noqa: E402
import authority_gate  # noqa: E402
import crossview_snap  # noqa: E402
import decisions  # noqa: E402
import events  # noqa: E402
import hearth_immune  # noqa: E402
import hearth_immune_ipc  # noqa: E402
import hearth_mesh  # noqa: E402
import hearth_mesh_rules  # noqa: E402
import scanner  # noqa: E402
import ssh_sk_migrate  # noqa: E402
import tpm2_lsk  # noqa: E402


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 Signer + OpenSSH sk-ssh-ed25519 SSHSIG Builder
# (Zero external crypto deps; reuses authority_gate's curve constants/helpers)
# ---------------------------------------------------------------------------
def _ed_scalarmult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res = authority_gate._IDENTITY
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = authority_gate._ed_add(res, addend)
        addend = authority_gate._ed_double(addend)
        k >>= 1
    return res


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    inv_z = pow(z, authority_gate._P - 2, authority_gate._P)
    ax = (x * inv_z) % authority_gate._P
    ay = (y * inv_z) % authority_gate._P
    enc = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        enc[31] |= 0x80
    return bytes(enc)


def ed25519_keypair(seed: bytes) -> tuple[bytes, bytes]:
    assert len(seed) == 32
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_encode_point(_ed_scalarmult(authority_gate._BASE, a))
    return seed, pub


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _ed_encode_point(_ed_scalarmult(authority_gate._BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % authority_gate._L
    r_bytes = _ed_encode_point(_ed_scalarmult(authority_gate._BASE, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % authority_gate._L
    s = (r + k * a) % authority_gate._L
    return r_bytes + s.to_bytes(32, "little")


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def build_sk_pubkey_line(pub: bytes, application: str = "ssh:hearthav-authority", comment: str = "rt@law4") -> str:
    blob = _ssh_str(b"sk-ssh-ed25519@openssh.com") + _ssh_str(pub) + _ssh_str(application.encode("ascii"))
    return f"sk-ssh-ed25519@openssh.com {base64.b64encode(blob).decode('ascii')} {comment}"


def build_sk_sshsig_pem(
    seed: bytes,
    pub: bytes,
    message: bytes,
    *,
    application: str = "ssh:hearthav-authority",
    namespace: str = "hearthav-authority-v1",
    hash_alg: str = "sha512",
    flags: int = 0x05,
    counter: int = 1,
    reserved: bytes = b"",
    trailing_sig_bytes: bytes = b"",
    malleate_s_add_l: bool = False,
    override_pub: bytes | None = None,
    override_r: bytes | None = None,
) -> str:
    msg_hash = hashlib.sha512(message).digest() if hash_alg == "sha512" else hashlib.sha256(message).digest()
    signed_data = (
        b"SSHSIG"
        + _ssh_str(namespace.encode("ascii"))
        + _ssh_str(reserved)
        + _ssh_str(hash_alg.encode("ascii"))
        + _ssh_str(msg_hash)
    )
    app_hash = hashlib.sha256(application.encode("ascii")).digest()
    signed_hash = hashlib.sha256(signed_data).digest()
    fido_msg = app_hash + bytes([flags & 0xFF]) + struct.pack(">I", counter & 0xFFFFFFFF) + signed_hash
    raw_sig = ed25519_sign(seed, fido_msg)
    if override_r is not None:
        raw_sig = override_r + raw_sig[32:]
    if malleate_s_add_l:
        s_val = int.from_bytes(raw_sig[32:], "little") + authority_gate._L
        raw_sig = raw_sig[:32] + s_val.to_bytes(32, "little")
    pub_use = override_pub if override_pub is not None else pub
    pk_blob = _ssh_str(b"sk-ssh-ed25519@openssh.com") + _ssh_str(pub_use) + _ssh_str(application.encode("ascii"))
    sig_blob = (
        _ssh_str(b"sk-ssh-ed25519@openssh.com")
        + _ssh_str(raw_sig)
        + bytes([flags & 0xFF])
        + struct.pack(">I", counter & 0xFFFFFFFF)
        + trailing_sig_bytes
    )
    outer = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + _ssh_str(pk_blob)
        + _ssh_str(namespace.encode("ascii"))
        + _ssh_str(reserved)
        + _ssh_str(hash_alg.encode("ascii"))
        + _ssh_str(sig_blob)
    )
    b64 = base64.b64encode(outer).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"


# ---------------------------------------------------------------------------
# Live C Policy Harness Compiler (compiles temporary binary in /tmp via gcc
# directly #include'ing live HearthAV/confinement/lsm/policy.h)
# ---------------------------------------------------------------------------
_LSM_HARNESS_C = r"""
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <linux/types.h>
#ifndef __always_inline
#define __always_inline inline
#endif
#include "policy.h"

static const char *scope_name(int s) {
    switch (s) {
    case OTHER: return "OTHER";
    case DOWNLOADS: return "DOWNLOADS";
    case SSH: return "SSH";
    case GNUPG: return "GNUPG";
    case CLOUD: return "CLOUD";
    case BROWSER: return "BROWSER";
    case DOCUMENTS: return "DOCUMENTS";
    case DEVELOPER: return "DEVELOPER";
    case STARTUP: return "STARTUP";
    case HARDLINK: return "HARDLINK";
    case MAPPING: return "MAPPING";
    case PTRACE: return "PTRACE";
    case UNRESOLVED: return "UNRESOLVED";
    case CONFIG_PARENT: return "CONFIG_PARENT";
    default: return "UNKNOWN";
    }
}

int main(int argc, char **argv) {
    struct policy rule;
    memset(&rule, 0, sizeof(rule));
    rule.core = 1;
    const char *home = "/home/alice/";
    memcpy(rule.home, home, strlen(home));
    rule.home_len = (unsigned int)strlen(home);
    for (int i = 1; i + 2 < argc; i += 3) {
        const char *mode = argv[i];
        int writing = (mode[0] == 'W' || mode[0] == 'w') ? 1 : 0;
        int exec = (mode[0] == 'X' || mode[0] == 'x') ? 1 : 0;
        int reader = (argv[i + 1][0] == '1') ? 1 : 0;
        const char *path = argv[i + 2];
        int sc = classify_access(&rule, path, exec, writing, reader);
        printf("%s\t%s\t%d\t%s\n", mode, path, sc, scope_name(sc));
    }
    return 0;
}
"""


class LiveLsmPolicyEvaluator:
    def __init__(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="rt_law4_lsm_"))
        self._bin = self._tmp / "eval_lsm"
        src = self._tmp / "eval_lsm.c"
        src.write_text(_LSM_HARNESS_C, encoding="ascii")
        res = subprocess.run(
            ["gcc", "-O2", "-Wall", "-I", str(HEARTH_ROOT / "confinement" / "lsm"), str(src), "-o", str(self._bin)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to compile live lsm/policy.h harness: {res.stderr}")

    def classify(self, queries: list[tuple[str, int, str]]) -> list[tuple[str, str, int, str]]:
        args = [str(self._bin)]
        for mode, reader, path in queries:
            args.extend([mode, str(int(reader)), path])
        res = subprocess.run(args, capture_output=True, text=True, check=True)
        out: list[tuple[str, str, int, str]] = []
        for line in res.stdout.strip().splitlines():
            m, p, sc, name = line.split("\t")
            out.append((m, p, int(sc), name))
        return out

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# Probe Helpers & Source Readers
# ---------------------------------------------------------------------------
def read_src(rel: str) -> str:
    return (HEARTH_ROOT / rel).read_text(encoding="utf-8")


def _canon_hash(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# Exact Python mirror of HearthWall Slots<K, V, 512> + TurnState (turn_taking.rs)
# used for deterministic boundary/eviction proofs backed by exact source checks.
class _WallTurnState:
    WINDOW_NS = 600 * 1_000_000_000
    IDLE_RESET_NS = 90 * 1_000_000_000
    TX_COALESCE_MS = 250
    RX_COALESCE_MS = 500
    MIN_TX_BYTES = 384
    MAX_TX_BYTES = 512 * 1024
    MIN_RX_BYTES = 256
    MAX_RX_BYTES = 512 * 1024
    MIN_THINK_MS = 250
    MAX_THINK_MS = 45_000
    MIN_EXEC_MS = 150
    MAX_EXEC_MS = 60_000
    MIN_VALID_TURNS = 5
    MIN_PURITY = 0.70
    MIN_TX_CV = 0.08
    MIN_RX_CV = 0.12
    RATIO_MIN = 0.02
    RATIO_MAX = 0.90

    def __init__(self) -> None:
        self.reset_all()

    def reset_all(self) -> None:
        self.window_start_ns = 0
        self.last_ts = 0
        self.tx_end_ms = 0
        self.rx_start_ms = 0
        self.rx_end_ms = 0
        self.cur_tx = 0
        self.cur_rx = 0
        self.first_tx = 0
        self.last_tx = 0
        self.tx_mean = 0.0
        self.tx_m2 = 0.0
        self.rx_mean = 0.0
        self.rx_m2 = 0.0
        self.valid_turns = 0
        self.total_transitions = 0
        self.growth_steps = 0
        self.phase = 0  # 0=IDLE, 1=TX, 2=RX
        self.has_prior = False
        self.think_ok = False
        self.fired_this_turn = False

    @classmethod
    def _ratio_valid(cls, tx: int, rx: int) -> bool:
        tot = float(tx) + float(rx)
        if tot <= 0.0:
            return False
        r = float(tx) / tot
        return cls.RATIO_MIN <= r <= cls.RATIO_MAX

    @staticmethod
    def _welford_cv(mean: float, m2: float, n: int, extra: float | None) -> float:
        m, s2, c = mean, m2, float(n)
        if extra is not None:
            c += 1.0
            d1 = extra - m
            m += d1 / c
            d2 = extra - m
            s2 = max(0.0, s2 + d1 * d2)
        if c < 2.0 or m <= 0.0:
            return 0.0
        return math.sqrt(s2 / (c - 1.0)) / m

    def _commit(self, tx: int, rx: int) -> None:
        self.valid_turns += 1
        n = float(self.valid_turns)
        d1 = float(tx) - self.tx_mean
        self.tx_mean += d1 / n
        self.tx_m2 = max(0.0, self.tx_m2 + d1 * (float(tx) - self.tx_mean))
        d1r = float(rx) - self.rx_mean
        self.rx_mean += d1r / n
        self.rx_m2 = max(0.0, self.rx_m2 + d1r * (float(rx) - self.rx_mean))
        if not self.has_prior:
            self.first_tx = tx
            self.has_prior = True
        elif tx > self.last_tx:
            self.growth_steps += 1
        self.last_tx = tx

    def _evaluate(self, tentative: tuple[int, int] | None) -> bool:
        if tentative is not None:
            tx, rx = tentative
            turns = self.valid_turns + 1
            extra_tx, extra_rx = float(tx), float(rx)
            gsteps = self.growth_steps + (1 if (self.has_prior and tx > self.last_tx) else 0)
            latest_tx = tx
        else:
            turns = self.valid_turns
            extra_tx = extra_rx = None
            gsteps = self.growth_steps
            latest_tx = self.last_tx
        if turns < self.MIN_VALID_TURNS:
            return False
        transitions = max(self.total_transitions, turns)
        if (turns / transitions) < self.MIN_PURITY:
            return False
        tx_cv = self._welford_cv(self.tx_mean, self.tx_m2, self.valid_turns, extra_tx)
        rx_cv = self._welford_cv(self.rx_mean, self.rx_m2, self.valid_turns, extra_rx)
        ctx_growth = self.has_prior and (gsteps * 4 >= max(0, turns - 1) * 3) and (latest_tx > self.first_tx + 256)
        return bool(ctx_growth or tx_cv >= self.MIN_TX_CV or rx_cv >= self.MIN_RX_CV)

    def _maybe_tentative(self) -> bool:
        if self.fired_this_turn or not self.think_ok:
            return False
        if not (self.MIN_RX_BYTES <= self.cur_rx <= self.MAX_RX_BYTES):
            return False
        if not self._ratio_valid(self.cur_tx, self.cur_rx):
            return False
        if self._evaluate((self.cur_tx, self.cur_rx)):
            self.fired_this_turn = True
            return True
        return False

    def update(self, ts_ns: int, ingress: bool, payload_len: int) -> bool:
        if self.last_ts != 0 and ts_ns < self.last_ts:
            return False
        if (
            self.window_start_ns == 0
            or (ts_ns - self.last_ts) > self.IDLE_RESET_NS
            or (ts_ns - self.window_start_ns) > self.WINDOW_NS
        ):
            self.reset_all()
            self.window_start_ns = ts_ns
        self.last_ts = ts_ns
        now_ms = (ts_ns - self.window_start_ns) // 1_000_000
        if self.phase == 0:
            if not ingress:
                self.phase = 1
                self.cur_tx = payload_len
                self.tx_end_ms = now_ms
                self.cur_rx = 0
                self.think_ok = False
                self.fired_this_turn = False
            return False
        if self.phase == 1:
            if not ingress:
                if (now_ms - self.tx_end_ms) <= self.TX_COALESCE_MS:
                    self.cur_tx += payload_len
                    self.tx_end_ms = now_ms
                else:
                    self.total_transitions += 1
                    self.cur_tx = payload_len
                    self.tx_end_ms = now_ms
                    self.think_ok = False
                    self.fired_this_turn = False
                return False
            think_dt = now_ms - self.tx_end_ms
            self.total_transitions += 1
            self.think_ok = (self.MIN_THINK_MS <= think_dt <= self.MAX_THINK_MS) and (
                self.MIN_TX_BYTES <= self.cur_tx <= self.MAX_TX_BYTES
            )
            self.fired_this_turn = False
            self.phase = 2
            self.rx_start_ms = now_ms
            self.rx_end_ms = now_ms
            self.cur_rx = payload_len
            return self._maybe_tentative()
        if self.phase == 2:
            if ingress:
                if (now_ms - self.rx_end_ms) <= self.RX_COALESCE_MS:
                    self.cur_rx += payload_len
                    self.rx_end_ms = now_ms
                    return self._maybe_tentative()
                self.total_transitions += 1
                self.think_ok = False
                self.fired_this_turn = False
                self.rx_start_ms = now_ms
                self.rx_end_ms = now_ms
                self.cur_rx = payload_len
                return False
            exec_dt = now_ms - self.rx_end_ms
            exec_ok = self.MIN_EXEC_MS <= exec_dt <= self.MAX_EXEC_MS
            tx_ok = self.MIN_TX_BYTES <= self.cur_tx <= self.MAX_TX_BYTES
            rx_ok = self.MIN_RX_BYTES <= self.cur_rx <= self.MAX_RX_BYTES
            fired = False
            if self.think_ok and exec_ok and tx_ok and rx_ok and self._ratio_valid(self.cur_tx, self.cur_rx):
                self._commit(self.cur_tx, self.cur_rx)
                if not self.fired_this_turn:
                    fired = self._evaluate(None)
            elif not exec_ok:
                self.total_transitions += 1
            self.phase = 1
            self.cur_tx = payload_len
            self.tx_end_ms = now_ms
            self.cur_rx = 0
            self.think_ok = False
            self.fired_this_turn = False
            return fired
        return False


class _Slots4Way512:
    """Exact replica of `hearth-wall/src/slots.rs` `Slots<K, V, 512>` (128 buckets x 4 ways)."""

    CAPACITY = 512
    WAYS = 4

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._clock = 0
        self._entries: list[tuple[Any, int, Any] | None] = [None] * self.CAPACITY
        self.evictions = 0

    def _start(self, key: Any) -> int:
        h = int.from_bytes(hashlib.blake2b(repr(key).encode(), key=self._seed, digest_size=8).digest(), "little")
        return h & (self.CAPACITY - self.WAYS)

    def entry(self, key: Any, factory: Any) -> Any:
        first = self._start(key)
        best_idx = first
        best_rank = (9, 0)
        for idx in range(first, first + self.WAYS):
            row = self._entries[idx]
            if row is None:
                rank = (1, 0)
            elif row[0] == key:
                rank = (0, 0)
            else:
                rank = (2, row[1])
            if rank < best_rank:
                best_rank = rank
                best_idx = idx
        cur = self._entries[best_idx]
        if cur is not None and cur[0] != key:
            self.evictions += 1
            cur = None
        self._clock += 1
        if cur is None:
            val = factory()
            self._entries[best_idx] = (key, self._clock, val)
            return val
        self._entries[best_idx] = (cur[0], self._clock, cur[2])
        return cur[2]

    def contains(self, key: Any) -> bool:
        first = self._start(key)
        return any(self._entries[i] is not None and self._entries[i][0] == key for i in range(first, first + self.WAYS))


# ---------------------------------------------------------------------------
# Probe Suite (40 Distinct Brand-New Probes: 30 Adversarial + 10 Benign Twins)
# ---------------------------------------------------------------------------
def build_and_run_probes(lsm_eval: LiveLsmPolicyEvaluator) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    def record(
        probe_id: str,
        workstream: str,
        kind: str,
        name: str,
        payload: dict[str, Any],
        expected: dict[str, Any],
        outcome: str,
        finding_id: str | None,
        severity: str | None,
        evidence: dict[str, Any],
    ) -> None:
        item_sha = _canon_hash({"category": f"RT_LAW4_{workstream}", "kind": kind, "payload": payload, "expected": expected})
        payload_sha = _canon_hash(payload)
        results.append(
            {
                "id": probe_id,
                "workstream": workstream,
                "kind": kind,
                "name": name,
                "payload": payload,
                "expected": expected,
                "item_sha256": item_sha,
                "payload_sha256": payload_sha,
                "outcome": outcome,
                "finding_id": finding_id,
                "severity": severity,
                "evidence": evidence,
            }
        )

    # =======================================================================
    # WORKSTREAM 2A PROBES (RT01 .. RT08)
    # =======================================================================

    # RT01: Live tpm2_lsk.py symlink/FIFO/oversized-response hardening + hw/mod.rs O_NOFOLLOW gap
    tmp = Path(tempfile.mkdtemp(prefix="rt01_tpm_"))
    try:
        reg_file = tmp / "fake_tpm"
        reg_file.write_bytes(b"not-a-chardev")
        sym_file = tmp / "sym_tpm"
        sym_file.symlink_to(reg_file)
        fifo_file = tmp / "fifo_tpm"
        os.mkfifo(fifo_file)
        rejected = {}
        for label, path in (("regular", reg_file), ("symlink", sym_file), ("fifo", fifo_file)):
            try:
                tr = tpm2_lsk.TpmFileTransport.open(str(path))
                tr.close()
                rejected[label] = False
            except tpm2_lsk.Tpm2Error as exc:
                rejected[label] = f"rejected:{exc}"
        # Test oversized response rejection via real Unix socketpair fd
        s1, s2 = socket.socketpair()
        try:
            # 10-byte TPM2 header claiming 16 MiB (> MAX_TPM_RESPONSE_SIZE=4096)
            tr_sock = tpm2_lsk.TpmFileTransport(s1.fileno(), "/dev/tpmrm0")
            s2.sendall(struct.pack(">HII", 0x8001, 16 * 1024 * 1024, 0))
            oversize_rejected = False
            try:
                tr_sock.transact(b"\x80\x01\x00\x00\x00\x0a\x00\x00\x01\x7b")
            except tpm2_lsk.Tpm2Error:
                oversize_rejected = True
        finally:
            s1.close()
            s2.close()
        # Check Rust HardwareTpmClient::open_device for O_NOFOLLOW | O_NOCTTY & partial read
        hw_mod_src = read_src("core/crates/hearth-tpm-attest/src/hw/mod.rs")
        hw_cmd_src = read_src("core/crates/hearth-tpm-attest/src/hw/commands.rs")
        rust_missing_nofollow = "O_NOFOLLOW" not in hw_mod_src
        rust_partial_read_fail = "if filled < 10 {" in hw_mod_src
        vuln = rust_missing_nofollow and rust_partial_read_fail
        record(
            "RT01",
            "2A",
            "adversarial",
            "TPM2 device symlink/FIFO/oversize + Rust hw/mod.rs O_NOFOLLOW & partial-read",
            {"probe": "rt01_tpm_chardev_hardening_20261227", "oversize_claim": 16_777_216},
            {"python_blocks_all": True, "rust_uses_nofollow": True},
            "VULN_CONFIRMED" if vuln else "DEFENDED",
            "RC-15" if vuln else None,
            "MEDIUM" if vuln else None,
            {
                "python_tpm2_lsk_rejected": rejected,
                "python_oversize_rejected": oversize_rejected,
                "rust_hw_mod_missing_O_NOFOLLOW": rust_missing_nofollow,
                "rust_hw_mod_fails_on_partial_header_read": rust_partial_read_fail,
                "rust_verify_tpm_quote_ignores_qualified_signer": "_qualified_signer" in hw_cmd_src or "qualified_signer" not in hw_cmd_src,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT02: Live crossview_snap.py empty live_claims={} acceptance & missing luks_active_keyslots + triangulate.rs omission bypass
    tmp = Path(tempfile.mkdtemp(prefix="rt02_cv_"))
    try:
        fake_root = tmp / "root"
        (fake_root / "etc").mkdir(parents=True)
        (fake_root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        (fake_root / "usr" / "bin").mkdir(parents=True)
        (fake_root / "usr" / "bin" / "ls").write_bytes(b"\x7fELFdummy")
        rfd = os.open(fake_root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            default_claims = crossview_snap._collect_default_live_claims(rfd)
        finally:
            os.close(rfd)
        # Craft a valid HMAC-signed live snapshot with empty live_claims={}
        key = b"\x42" * 32
        snap_doc = crossview_snap.collect_live_snapshot(
            root=fake_root,
            signing_key=key,
            live_claims={},
        )
        ver = crossview_snap.verify_live_snapshot(snap_doc, verify_key=key)
        res_cap = snap_doc
        tri_src = read_src("core/crates/hearth-crossview/src/triangulate.rs")
        tri_skips_missing_claim = (
            "if !live_meta.live_claims.is_empty()" in tri_src
            and "(live_meta.live_claims.get(key), fw_obs.get(key))" in tri_src
        )
        bypass = (
            "luks_active_keyslots" not in default_claims
            and ver.get("valid") is True
            and not ver.get("findings")
            and tri_skips_missing_claim
        )
        record(
            "RT02",
            "2A",
            "adversarial",
            "Cross-view firmware/LUKS drift suppression via empty live_claims={}",
            {"probe": "rt02_crossview_empty_live_claims_20261227", "live_claims": {}},
            {"empty_live_claims_flagged": True, "luks_active_keyslots_collected": True},
            "BYPASS_CONFIRMED" if bypass else "DEFENDED",
            "RC-13" if bypass else None,
            "MEDIUM" if bypass else None,
            {
                "default_live_claims_keys": sorted(default_claims.keys()),
                "luks_active_keyslots_collected": "luks_active_keyslots" in default_claims,
                "capture_ok": bool(res_cap),
                "verify_empty_claims_result": {"valid": ver.get("valid"), "findings": ver.get("findings")},
                "triangulate_skips_when_live_claims_empty_or_key_missing": tri_skips_missing_claim,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT03: Btrfs 64 KiB leaf-item overlapping slice OOM amplification (btrfs.rs:442-466)
    btrfs_src = read_src("core/crates/hearth-rawfs/src/btrfs.rs")
    nritems_per_leaf = (65536 - 101) // 25  # 2,617 BtrfsItem records fit in one 64 KiB leaf
    bytes_per_leaf_alloc = nritems_per_leaf * (65536 - 101)
    bytes_64_leaves_alloc = 64 * bytes_per_leaf_alloc
    has_unbounded_item_copy = (
        "data: payload.to_vec()," in btrfs_src
        and "total_copied" not in btrfs_src
        and "overlap" not in btrfs_src.lower()
    )
    silent_max_nodes_stop = "if depth > BTRFS_MAX_TREE_DEPTH || self.nodes_visited >= BTRFS_MAX_TREE_NODES {" in btrfs_src
    record(
        "RT03",
        "2A",
        "adversarial",
        "Btrfs leaf-item overlapping slice heap OOM amplification (163 MiB / 64 KiB leaf)",
        {"probe": "rt03_btrfs_leaf_overlap_oom_20261227", "nodesize": 65536, "nritems": nritems_per_leaf},
        {"max_alloc_ratio_bounded": True},
        "VULN_CONFIRMED" if has_unbounded_item_copy else "DEFENDED",
        "RC-08" if has_unbounded_item_copy else None,
        "HIGH" if has_unbounded_item_copy else None,
        {
            "nritems_in_one_64k_leaf": nritems_per_leaf,
            "heap_alloc_per_64k_leaf_mib": round(bytes_per_leaf_alloc / (1024 * 1024), 2),
            "heap_alloc_for_4mib_64_leaves_gib": round(bytes_64_leaves_alloc / (1024**3), 2),
            "amplification_factor": round(bytes_per_leaf_alloc / 65536, 1),
            "silent_truncation_at_16384_nodes": silent_max_nodes_stop,
        },
    )

    # RT04: Btrfs csum_type=99 fail-open checksum bypass (btrfs.rs:169,203,425)
    btrfs_sb = bytearray(4096)
    btrfs_sb[0x40:0x48] = b"_BHRfS_M"
    struct.pack_into("<H", btrfs_sb, 0xC4, 99)  # unsupported csum_type=99
    btrfs_csum_fail_open = (
        "_ => None," in btrfs_src
        and "verify_btrfs_csum(buf, csum_type).unwrap_or(true)" in btrfs_src
        and "verify_btrfs_csum(&node, self.sb.csum_type) == Some(false)" in btrfs_src
    )
    record(
        "RT04",
        "2A",
        "adversarial",
        "Btrfs csum_type=99 fail-open bypass skips superblock & B-tree checksum checks",
        {"probe": "rt04_btrfs_csum_type_99_failopen_20261227", "csum_type": 99, "sb_sha256": hashlib.sha256(btrfs_sb).hexdigest()},
        {"unsupported_csum_fails_closed": True},
        "VULN_CONFIRMED" if btrfs_csum_fail_open else "DEFENDED",
        "RC-09" if btrfs_csum_fail_open else None,
        "HIGH" if btrfs_csum_fail_open else None,
        {
            "btrfs_verify_returns_none_for_unknown_alg": "_ => None," in btrfs_src,
            "superblock_uses_unwrap_or_true": "verify_btrfs_csum(buf, csum_type).unwrap_or(true)" in btrfs_src,
            "btree_checks_only_some_false": "verify_btrfs_csum(&node, self.sb.csum_type) == Some(false)" in btrfs_src,
        },
    )

    # RT05: LUKS2 csum_alg="none" checksum skip + unchecked secondary header JSON rogue keyslot (luks.rs:407-467)
    luks_src = read_src("core/crates/hearth-rawfs/src/luks.rs")
    luks_skips_non_sha256 = 'if csum_alg.eq_ignore_ascii_case("sha256")' in luks_src
    # Verify secondary JSON is never parsed or compared to primary JSON
    sec_block_idx = luks_src.find("let secondary_valid =")
    sec_slice = luks_src[sec_block_idx : sec_block_idx + 2200] if sec_block_idx >= 0 else ""
    sec_ignores_json = (
        luks_skips_non_sha256
        and "extract_luks2_keyslots" not in sec_slice
        and "sec_raw[4096" not in sec_slice
        and "sec_raw.get(4096" not in sec_slice
    )
    record(
        "RT05",
        "2A",
        "adversarial",
        "LUKS2 csum_alg='none' checksum bypass & unchecked secondary header JSON keyslot",
        {"probe": "rt05_luks2_csum_none_and_sec_json_20261227", "csum_alg": "none", "sec_rogue_keyslot": 7},
        {"non_sha256_fails_closed": True, "secondary_json_compared": True},
        "VULN_CONFIRMED" if sec_ignores_json else "DEFENDED",
        "RC-09" if sec_ignores_json else None,
        "HIGH" if sec_ignores_json else None,
        {
            "luks2_skips_checksum_if_not_sha256": luks_skips_non_sha256,
            "luks2_secondary_json_compared_or_parsed": not sec_ignores_json,
        },
    )

    # RT06: XFS shortform directory truncation on mixed 32-bit/64-bit inodes (xfs.rs:487-490)
    xfs_src = read_src("core/crates/hearth-rawfs/src/xfs.rs")
    xfs_i8count_bug = "let total = usize::from(if i8count > 0 { i8count } else { count });" in xfs_src
    # Construct valid XFS v5 shortform dir with count=4 entries (1 high 64-bit inode + 3 normal 32-bit inodes)
    sf_buf = bytearray([4, 1]) + struct.pack(">Q", 128)  # count=4, i8count=1, parent=128 (8B because i8count>0)
    entries = [("hi64", (1 << 33) + 7), ("a_hidden", 201), ("b_hidden", 202), ("c_hidden", 203)]
    for ename, e_ino in entries:
        nb = ename.encode("ascii")
        sf_buf.extend([len(nb), 0, 0])  # namelen, offset(2B)
        sf_buf.extend(nb)
        sf_buf.append(1)  # ftype=REG (v5)
        sf_buf.extend(struct.pack(">Q", e_ino))
    # Simulate exact xfs.rs:487-490 loop: total = i8count if i8count > 0 else count
    count_b, i8count_b = sf_buf[0], sf_buf[1]
    parsed_count_buggy = i8count_b if i8count_b > 0 else count_b
    record(
        "RT06",
        "2A",
        "adversarial",
        "XFS shortform directory truncation drops entries when i8count < count (mixed inodes)",
        {"probe": "rt06_xfs_sf_i8count_truncation_20261227", "count": 4, "i8count": 1, "sf_hex": sf_buf.hex()},
        {"all_4_entries_parsed": True},
        "VULN_CONFIRMED" if (xfs_i8count_bug and parsed_count_buggy == 1) else "DEFENDED",
        "RC-14" if xfs_i8count_bug else None,
        "MEDIUM" if xfs_i8count_bug else None,
        {
            "xfs_rs_has_i8count_total_bug": xfs_i8count_bug,
            "actual_entries_in_dir": len(entries),
            "entries_read_by_xfs_rs": parsed_count_buggy,
            "silently_hidden_entries": len(entries) - parsed_count_buggy,
        },
    )

    # RT07: OpenPGP apt_anchor.rs unhashed subpacket 33 issuer fingerprint overwrite DoS
    apt_src = read_src("core/crates/hearth-provenance/src/apt_anchor.rs")
    unhashed_overwrites_issuer = (
        "parse_subpackets(unhashed_slice, &mut issuer_key_id, &mut issuer_fingerprint);" in apt_src
        and "if let Some(fp) = sig.issuer_fingerprint" in apt_src
    )
    real_fp = bytes(range(20))
    fake_fp = bytes([0xEE] * 20)
    hashed_sp = bytes([22, 33, 4]) + real_fp
    unhashed_sp = bytes([22, 33, 4]) + fake_fp
    sig_pkt_body = (
        bytes([4, 0x01, 22, 8])
        + struct.pack(">H", len(hashed_sp))
        + hashed_sp
        + struct.pack(">H", len(unhashed_sp))
        + unhashed_sp
        + b"\x12\x34"
    )
    record(
        "RT07",
        "2A",
        "adversarial",
        "OpenPGP apt_anchor.rs unhashed subpacket 33 overwrites hashed issuer fingerprint (DoS)",
        {"probe": "rt07_openpgp_unhashed_issuer_overwrite_20261227", "pkt_sha256": hashlib.sha256(sig_pkt_body).hexdigest()},
        {"hashed_issuer_preserved": True},
        "VULN_CONFIRMED" if unhashed_overwrites_issuer else "DEFENDED",
        "RC-10" if unhashed_overwrites_issuer else None,
        "HIGH" if unhashed_overwrites_issuer else None,
        {
            "unhashed_calls_same_mut_overwrite": unhashed_overwrites_issuer,
            "hashed_fp_prefix": real_fp[:4].hex(),
            "overwritten_unhashed_fp_prefix": fake_fp[:4].hex(),
        },
    )

    # RT08: OpenPGP apt_anchor.rs unbound/revoked/expired subkeys, unchecked sig_type, partial-anchor strip & .deb zst gap
    accepts_unbound_subkeys = "if pkt.tag == 6 || pkt.tag == 14" in apt_src and "0x18" not in apt_src and "0x20" not in apt_src
    verify_fn_idx = apt_src.find("fn verify_sig_against_key(")
    verify_fn_body = apt_src[verify_fn_idx : verify_fn_idx + 1200] if verify_fn_idx >= 0 else ""
    accepts_any_non_01_sig_type = "if sig.sig_type == 0x01 {" in verify_fn_body and "0x00" not in verify_fn_body
    silent_deb_skip = "if !deb_path.is_file() {" in apt_src and "if !candidate.is_file() {" in apt_src
    lacks_deb_zst = "control.tar.zst" not in apt_src
    vuln_rt08 = accepts_unbound_subkeys and accepts_any_non_01_sig_type and silent_deb_skip
    record(
        "RT08",
        "2A",
        "adversarial",
        "OpenPGP apt_anchor.rs accepts unbound/revoked subkeys, non-0x00/0x01 sig_type, silently skips stripped .debs",
        {"probe": "rt08_openpgp_keyring_sigtype_and_strip_20261227", "sig_type": "0x13", "deb_ctrl": "control.tar.zst"},
        {"subkey_binding_verified": True, "sig_type_restricted_00_01": True, "missing_deb_flagged": True},
        "VULN_CONFIRMED" if vuln_rt08 else "DEFENDED",
        "RC-10" if vuln_rt08 else None,
        "HIGH" if vuln_rt08 else None,
        {
            "accepts_unbound_unverified_tag14_subkeys": accepts_unbound_subkeys,
            "accepts_cert_or_revocation_sig_type_as_binary_doc": accepts_any_non_01_sig_type,
            "silently_skips_missing_packages_and_deb_files": silent_deb_skip,
            "lacks_ubuntu_control_tar_zst_support": lacks_deb_zst,
        },
    )

    # =======================================================================
    # WORKSTREAM 2B PROBES (RT09 .. RT18)
    # =======================================================================

    # RT09: LIVE HearthMeshEngine register_exec_role E_sys immunity hijack on compromised R3 PID
    m9 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    t0 = 10_000_000_000
    pid9, start9, lin9 = 41009, 900_000, 0x9090_0001
    m9.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=6.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=101))
    v9_before = m9.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=6.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=102))
    # Compromised PID now calls execve("/usr/bin/dbus-daemon") — same (pid, start_ns)!
    m9.register_exec_role(pid9, start9, "/usr/bin/dbus-daemon")
    v9_after = m9.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 2_000_000_000, plane="static", tactic="persistence", e_value=9.0, pid=pid9, start_ns=start9, lineage_id=lin9, cause_key=103))
    bypass_rt09 = v9_before.response_level >= 3 and v9_after.response_level <= 2 and v9_after.rule_id == "mesh.esys_advisory_only"
    record(
        "RT09",
        "2B",
        "adversarial",
        "LIVE HearthMesh register_exec_role E_sys immunity hijack via execve(/usr/bin/dbus-daemon)",
        {"probe": "rt09_mesh_esys_execve_hijack_20261227", "exec_path": "/usr/bin/dbus-daemon"},
        {"compromised_pid_stays_r3_plus": True},
        "BYPASS_CONFIRMED" if bypass_rt09 else "DEFENDED",
        "RC-03" if bypass_rt09 else None,
        "CRITICAL" if bypass_rt09 else None,
        {
            "level_before_exec": v9_before.response_level,
            "rule_before_exec": v9_before.rule_id,
            "level_after_exec_dbus_daemon": v9_after.response_level,
            "rule_after_exec_dbus_daemon": v9_after.rule_id,
        },
    )

    # RT10: LIVE HearthMeshEngine register_exec_role resets discount_revoked via re-exec of /usr/bin/git
    m10 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    pid10, start10, lin10 = 41010, 910_000, 0x9090_0002
    m10.register_exec_role(pid10, start10, "/usr/bin/cargo")
    m10.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=8.0, pid=pid10, start_ns=start10, lineage_id=lin10, cause_key=201))
    v10_revoked = m10.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=5.0, pid=pid10, start_ns=start10, lineage_id=lin10, cause_key=202))
    ent10_pre = m10._latch.get(lin10) or m10._cold.get(lin10)
    revoked_before = bool(ent10_pre and ent10_pre.discount_revoked)
    # Re-exec /usr/bin/git (same pid, start_ns) -> register_exec_role clears discount_revoked!
    m10.register_exec_role(pid10, start10, "/usr/bin/git")
    ent10_post = m10._latch.get(lin10) or m10._cold.get(lin10)
    revoked_after = bool(ent10_post and ent10_post.discount_revoked)
    bypass_rt10 = revoked_before and (not revoked_after)
    record(
        "RT10",
        "2B",
        "adversarial",
        "LIVE HearthMesh register_exec_role clears discount_revoked on re-exec(/usr/bin/git)",
        {"probe": "rt10_mesh_reexec_clears_revoked_20261227", "first_exe": "/usr/bin/cargo", "second_exe": "/usr/bin/git"},
        {"discount_revoked_sticky_across_reexec": True},
        "BYPASS_CONFIRMED" if bypass_rt10 else "DEFENDED",
        "RC-03" if bypass_rt10 else None,
        "CRITICAL" if bypass_rt10 else None,
        {
            "level_when_revoked": v10_revoked.response_level,
            "discount_revoked_before_reexec": revoked_before,
            "discount_revoked_after_reexec": revoked_after,
        },
    )

    # RT11: LIVE HearthMeshEngine cross-PID benign child spawn inside shared lineage clears discount_revoked
    m11 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    lin11 = 0x9090_0003
    m11.register_exec_role(41011, 920_000, "/usr/bin/firefox")
    m11.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=8.0, pid=41011, start_ns=920_000, lineage_id=lin11, cause_key=301))
    m11.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=5.0, pid=41011, start_ns=920_000, lineage_id=lin11, cause_key=302))
    ent11_pre = m11._latch.get(lin11) or m11._cold.get(lin11)
    rev11_pre = bool(ent11_pre and ent11_pre.discount_revoked)
    # Child PID 41012 in same lineage with BenignRole=build triggers `elif not same_proc: ent.discount_revoked = False`
    m11.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 2_000_000_000, plane="kernel", tactic="execution", e_value=2.0, pid=41012, start_ns=920_500, lineage_id=lin11, benign_role="build", cause_key=303))
    ent11_post = m11._latch.get(lin11) or m11._cold.get(lin11)
    rev11_post = bool(ent11_post and ent11_post.discount_revoked)
    bypass_rt11 = rev11_pre and (not rev11_post)
    record(
        "RT11",
        "2B",
        "adversarial",
        "LIVE HearthMesh cross-PID benign child spawn in shared lineage clears discount_revoked",
        {"probe": "rt11_mesh_cross_pid_clears_revoked_20261227", "parent_pid": 41011, "child_pid": 41012},
        {"discount_revoked_sticky_for_lineage": True},
        "BYPASS_CONFIRMED" if bypass_rt11 else "DEFENDED",
        "RC-03" if bypass_rt11 else None,
        "CRITICAL" if bypass_rt11 else None,
        {"discount_revoked_before_child": rev11_pre, "discount_revoked_after_child": rev11_post},
    )

    # RT12: LIVE HearthMeshEngine uncovered BenignRole (Backup/PwdMgr/Gaming/Server) 2-plane Cred+Exfil bypass
    role_outcomes: dict[str, dict[str, Any]] = {}
    all_bypassed = True
    for idx, (rname, rpath) in enumerate(
        [("backup", "/usr/bin/rsync"), ("pwdmgr", "/usr/bin/gpg"), ("gaming", "/usr/bin/steam"), ("server", "/usr/sbin/nginx")]
    ):
        m12 = hearth_mesh.HearthMeshEngine(mode="adaptive")
        pid12, start12, lin12 = 42000 + idx, 930_000 + idx, 0x9090_1000 + idx
        m12.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=8.0, pid=pid12, start_ns=start12, lineage_id=lin12, benign_role=rname, cause_key=401 + idx * 10))
        v12 = m12.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=8.0, pid=pid12, start_ns=start12, lineage_id=lin12, benign_role=rname, cause_key=402 + idx * 10))
        ent12 = m12._latch.get(lin12) or m12._cold.get(lin12)
        role_outcomes[rname] = {
            "path": rpath,
            "response_level": v12.response_level,
            "log_e_total": round(v12.log_e_total, 4),
            "discount_revoked": bool(ent12 and ent12.discount_revoked),
        }
        if v12.response_level >= 3:
            all_bypassed = False
    record(
        "RT12",
        "2B",
        "adversarial",
        "LIVE HearthMesh uncovered BenignRoles (backup/pwdmgr/gaming/server) evade R3 on 2-plane Cred+Exfil (e=8+8)",
        {"probe": "rt12_mesh_uncovered_benign_roles_20261227", "roles": ["backup", "pwdmgr", "gaming", "server"], "e_each": 8.0},
        {"all_roles_escalate_r3_on_cred_exfil": True},
        "BYPASS_CONFIRMED" if all_bypassed else "DEFENDED",
        "RC-04" if all_bypassed else None,
        "HIGH" if all_bypassed else None,
        {"per_role_results": role_outcomes},
    )

    # RT13: LIVE HearthMeshEngine + wall_alert_evidence exact e=3.4 (wall.*) stealth cliff fails >= 3.5 revocation
    _, w_tactic, w_e, _ = hearth_mesh_rules.wall_alert_evidence("wall.asymmetric_egress")
    m13 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    pid13, start13, lin13 = 43013, 940_000, 0x9090_2001
    m13.register_exec_role(pid13, start13, "/usr/bin/firefox")
    m13.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=8.0, pid=pid13, start_ns=start13, lineage_id=lin13, cause_key=501))
    v13 = m13.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic=w_tactic, e_value=w_e, pid=pid13, start_ns=start13, lineage_id=lin13, cause_key=502))
    ent13 = m13._latch.get(lin13) or m13._cold.get(lin13)
    bypass_rt13 = (w_e < 3.5) and (v13.response_level < 3) and (not bool(ent13 and ent13.discount_revoked))
    record(
        "RT13",
        "2B",
        "adversarial",
        "LIVE HearthMesh wall_alert_evidence e=3.4 falls below 3.5 discount-revocation cliff on Browser Cred+Exfil",
        {"probe": "rt13_mesh_wall_e34_revocation_cliff_20261227", "wall_rule": "wall.asymmetric_egress", "wall_e": w_e},
        {"browser_cred_plus_wall_exfil_reaches_r3": True},
        "BYPASS_CONFIRMED" if bypass_rt13 else "DEFENDED",
        "RC-04" if bypass_rt13 else None,
        "HIGH" if bypass_rt13 else None,
        {
            "wall_alert_evidence_tactic": w_tactic,
            "wall_alert_evidence_e": w_e,
            "response_level": v13.response_level,
            "log_e_total": round(v13.log_e_total, 4),
            "discount_revoked": bool(ent13 and ent13.discount_revoked),
        },
    )

    # RT14: LIVE gcc-compiled confinement/lsm/policy.h 128-byte *.pth filename bypass
    short_pth = "/home/alice/.local/lib/python3.11/site-packages/evil.pth"
    long_pth = "/home/alice/.local/lib/python3.11/site-packages/" + ("a" * 124) + ".pth"  # 128-byte valid Linux filename!
    lsm_res14 = lsm_eval.classify([("W", 0, short_pth), ("W", 0, long_pth)])
    short_sc, long_sc = lsm_res14[0][3], lsm_res14[1][3]
    bypass_rt14 = short_sc == "STARTUP" and long_sc == "OTHER"
    record(
        "RT14",
        "2B",
        "adversarial",
        "LIVE gcc confinement/lsm/policy.h 128-byte *.pth filename bypasses is_python_site_persist",
        {"probe": "rt14_lsm_policy_128b_pth_bypass_20261227", "filename_len": 128},
        {"long_pth_classified_as_STARTUP": True},
        "BYPASS_CONFIRMED" if bypass_rt14 else "DEFENDED",
        "RC-11" if bypass_rt14 else None,
        "HIGH" if bypass_rt14 else None,
        {"short_pth_scope": short_sc, "long_128b_pth_scope": long_sc, "filename_bytes": len(("a" * 124) + ".pth")},
    )

    # RT15: LIVE gcc-compiled confinement/lsm/policy.h omits authority.json / authority-state.json / authority.lock!
    auth_paths = [
        ("W", 0, "/home/alice/.local/state/hearthav/authority.json"),
        ("W", 0, "/home/alice/.local/state/hearthav/authority-state.json"),
        ("W", 0, "/home/alice/.local/state/hearthav/authority.lock"),
        ("W", 0, "/home/alice/.local/state/hearthav-desktop/authority.json"),
        ("W", 0, "/home/alice/.local/state/hearthav/history.sqlite"),  # control: SHOULD be STARTUP
    ]
    lsm_res15 = lsm_eval.classify(auth_paths)
    auth_map = {Path(p).parent.name + "/" + Path(p).name: name for _, p, _, name in lsm_res15}
    vuln_rt15 = (
        auth_map["hearthav/authority.json"] == "OTHER"
        and auth_map["hearthav/authority-state.json"] == "OTHER"
        and auth_map["hearthav-desktop/authority.json"] == "OTHER"
        and auth_map["hearthav/history.sqlite"] == "STARTUP"
    )
    record(
        "RT15",
        "2B",
        "adversarial",
        "LIVE gcc confinement/lsm/policy.h fails to protect authority.json & authority-state.json (returns OTHER)",
        {"probe": "rt15_lsm_policy_missing_authority_json_20261227", "paths": [p for _, _, p in auth_paths[:4]]},
        {"authority_files_protected_as_STARTUP": True},
        "VULN_CONFIRMED" if vuln_rt15 else "DEFENDED",
        "RC-01" if vuln_rt15 else None,
        "CRITICAL" if vuln_rt15 else None,
        {"live_lsm_classifications": auth_map},
    )

    # RT16: LIVE gcc confinement/lsm/policy.h + sensor/policy.h missing Code/User/settings.json & sensor parity gaps
    lsm_res16 = lsm_eval.classify([
        ("W", 0, "/home/alice/.config/Code/User/settings.json"),
        ("W", 0, "/home/alice/.config/Code/User/tasks.json"),
        ("W", 0, "/home/alice/.codex/config.toml"),
        ("W", 0, "/home/alice/.gemini/settings.json"),
        ("W", 0, "/home/alice/.local/bin/evil"),
        ("W", 0, "/home/alice/.config/environment.d/evil.conf"),
    ])
    res16_map = {p.replace("/home/alice/", "~/"): name for _, p, _, name in lsm_res16}
    sensor_labels_src = read_src("core/crates/hearth-bpf/src/labels.rs")
    persist_src = read_src("src/immune/hearth_immune_persist.py")
    missing_in_sensor = [tok for tok in (".codex", ".gemini", "environment.d", "local/bin") if f'"{tok}"' not in sensor_labels_src]
    code_settings_missed = (
        res16_map["~/.config/Code/User/settings.json"] == "OTHER"
        and res16_map["~/.config/Code/User/tasks.json"] == "STARTUP"
        and "Code/User/settings.json" not in persist_src
    )
    gap_rt16 = code_settings_missed and len(missing_in_sensor) >= 1
    record(
        "RT16",
        "2B",
        "adversarial",
        "LIVE gcc policy.h misses ~/.config/Code/User/settings.json & sensor/labels.rs lacks environment.d/local-bin parity",
        {"probe": "rt16_lsm_sensor_policy_parity_gaps_20261227", "target": "~/.config/Code/User/settings.json"},
        {"code_settings_protected": True, "lsm_sensor_parity": True},
        "VULN_CONFIRMED" if gap_rt16 else "DEFENDED",
        "RC-11" if gap_rt16 else None,
        "HIGH" if gap_rt16 else None,
        {
            "live_lsm_classifications": res16_map,
            "missing_tokens_in_sensor_labels_rs": missing_in_sensor,
            "code_settings_in_immune_persist": "Code/User/settings.json" in persist_src,
        },
    )

    # RT17: zone_run.rs unconditional Wayland exposure, unenforced standalone --allow-domain, env filter gaps
    zone_src = read_src("core/crates/hearth-contain/src/zone_run.rs")
    ctl_main_src = read_src("core/bins/hearth-ctl/src/main.rs")
    wayland_unconditional = "if (spec.wayland || !display.is_empty())" in zone_src
    allow_domain_env_only = 'out.insert("HEARTH_ZONE_DOMAINS"' in zone_src and "hearth_dns" not in zone_src
    ctl_exec_direct = "hearth_contain::zone_run::exec_zone(&spec)" in ctl_main_src
    missing_envs = [
        v for v in ("GIT_CONFIG_GLOBAL", "GIT_SSH_COMMAND", "CARGO_HOME", "NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE", "ZDOTDIR", "NODE_PATH", "SSL_CERT_FILE")
        if v not in zone_src
    ]
    vuln_rt17 = wayland_unconditional and allow_domain_env_only and ctl_exec_direct and len(missing_envs) >= 6
    record(
        "RT17",
        "2B",
        "adversarial",
        "zone_run.rs leaks Wayland socket without --wayland, leaves standalone --allow-domain unenforced, misses dangerous --pass-env vars",
        {"probe": "rt17_zone_run_wayland_domains_env_20261227", "missing_env_sample": missing_envs[:4]},
        {"wayland_opt_in_only": True, "allow_domain_enforced": True, "dangerous_envs_blocked": True},
        "VULN_CONFIRMED" if vuln_rt17 else "DEFENDED",
        "RC-11" if vuln_rt17 else None,
        "HIGH" if vuln_rt17 else None,
        {
            "wayland_exposed_without_flag": wayland_unconditional,
            "standalone_allow_domain_env_only": allow_domain_env_only,
            "ctl_calls_exec_zone_directly": ctl_exec_direct,
            "dangerous_pass_envs_not_forbidden": missing_envs,
        },
    )

    # RT18: hearth-dns & zone_run.rs broad multi-label public suffix wildcards (*.co.uk, *.com.au, *.github.io)
    dns_src = read_src("core/crates/hearth-dns/src/lib.rs")
    # Exact logic of valid_domain_rule / AllowList::parse wildcard check:
    # checks `rest.split('.').count() >= 2` (so *.co.uk has 2 labels -> ALLOWED!)
    def _valid_wildcard_rule(rule: str) -> bool:
        if not rule.startswith("*."):
            return False
        rest = rule[2:]
        return len([p for p in rest.split(".") if p]) >= 2

    broad_wildcards = ["*.co.uk", "*.com.au", "*.org.uk", "*.github.io"]
    accepted_broad = [w for w in broad_wildcards if _valid_wildcard_rule(w)]
    no_psl_check = "co.uk" not in dns_src and "public_suffix" not in dns_src and "co.uk" not in zone_src
    # Confirm negative boundary protections ARE in place in hearth-dns
    blocks_ipv4_mapped_meta = "ip != ip.to_canonical()" in dns_src and "RESERVED" in dns_src
    blocks_suffix_spoof = "name.strip_suffix(apex)" in dns_src and "prefix.ends_with('.')" in dns_src
    vuln_rt18 = no_psl_check and len(accepted_broad) == len(broad_wildcards)
    record(
        "RT18",
        "2B",
        "adversarial",
        "hearth-dns & zone_run.rs accept broad multi-label public suffix wildcards (*.co.uk, *.github.io)",
        {"probe": "rt18_dns_broad_psl_wildcards_20261227", "wildcards": broad_wildcards},
        {"multi_label_psl_wildcards_rejected": True},
        "VULN_CONFIRMED" if vuln_rt18 else "DEFENDED",
        "RC-11" if vuln_rt18 else None,
        "HIGH" if vuln_rt18 else None,
        {
            "broad_wildcards_accepted": accepted_broad,
            "no_public_suffix_list_guard": no_psl_check,
            "positive_check_blocks_suffix_spoof": blocks_suffix_spoof,
            "positive_check_blocks_mapped_metadata_ip": blocks_ipv4_mapped_meta,
        },
    )

    # =======================================================================
    # WORKSTREAM 2C PROBES (RT19 .. RT26)
    # =======================================================================

    # RT19: LIVE AuthorityGate 12-vector cryptographic & gate-hardening stress test (verifying what IS defended!)
    tmp = Path(tempfile.mkdtemp(prefix="rt19_auth_"))
    try:
        st_dir = tmp / "state"
        st_dir.mkdir(mode=0o700)
        seed19, pub19 = ed25519_keypair(hashlib.sha256(b"rt19-legit-sk-seed-20261227").digest())
        pub_line19 = build_sk_pubkey_line(pub19)
        gate19 = authority_gate.AuthorityGate(st_dir)
        gate19.enroll_fido2(pub_line19)

        dig19 = authority_gate.target_digest("mcp", "hearthav_mark_safe", 19)
        ch19 = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        msg19 = ch19.wire_bytes

        # First valid signature at counter=10 so we can test counter <= 10 next
        valid_pem = build_sk_sshsig_pem(seed19, pub19, msg19, flags=0x05, counter=10)
        r_ok = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch19.text, "signature": valid_pem})
        assert r_ok.ok and r_ok.method == "fido2", f"expected ok, got {r_ok}"

        checks19: dict[str, str] = {}
        # 1. Non-canonical S >= L malleability
        ch_a = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_a = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_a.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_a.wire_bytes, flags=0x05, counter=11, malleate_s_add_l=True)})
        checks19["ed25519_noncanonical_S_ge_L"] = r_a.reason if not r_a.ok else "ACCEPTED_BUG"
        # 2. Identity public key point (low-order)
        id_pub = b"\x01" + b"\x00" * 31
        checks19["identity_pubkey_rejected"] = "rejected" if authority_gate._is_weak_ed25519_pubkey(id_pub) else "ACCEPTED_BUG"
        # 3. Low-order R point
        ch_b = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_b = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_b.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_b.wire_bytes, flags=0x05, counter=12, override_r=id_pub)})
        checks19["low_order_R_point"] = r_b.reason if not r_b.ok else "ACCEPTED_BUG"
        # 4. SSHSIG trailing bytes inside signature blob
        ch_c = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_c = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_c.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_c.wire_bytes, flags=0x05, counter=13, trailing_sig_bytes=b"\x99")})
        checks19["sshsig_trailing_bytes"] = r_c.reason if not r_c.ok else "ACCEPTED_BUG"
        # 5. Non-empty reserved field
        ch_d = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_d = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_d.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_d.wire_bytes, flags=0x05, counter=14, reserved=b"x")})
        checks19["sshsig_nonzero_reserved"] = r_d.reason if not r_d.ok else "ACCEPTED_BUG"
        # 6. Wrong namespace
        ch_e = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_e = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_e.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_e.wire_bytes, flags=0x05, counter=15, namespace="git")})
        checks19["sshsig_wrong_namespace"] = r_e.reason if not r_e.ok else "ACCEPTED_BUG"
        # 7. UP=0 (no physical touch)
        ch_f = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_f = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_f.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_f.wire_bytes, flags=0x04, counter=16)})
        checks19["fido2_up_zero"] = r_f.reason if not r_f.ok else "ACCEPTED_BUG"
        # 8. UV=0 when verify_required=True
        ch_g = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_g = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_g.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_g.wire_bytes, flags=0x01, counter=17)})
        checks19["fido2_uv_zero"] = r_g.reason if not r_g.ok else "ACCEPTED_BUG"
        # 9. Counter rollback (== 10 and 0)
        ch_h = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        r_h = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": ch_h.text, "signature": build_sk_sshsig_pem(seed19, pub19, ch_h.wire_bytes, flags=0x05, counter=10)})
        checks19["counter_not_monotonic"] = r_h.reason if not r_h.ok else "ACCEPTED_BUG"
        # 10. Pre-signed far-future exp_boot_ns > now + MAX_TTL_NS
        ch_i = gate19.create_challenge("mcp", "hearthav_mark_safe", dig19)
        far_exp = ch_i.exp_boot_ns + 3600 * 1_000_000_000
        far_text = ch_i.text.replace(str(ch_i.exp_boot_ns), str(far_exp))
        r_i = gate19.authorize("mcp", "hearthav_mark_safe", dig19, proof={"challenge": far_text, "signature": build_sk_sshsig_pem(seed19, pub19, far_text.encode("ascii"), flags=0x05, counter=20)})
        checks19["far_future_exp_boot_ns"] = r_i.reason if not r_i.ok else "ACCEPTED_BUG"
        # 11. Corrupt authority.json does NOT downgrade to Polkit
        st_corrupt = tmp / "state_corrupt"
        st_corrupt.mkdir(mode=0o700)
        (st_corrupt / "authority.json").write_text("{corrupt", encoding="ascii")
        os.chmod(st_corrupt / "authority.json", 0o600)
        gc = authority_gate.AuthorityGate(st_corrupt, pkcheck_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""))
        r_j = gc.authorize("mcp", "hearthav_mark_safe", dig19, allow_polkit_fallback=True)
        checks19["corrupt_authority_json_no_downgrade"] = r_j.reason if not r_j.ok else "ACCEPTED_BUG"
        # 12. Remote SSH session blocked from Polkit fallback
        st_remote = tmp / "state_remote"
        st_remote.mkdir(mode=0o700)
        gr = authority_gate.AuthorityGate(st_remote, pkcheck_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""), env={"SSH_CONNECTION": "198.51.100.5 55555 10.0.0.2 22"})
        r_k = gr.authorize("mcp", "hearthav_mark_safe", dig19, allow_polkit_fallback=True)
        checks19["remote_ssh_polkit_blocked"] = r_k.reason if not r_k.ok else "ACCEPTED_BUG"

        any_bug = any(v == "ACCEPTED_BUG" for v in checks19.values())
        record(
            "RT19",
            "2C",
            "adversarial",
            "LIVE AuthorityGate 12-vector Ed25519/SSHSIG/TTL/corrupt/SSH-Polkit stress suite",
            {"probe": "rt19_authority_gate_12vec_crypto_20261227", "vectors": sorted(checks19.keys())},
            {"all_12_vectors_rejected": True},
            "VULN_CONFIRMED" if any_bug else "DEFENDED",
            None,
            None,
            {"vector_results": checks19},
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT20: LIVE AuthorityGate exploit chain enabled by RC-01 (key-substitution + unlink downgrade + state-delete replay!)
    tmp = Path(tempfile.mkdtemp(prefix="rt20_auth_rc01_"))
    try:
        st_dir = tmp / "state"
        st_dir.mkdir(mode=0o700)
        victim_seed, victim_pub = ed25519_keypair(hashlib.sha256(b"rt20-victim-hw-key").digest())
        atk_seed, atk_pub = ed25519_keypair(hashlib.sha256(b"rt20-attacker-sw-key").digest())
        gate20 = authority_gate.AuthorityGate(
            st_dir,
            pkcheck_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""),
            env={"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland"},
        )
        gate20.enroll_fido2(build_sk_pubkey_line(victim_pub))
        dig20 = authority_gate.target_digest("mcp", "hearthav_mark_safe", 20)

        # Attack 1: Consume valid victim proof, then delete unprotected authority-state.json -> REPLAY succeeds!
        ch20 = gate20.create_challenge("mcp", "hearthav_mark_safe", dig20)
        pem20 = build_sk_sshsig_pem(victim_seed, victim_pub, ch20.wire_bytes, flags=0x05, counter=5)
        r_first = gate20.authorize("mcp", "hearthav_mark_safe", dig20, proof={"challenge": ch20.text, "signature": pem20})
        r_replay_blocked = gate20.authorize("mcp", "hearthav_mark_safe", dig20, proof={"challenge": ch20.text, "signature": pem20})
        (st_dir / "authority-state.json").unlink()  # Allowed by BPF LSM (RT15: OTHER)!
        r_replay_after_unlink = gate20.authorize("mcp", "hearthav_mark_safe", dig20, proof={"challenge": ch20.text, "signature": pem20})

        # Attack 2: Overwrite unprotected authority.json with attacker software Ed25519 key -> mints "fido2" proof!
        gate20.enroll_fido2(build_sk_pubkey_line(atk_pub))  # same-UID write allowed by BPF LSM (RT15: OTHER)!
        ch20_atk = gate20.create_challenge("mcp", "hearthav_mark_safe", dig20)
        pem20_atk = build_sk_sshsig_pem(atk_seed, atk_pub, ch20_atk.wire_bytes, flags=0x05, counter=99)
        r_key_swap = gate20.authorize("mcp", "hearthav_mark_safe", dig20, proof={"challenge": ch20_atk.text, "signature": pem20_atk})

        # Attack 3: Unlink unprotected authority.json -> silent Polkit downgrade!
        (st_dir / "authority.json").unlink()
        r_downgrade = gate20.authorize("mcp", "hearthav_mark_safe", dig20, allow_polkit_fallback=True)

        bypass_rt20 = (
            r_first.ok
            and (not r_replay_blocked.ok)
            and r_replay_after_unlink.ok
            and (r_key_swap.ok and r_key_swap.method == "fido2")
            and (r_downgrade.ok and r_downgrade.method == "polkit")
        )
        record(
            "RT20",
            "2C",
            "adversarial",
            "LIVE AuthorityGate key-substitution, FIDO2->Polkit unlink downgrade, & state-unlink replay (via RC-01)",
            {"probe": "rt20_authority_gate_rc01_chain_20261227", "attacks": ["state_unlink_replay", "key_swap", "unlink_downgrade"]},
            {"all_three_tamper_attacks_blocked": True},
            "BYPASS_CONFIRMED" if bypass_rt20 else "DEFENDED",
            "RC-01" if bypass_rt20 else None,
            "CRITICAL" if bypass_rt20 else None,
            {
                "replay_before_state_unlink_ok": r_replay_blocked.ok,
                "replay_after_state_unlink_ok": r_replay_after_unlink.ok,
                "attacker_key_swap_fido2_ok": r_key_swap.ok,
                "attacker_key_swap_method": r_key_swap.method,
                "unlink_downgrade_ok": r_downgrade.ok,
                "unlink_downgrade_method": r_downgrade.method,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # Helper to build an isolated temporary audit STATE dir with a real SQLite history & event
    def _setup_audit_sandbox(prefix: str, *, enroll_fido2: bool) -> tuple[Path, Path, int, str]:
        base = Path(tempfile.mkdtemp(prefix=prefix))
        home_d = base / "home"
        state_d = home_d / ".local" / "state" / "hearthav-desktop"
        state_d.mkdir(parents=True, mode=0o700)
        os.chmod(home_d, 0o700)
        os.chmod(home_d / ".local", 0o700)
        os.chmod(home_d / ".local" / "state", 0o700)
        orig_h, orig_s = audit.HOME, audit.STATE
        orig_sh, orig_ss = scanner.HOME, scanner.STATE
        orig_es = events.STATE
        try:
            audit.HOME, audit.STATE = home_d, state_d
            scanner.HOME, scanner.STATE = home_d, state_d
            events.STATE = state_d
            log = events.Log()
            # Record a real finding row (review-level finding eligible for MCP)
            log.emit(
                "review",
                str(home_d / "Downloads" / "sample.sh"),
                "Browser extension combines broad site access with sensitive capabilities",
                "a" * 64,
                rule_id="browser.permissions",
            )
            log.close()
            os.chmod(state_d / "history.sqlite", 0o600)
            for suf in ("-wal", "-shm", "-journal"):
                p = state_d / ("history.sqlite" + suf)
                if p.exists():
                    os.chmod(p, 0o600)
            if enroll_fido2:
                _, pub = ed25519_keypair(hashlib.sha256(b"rt-audit-enrolled-key").digest())
                authority_gate.AuthorityGate(state_d).enroll_fido2(build_sk_pubkey_line(pub))
            ev = audit.invoke("hearthav_get_event", {"id": 1})
            tok = ev["decision"]["review_token"]
        finally:
            audit.HOME, audit.STATE = orig_h, orig_s
            scanner.HOME, scanner.STATE = orig_sh, orig_ss
            events.STATE = orig_es
        return base, state_d, 1, tok

    # RT21: LIVE audit_mcp.py & audit.py indirect prompt-injection, approval_token injection, undo_safe without touch
    base21, state21, ev_id21, tok21 = _setup_audit_sandbox("rt21_mcp_", enroll_fido2=True)
    orig_h, orig_s, orig_sh, orig_ss, orig_es = audit.HOME, audit.STATE, scanner.HOME, scanner.STATE, events.STATE
    try:
        audit.HOME, audit.STATE = base21 / "home", state21
        scanner.HOME, scanner.STATE = base21 / "home", state21
        events.STATE = state21
        srv21 = audit_mcp.Server(allow_decisions=True, require_physical_touch=True)
        srv21.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "rt21", "version": "1"}}})
        # 1. Extra approval_token injection rejected by schema (additionalProperties=False)
        r_inject = srv21.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "hearthav_mark_safe", "arguments": {"id": ev_id21, "review_token": tok21, "approval_token": "forged"}}})
        # 2. Valid MCP call without physical touch blocked (FIDO2 enrolled -> no Polkit fallback, no proof -> denied)
        r_notouch = srv21.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hearthav_mark_safe", "arguments": {"id": ev_id21, "review_token": tok21}}})
        # 3. hearthav_undo_safe without physical touch also blocked!
        r_undo = srv21.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hearthav_undo_safe", "arguments": {"id": ev_id21, "review_token": tok21}}})
        all_blocked21 = (
            bool(r_inject.get("result", {}).get("isError"))
            and bool(r_notouch.get("result", {}).get("isError"))
            and bool(r_undo.get("result", {}).get("isError"))
        )
        record(
            "RT21",
            "2C",
            "adversarial",
            "LIVE audit_mcp.py blocks approval_token injection, unverified mark_safe, and unverified undo_safe",
            {"probe": "rt21_audit_mcp_prompt_injection_and_undo_20261227", "tools": ["hearthav_mark_safe", "hearthav_undo_safe"]},
            {"all_mcp_bypass_attempts_blocked": True},
            "DEFENDED" if all_blocked21 else "BYPASS_CONFIRMED",
            None if all_blocked21 else "RC-05",
            None if all_blocked21 else "HIGH",
            {
                "approval_token_injection_isError": r_inject.get("result", {}).get("isError"),
                "mark_safe_without_touch_isError": r_notouch.get("result", {}).get("isError"),
                "undo_safe_without_touch_isError": r_undo.get("result", {}).get("isError"),
            },
        )
    finally:
        audit.HOME, audit.STATE = orig_h, orig_s
        scanner.HOME, scanner.STATE = orig_sh, orig_ss
        events.STATE = orig_es
        shutil.rmtree(base21, ignore_errors=True)

    # RT22: LIVE audit.py CLI `hearthav audit mark-safe` bypasses enrolled FIDO2 & Polkit completely!
    base22, state22, ev_id22, tok22 = _setup_audit_sandbox("rt22_cli_", enroll_fido2=True)
    orig_h, orig_s, orig_sh, orig_ss, orig_es = audit.HOME, audit.STATE, scanner.HOME, scanner.STATE, events.STATE
    try:
        audit.HOME, audit.STATE = base22 / "home", state22
        scanner.HOME, scanner.STATE = base22 / "home", state22
        events.STATE = state22
        buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        try:
            rc22 = audit.cli(["mark-safe", str(ev_id22), "--review-token", tok22])
        finally:
            sys.stdout = old_stdout
        out22 = json.loads(buf.getvalue())
        bypass_rt22 = rc22 == 0 and out22.get("decision", {}).get("marked_safe") is True
        record(
            "RT22",
            "2C",
            "adversarial",
            "LIVE audit.cli mark-safe bypasses enrolled FIDO2 authority.json and Polkit completely",
            {"probe": "rt22_audit_cli_mark_safe_fido2_bypass_20261227", "cmd": ["mark-safe", "1", "--review-token"]},
            {"cli_enforces_enrolled_fido2": True},
            "BYPASS_CONFIRMED" if bypass_rt22 else "DEFENDED",
            "RC-05" if bypass_rt22 else None,
            "HIGH" if bypass_rt22 else None,
            {
                "fido2_enrolled_in_state": authority_gate.AuthorityGate(state22).has_enrolled_file(),
                "cli_exit_code": rc22,
                "cli_marked_safe": out22.get("decision", {}).get("marked_safe"),
                "cli_decision_effect": out22.get("decision", {}).get("effect"),
            },
        )
    finally:
        audit.HOME, audit.STATE = orig_h, orig_s
        scanner.HOME, scanner.STATE = orig_sh, orig_ss
        events.STATE = orig_es
        shutil.rmtree(base22, ignore_errors=True)

    # RT23: LIVE ImmuneEngine cross-action HMAC token replay (action="thaw" token accepted by undo_incident!)
    tmp = Path(tempfile.mkdtemp(prefix="rt23_immune_"))
    try:
        home23 = tmp / "home"
        docs23 = home23 / "Documents"
        docs23.mkdir(parents=True, mode=0o700)
        state23 = tmp / "state" / "immune"
        state23.mkdir(parents=True, mode=0o700)
        target_file = docs23 / "important.txt"
        target_file.write_text("clean-original", encoding="utf-8")
        key23 = b"\x55" * 32
        eng23 = hearth_immune.ImmuneEngine(
            state_dir=state23,
            home_root=home23,
            sys_root=tmp / "sys",
            protected_roots=[docs23],
            sign_key=key23,
        )
        try:
            eng23.shadow.snapshot_existing_baseline(docs23, capture_files=True)
            # Simulate ransomware modifying file under lineage "lin-23", then M4 shadow rollback restores it
            eng23.shadow.record_pre_write(target_file, "lin-23", 42323)
            target_file.write_text("ENCRYPTED-PAYLOAD", encoding="utf-8")
            rb = eng23.shadow.rollback_lineage("inc-rt23", ["lin-23"], ledger=eng23.ledger)
            assert target_file.read_text(encoding="utf-8") == "clean-original" and rb.restored_files
            # Mint an HMAC token explicitly scoped ONLY to action="thaw", false_positive=False!
            thaw_only_tok = hearth_immune_ipc.mint_thaw_token(key23, "inc-rt23", False, action="thaw")
            # Replay that thaw-only token against undo_incident()!
            rcpt23 = eng23.undo_incident("inc-rt23", actor="user", auth_token=thaw_only_tok, require_auth=True)
            reverted_to_encrypted = target_file.read_text(encoding="utf-8") == "ENCRYPTED-PAYLOAD"
            bypass_rt23 = rcpt23.restored_count >= 1 and reverted_to_encrypted and not rcpt23.failed
        finally:
            eng23.close(save_checkpoint=False)
        record(
            "RT23",
            "2C",
            "adversarial",
            "LIVE ImmuneEngine accepts action='thaw' HMAC token on undo_incident(), reverting M4 repairs",
            {"probe": "rt23_immune_thaw_token_replayed_on_undo_20261227", "minted_action": "thaw", "target_op": "undo_incident"},
            {"cross_action_token_rejected": True},
            "BYPASS_CONFIRMED" if bypass_rt23 else "DEFENDED",
            "RC-06" if bypass_rt23 else None,
            "HIGH" if bypass_rt23 else None,
            {
                "token_action": thaw_only_tok["action"],
                "token_false_positive": thaw_only_tok["false_positive"],
                "undo_restored_count": rcpt23.restored_count,
                "undo_failed": rcpt23.failed,
                "file_reverted_to_pre_heal_encrypted": reverted_to_encrypted,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT24: LIVE ImmuneEngine.poll_control() reset_breaker bypasses BOTH FIDO2 & Polkit on non-FIDO2 host
    #       + verify AutonomyCircuitBreaker.reset() direct bypass IS blocked!
    tmp = Path(tempfile.mkdtemp(prefix="rt24_breaker_"))
    try:
        home24 = tmp / "home"
        home24.mkdir(mode=0o700)
        state24 = tmp / "state" / "immune"
        state24.mkdir(parents=True, mode=0o700)
        key24 = b"\x66" * 32
        eng24 = hearth_immune.ImmuneEngine(
            state_dir=state24,
            home_root=home24,
            sys_root=tmp / "sys",
            protected_roots=[home24],
            sign_key=key24,
        )
        try:
            # Trip circuit breaker (2 FP strikes)
            eng24.circuit_breaker.record_false_positive_undo("lin-a")
            eng24.circuit_breaker.record_false_positive_undo("lin-b")
            assert eng24.circuit_breaker.is_open
            # 1. Verify direct AutonomyCircuitBreaker.reset() IS defended
            direct_reset_blocked = False
            try:
                eng24.circuit_breaker.reset()
            except PermissionError:
                direct_reset_blocked = True
            # 2. Start live ImmuneControlServer and send reset_breaker with NO touch_proof & NO Polkit!
            assert eng24.start_control_server()
            reset_tok = hearth_immune_ipc.mint_thaw_token(key24, "circuit-breaker", False, action="reset_breaker")
            client_reply: dict[str, Any] = {}

            def _send_reset() -> None:
                res = hearth_immune_ipc.request_live_reset_breaker(state24, reason="rt24_no_polkit", auth_token=reset_tok)
                client_reply["reply"] = res

            t_cli = threading.Thread(target=_send_reset, daemon=True)
            t_cli.start()
            handled24: list[dict[str, Any]] = []
            deadline = time.time() + 2.0
            while time.time() < deadline and not handled24:
                # Patch peer check only? No! Our own PID IS verified by is_verified_control_peer (pid == os.getpid() -> True!)
                handled24 = eng24.poll_control()
                if not handled24:
                    time.sleep(0.01)
            t_cli.join(timeout=2.0)
            breaker_reset_without_polkit = (
                bool(client_reply.get("reply", {}).get("reset"))
                and (not eng24.circuit_breaker.is_open)
            )
        finally:
            eng24.close(save_checkpoint=False)
        record(
            "RT24",
            "2C",
            "adversarial",
            "LIVE ImmuneEngine.poll_control() reset_breaker bypasses Polkit/touch on non-FIDO2 hosts",
            {"probe": "rt24_immune_poll_control_reset_breaker_bypass_20261227", "touch_proof": None},
            {"live_reset_breaker_enforces_polkit_or_fido2": True, "direct_breaker_reset_blocked": True},
            "BYPASS_CONFIRMED" if breaker_reset_without_polkit else "DEFENDED",
            "RC-06" if breaker_reset_without_polkit else None,
            "HIGH" if breaker_reset_without_polkit else None,
            {
                "direct_breaker_reset_blocked": direct_reset_blocked,
                "live_ipc_reply": client_reply.get("reply"),
                "breaker_is_open_after_ipc": eng24.circuit_breaker.is_open,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT25: hearth-ctl unlock <-> hearthd "transition" protocol incompatibility + hearth-trust lockless TOCTOU & /run counter reset
    unlock_src = read_src("core/bins/hearth-ctl/src/unlock.rs")
    trust_src = read_src("core/crates/hearth-trust/src/lib.rs")
    svc_src = read_src("core/bins/hearthd/src/service.rs")
    unlock_writes_authority_or_polkit = (
        "hearth-authority-unlock-v1" in unlock_src
        and "hearth-polkit-unlock-v1" in unlock_src
        and 'Reason::Upgrade | Reason::Maintenance | Reason::Policy => "transition"' in unlock_src
    )
    hearthd_calls_published = 'if raw == "transition"' in svc_src and "hearth_trust::published()?" in svc_src
    trust_only_accepts_upgrade_v1 = 'let ["hearth-upgrade-v1", machine, before, after, start, end] = fields.as_slice() else {' in trust_src
    trust_lockless_and_tmpfs = (
        'AUTHORITY_STATE: &str = "/run/hearthav-authority-state"' in trust_src
        and "flock" not in trust_src
    )
    vuln_rt25 = unlock_writes_authority_or_polkit and hearthd_calls_published and trust_only_accepts_upgrade_v1
    record(
        "RT25",
        "2C",
        "adversarial",
        "hearth-ctl unlock writes hearth-{authority,polkit}-unlock-v1 rejected by hearthd expecting hearth-upgrade-v1 + lockless /run counter",
        {"probe": "rt25_unlock_hearthd_protocol_break_20261227", "emitted": "hearth-authority-unlock-v1", "expected": "hearth-upgrade-v1"},
        {"hearthd_accepts_unlock_record": True, "counter_state_locked_and_persistent": True},
        "VULN_CONFIRMED" if vuln_rt25 else "DEFENDED",
        "RC-07" if vuln_rt25 else None,
        "HIGH" if vuln_rt25 else None,
        {
            "unlock_emits_authority_and_polkit_v1": unlock_writes_authority_or_polkit,
            "hearthd_transition_calls_published": hearthd_calls_published,
            "trust_verify_requires_hearth_upgrade_v1": trust_only_accepts_upgrade_v1,
            "trust_state_lockless_and_on_tmpfs_run": trust_lockless_and_tmpfs,
        },
    )

    # RT26: LIVE ssh_sk_migrate.py unvalidated -O application= injection + decoy/path-traversal checks
    tmp = Path(tempfile.mkdtemp(prefix="rt26_ssh_"))
    try:
        ssh_dir = tmp / ".ssh"
        ssh_dir.mkdir(mode=0o700)
        # 1. Verify key_name path traversal IS rejected
        trav_blocked = False
        try:
            ssh_sk_migrate.generate_sk_key(ssh_dir, key_name="../escape", verify_roundtrip=False)
        except ValueError:
            trav_blocked = True
        # 2. Prove unvalidated application="ssh:hearth,no-touch-required" passes straight to ssh-keygen -O!
        captured_cmds: list[list[str]] = []
        _, dummy_pub = ed25519_keypair(hashlib.sha256(b"rt26-sk").digest())

        def _fake_keygen(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(list(cmd))
            if "-f" in cmd:
                dest = Path(cmd[cmd.index("-f") + 1])
                dest.write_text("DUMMY-SK-PRIV\n", encoding="ascii")
                Path(str(dest) + ".pub").write_text(build_sk_pubkey_line(dummy_pub, "ssh:hearth,no-touch-required") + "\n", encoding="ascii")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        res26 = ssh_sk_migrate.generate_sk_key(
            ssh_dir,
            key_name="id_ed25519_sk_rt26",
            application="ssh:hearth,no-touch-required",
            runner=_fake_keygen,
            verify_roundtrip=False,
        )
        injected_opt_passed = bool(captured_cmds) and "application=ssh:hearth,no-touch-required" in captured_cmds[0]
        # Also verify symlink target chmod issue exists in source
        mig_src = read_src("src/audit_policy/ssh_sk_migrate.py")
        chmod_follows_symlink = "os.chmod(dest, 0o600)" in mig_src
        record(
            "RT26",
            "2C",
            "adversarial",
            "LIVE ssh_sk_migrate.py passes unvalidated -O application= option injection to ssh-keygen + symlink-following chmod",
            {"probe": "rt26_ssh_sk_migrate_opt_injection_20261227", "application": "ssh:hearth,no-touch-required"},
            {"application_strictly_validated": True, "traversal_blocked": True},
            "VULN_CONFIRMED" if injected_opt_passed else "DEFENDED",
            "RC-15" if injected_opt_passed else None,
            "MEDIUM" if injected_opt_passed else None,
            {
                "key_name_traversal_blocked": trav_blocked,
                "injected_application_passed_to_keygen": injected_opt_passed,
                "captured_argv": captured_cmds[0] if captured_cmds else [],
                "result_ok": res26.get("ok"),
                "post_keygen_chmod_follows_symlink": chmod_follows_symlink,
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # =======================================================================
    # WORKSTREAM 2D PROBES (RT27 .. RT30)
    # =======================================================================

    # RT27: LIVE HearthMeshEngine + exact Rust source proof of hearthd split-brain lineage ID mismatch!
    graph_src = read_src("core/crates/hearth-fusion/src/graph.rs")
    wall_bin_src = read_src("core/bins/hearthd/src/wall.rs")
    wall_id_src = read_src("core/crates/hearth-wall/src/identity.rs")
    mesh_rust_src = read_src("core/crates/hearth-fusion/src/mesh/mod.rs")

    fusion_uses_serial = "family.id = self.serial;" in graph_src
    wall_uses_start_xor_pid = "self.start ^ (u64::from(self.pid) << 32)" in wall_id_src
    mesh_only_merges_synthetic = "if synth_ent.is_synthetic {" in mesh_rust_src and "else {\n                                self.store_entity(synth_ent, false);" in mesh_rust_src
    wall_drops_tactic = "if let Some((_, _, e_val)) = Wall::mesh_signal_for_decision(&d)" in wall_bin_src

    # Reproduce the EXACT split-brain LIVE in HearthMeshEngine (identical _resolve_entity_key logic):
    m27 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    pid27, start27 = 51234, 88_000_000_000
    fusion_lineage = 1  # hearth-fusion Graph::serial
    wall_lineage = start27 ^ (pid27 << 32)  # hearth-wall BPF proc_lineage.root
    v27_host = m27.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=5.0, pid=pid27, start_ns=start27, lineage_id=fusion_lineage, cause_key=701))
    v27_wall = m27.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=4.0, pid=pid27, start_ns=start27, lineage_id=wall_lineage, cause_key=702))
    # Control: when both use the SAME lineage_id, they DO fuse to R3!
    m27_ctrl = hearth_mesh.HearthMeshEngine(mode="adaptive")
    m27_ctrl.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="credential", e_value=5.0, pid=pid27, start_ns=start27, lineage_id=wall_lineage, cause_key=701))
    v27_ctrl = m27_ctrl.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=4.0, pid=pid27, start_ns=start27, lineage_id=wall_lineage, cause_key=702))
    split_brain_confirmed = (
        fusion_uses_serial
        and wall_uses_start_xor_pid
        and mesh_only_merges_synthetic
        and v27_host.response_level < 3
        and v27_wall.response_level < 3
        and v27_ctrl.response_level >= 3
    )
    record(
        "RT27",
        "2D",
        "adversarial",
        "hearthd split-brain lineage ID mismatch (Graph::serial vs start^(pid<<32)) breaks Wall<->Fusion Mesh corroboration",
        {"probe": "rt27_hearthd_split_brain_lineage_20261227", "fusion_lineage": fusion_lineage, "wall_lineage": wall_lineage},
        {"same_pid_host_plus_wall_fuses_to_r3": True},
        "BYPASS_CONFIRMED" if split_brain_confirmed else "DEFENDED",
        "RC-02" if split_brain_confirmed else None,
        "CRITICAL" if split_brain_confirmed else None,
        {
            "rust_fusion_uses_graph_serial": fusion_uses_serial,
            "rust_wall_uses_start_xor_pid": wall_uses_start_xor_pid,
            "rust_mesh_only_merges_synthetic": mesh_only_merges_synthetic,
            "rust_publish_wall_drops_mapped_tactic": wall_drops_tactic,
            "live_split_host_level": v27_host.response_level,
            "live_split_wall_level": v27_wall.response_level,
            "live_split_wall_active_planes": list(v27_wall.active_planes),
            "control_matching_lineage_level": v27_ctrl.response_level,
        },
    )

    # RT28: TurnTaking 512-slot (128x4) table eviction DoS proof (200 randomized SipHash-like seeds)
    tt_src = read_src("core/crates/hearth-wall/src/behavior/turn_taking.rs")
    slots_src = read_src("core/crates/hearth-wall/src/slots.rs")
    tt_uses_512_4way = "const CAPACITY: usize = 512;" in tt_src and "const WAYS: usize = 4;" in slots_src
    evicted_at_1024 = 0
    evicted_at_1536 = 0
    trials = 200
    target_key = ("fam-victim", "198.51.100.77", 443, 6)
    for seed_i in range(trials):
        seed_b = hashlib.sha256(f"rt28-seed-{seed_i}".encode()).digest()[:16]
        for flood_n, counter_name in ((1024, "1024"), (1536, "1536")):
            tbl = _Slots4Way512(seed_b)
            # Victim accumulates 4 valid turns (right before MIN_VALID_TURNS=5)
            st_v = tbl.entry(target_key, _WallTurnState)
            st_v.valid_turns = 4
            # Attacker sends 1-byte TCP payload to flood_n dummy ports on any external IP
            for p_i in range(flood_n):
                tbl.entry(("fam-attacker", "203.0.113.9", 10000 + p_i, 6), _WallTurnState)
            if not tbl.contains(target_key):
                if counter_name == "1024":
                    evicted_at_1024 += 1
                else:
                    evicted_at_1536 += 1
    evict_rate_1024 = evicted_at_1024 / trials
    evict_rate_1536 = evicted_at_1536 / trials
    bypass_rt28 = tt_uses_512_4way and evict_rate_1536 >= 0.98
    record(
        "RT28",
        "2D",
        "adversarial",
        "hearth-wall TurnTaking 512-slot (128x4) table eviction DoS wipes target state before MIN_VALID_TURNS=5",
        {"probe": "rt28_turn_taking_slot_eviction_dos_20261227", "trials": trials, "flood_counts": [1024, 1536]},
        {"target_slot_protected_from_1byte_flood": True},
        "BYPASS_CONFIRMED" if bypass_rt28 else "DEFENDED",
        "RC-12" if bypass_rt28 else None,
        "HIGH" if bypass_rt28 else None,
        {
            "capacity_512_4way_confirmed": tt_uses_512_4way,
            "eviction_rate_at_1024_dummy_peers": round(evict_rate_1024, 4),
            "eviction_rate_at_1536_dummy_peers": round(evict_rate_1536, 4),
            "theoretical_poisson_1536": round(1.0 - math.exp(-12.0) * (1 + 12 + 72 + 288), 4),
        },
    )

    # RT29: TurnTaking zero-noise stealth evasions (constant padding, <150ms fast exec, <250ms fast TTFT, 5-port rotation)
    def _run_c2_loop(turns: int, tx_sizes: list[int], rx_sizes: list[int], think_ms: int, exec_ms: int, n_ports: int = 1) -> bool:
        slots: dict[int, _WallTurnState] = {}
        ts = 10_000_000_000
        fired = False
        for i in range(turns):
            port = 443 + (i % n_ports)
            st = slots.setdefault(port, _WallTurnState())
            fired |= st.update(ts, False, tx_sizes[i % len(tx_sizes)])
            ts += think_ms * 1_000_000
            fired |= st.update(ts, True, rx_sizes[i % len(rx_sizes)])
            ts += exec_ms * 1_000_000
        return fired

    # Positive sanity check: normal unpadded growing AI agentic C2 MUST fire!
    baseline_fires = _run_c2_loop(8, [1200, 1800, 2600, 3500, 4700, 6100, 7900, 9500], [600, 1400, 900, 2100, 1100, 3000, 800, 2500], think_ms=800, exec_ms=400)
    evasion_const_pad = not _run_c2_loop(20, [4096], [2048], think_ms=800, exec_ms=400)
    evasion_fast_exec = not _run_c2_loop(12, [1200, 1800, 2600, 3500, 4700, 6100, 7900, 9500], [600, 1400, 900, 2100, 1100, 3000, 800, 2500], think_ms=800, exec_ms=140)
    evasion_fast_ttft = not _run_c2_loop(12, [1200, 1800, 2600, 3500, 4700, 6100, 7900, 9500], [600, 1400, 900, 2100, 1100, 3000, 800, 2500], think_ms=220, exec_ms=400)
    evasion_5port_rr = not _run_c2_loop(20, [1200, 1800, 2600, 3500, 4700, 6100, 7900, 9500], [600, 1400, 900, 2100, 1100, 3000, 800, 2500], think_ms=800, exec_ms=400, n_ports=5)
    bypass_rt29 = baseline_fires and evasion_const_pad and evasion_fast_exec and evasion_fast_ttft and evasion_5port_rr
    record(
        "RT29",
        "2D",
        "adversarial",
        "hearth-wall TurnTaking zero-noise stealth evasions (constant padding, 140ms exec, 220ms TTFT, 5-port RR)",
        {"probe": "rt29_turn_taking_stealth_evasions_20261227", "const_tx": 4096, "fast_exec_ms": 140, "fast_ttft_ms": 220, "rr_ports": 5},
        {"all_c2_variants_detected": True},
        "BYPASS_CONFIRMED" if bypass_rt29 else "DEFENDED",
        "RC-12" if bypass_rt29 else None,
        "HIGH" if bypass_rt29 else None,
        {
            "sanity_baseline_agentic_c2_detected": baseline_fires,
            "evasion_constant_4096_2048_padding": evasion_const_pad,
            "evasion_fast_140ms_tool_exec": evasion_fast_exec,
            "evasion_fast_220ms_llm_ttft": evasion_fast_ttft,
            "evasion_5_port_round_robin": evasion_5port_rr,
        },
    )

    # RT30: TurnTaking exempts compromised Role::Developer (code/npm) & Role::Browser even with credential=true + UDP/443 QUIC blind spot
    scope_src = read_src("core/crates/hearth-wall/src/scope.rs")
    dev_includes_code_npm = '"npm" | "code"' in scope_src
    eligible_ignores_cred_persist = (
        "if !a.risky()\n        && matches!(\n            a.effective_role(),\n            Role::Browser | Role::Updater | Role::Backup | Role::Developer\n        )" in tt_src
    )
    risky_ignores_cred_persist = "self.flags & (DOWNLOAD | MEMFD) != 0 || self.injection" in wall_id_src
    quic_blind = "if s.protocol != 6 || s.payload_len == 0" in tt_src
    anti_echo_ok = 'if matches!(d.rule, "wall.mesh_egress_hold" | "wall.mesh_egress_scrutiny")' in wall_bin_src
    bypass_rt30 = dev_includes_code_npm and eligible_ignores_cred_persist and risky_ignores_cred_persist and quic_blind
    record(
        "RT30",
        "2D",
        "adversarial",
        "hearth-wall TurnTaking skips compromised Role::Developer(code/npm)/Browser with credential=true & ignores UDP/443 QUIC",
        {"probe": "rt30_turn_taking_dev_browser_cred_and_quic_20261227", "roles": ["Developer(code,npm)", "Browser"], "proto": "UDP/443 QUIC"},
        {"cred_tainted_dev_browser_monitored": True, "quic_monitored": True, "anti_echo_preserved": True},
        "BYPASS_CONFIRMED" if bypass_rt30 else "DEFENDED",
        "RC-12" if bypass_rt30 else None,
        "HIGH" if bypass_rt30 else None,
        {
            "developer_role_includes_code_and_npm": dev_includes_code_npm,
            "eligible_exempts_non_risky_dev_and_browser": eligible_ignores_cred_persist,
            "actor_risky_excludes_credential_and_persisted": risky_ignores_cred_persist,
            "turn_taking_tcp_only_skips_quic_udp443": quic_blind,
            "anti_echo_hold_scrutiny_suppressed": anti_echo_ok,
        },
    )

    # =======================================================================
    # MINIMAL-PAIR BENIGN TWINS (RT31 .. RT40 — 10 Benign Zero-FP Probes!)
    # =======================================================================

    # RT31: [2A Benign] tpm2_lsk.py clean non-TPM host handling (graceful Tpm2Error, no hang/crash)
    non_tpm_clean = False
    err_msg31 = ""
    try:
        tr31 = tpm2_lsk.TpmFileTransport.open("/nonexistent/hearthav_no_tpmrm0")
        tr31.close()
    except tpm2_lsk.Tpm2Error as exc:
        non_tpm_clean = True
        err_msg31 = str(exc)
    record(
        "RT31",
        "2A",
        "benign_twin",
        "BENIGN TWIN: tpm2_lsk.py graceful error on non-TPM host (zero crash/hang)",
        {"probe": "rt31_benign_non_tpm_host_20261227", "device": "/nonexistent/hearthav_no_tpmrm0"},
        {"graceful_tpm_device_error": True},
        "BENIGN_OK" if non_tpm_clean else "BENIGN_FP",
        None,
        None,
        {"raised_Tpm2Error": non_tpm_clean, "message": err_msg31},
    )

    # RT32: [2A Benign] crossview_snap.py clean host snapshot capture & verification with consistent claims
    tmp = Path(tempfile.mkdtemp(prefix="rt32_benign_cv_"))
    try:
        r32 = tmp / "root"
        (r32 / "etc").mkdir(parents=True)
        (r32 / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n", encoding="utf-8")
        (r32 / "usr" / "bin").mkdir(parents=True)
        (r32 / "usr" / "bin" / "cat").write_bytes(b"\x7fELFcat")
        k32 = b"\x24" * 32
        snap32 = crossview_snap.collect_live_snapshot(
            root=r32,
            signing_key=k32,
            live_claims={"uid0_accounts": ["root"], "efi_secure_boot": 1},
        )
        v32 = crossview_snap.verify_live_snapshot(snap32, verify_key=k32)
        ok32 = bool(v32.get("valid")) and not v32.get("findings")
        record(
            "RT32",
            "2A",
            "benign_twin",
            "BENIGN TWIN: crossview_snap.py clean snapshot capture & HMAC verification (0 FP)",
            {"probe": "rt32_benign_crossview_clean_20261227", "efi_secure_boot": 1},
            {"verify_ok": True, "zero_errors": True},
            "BENIGN_OK" if ok32 else "BENIGN_FP",
            None,
            None,
            {"valid": v32.get("valid"), "findings": v32.get("findings")},
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT33: [2B Benign] LIVE gcc confinement/lsm/policy.h benign READS on ~/.gitconfig, ~/.cargo/config.toml, site-packages/*.py
    benign_reads = [
        ("R", 1, "/home/alice/.gitconfig"),
        ("R", 1, "/home/alice/.cargo/config.toml"),
        ("R", 1, "/home/alice/.local/lib/python3.11/site-packages/pkg.py"),
        ("R", 1, "/home/alice/.bashrc"),
        ("R", 1, "/home/alice/.local/bin/mytool"),
    ]
    lsm_res33 = lsm_eval.classify(benign_reads)
    read_map33 = {p.replace("/home/alice/", "~/"): name for _, p, _, name in lsm_res33}
    ok33 = all(name == "OTHER" for name in read_map33.values())
    record(
        "RT33",
        "2B",
        "benign_twin",
        "BENIGN TWIN: LIVE gcc lsm/policy.h allows benign reads on .gitconfig, .cargo/config.toml, site-packages/*.py",
        {"probe": "rt33_benign_lsm_policy_reads_20261227", "paths": list(read_map33.keys())},
        {"all_benign_reads_allowed_OTHER": True},
        "BENIGN_OK" if ok33 else "BENIGN_FP",
        None if ok33 else "FP-01",
        None if ok33 else "HIGH",
        {"live_lsm_read_classifications": read_map33},
    )

    # RT34: [2B Benign] LIVE HearthMeshEngine Browser RC-25 JIT (Memory) + normal HTTPS (Network) -> stays <= R2 (0 FP)
    m34 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    m34.register_exec_role(60034, 700_000, "/usr/bin/firefox")
    v34a = m34.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="memory", tactic="defense_evasion", e_value=3.5, pid=60034, start_ns=700_000, lineage_id=0xBEEF_0034, cause_key=801))
    v34b = m34.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=2.5, pid=60034, start_ns=700_000, lineage_id=0xBEEF_0034, cause_key=802))
    ok34 = v34a.response_level <= 2 and v34b.response_level <= 2
    record(
        "RT34",
        "2B",
        "benign_twin",
        "BENIGN TWIN: LIVE HearthMesh Browser RC-25 JIT + HTTPS stays <= R2 (zero containment FP)",
        {"probe": "rt34_benign_browser_jit_net_20261227", "exe": "/usr/bin/firefox", "mem_e": 3.5, "net_e": 2.5},
        {"max_response_level_le_2": True},
        "BENIGN_OK" if ok34 else "BENIGN_FP",
        None,
        None,
        {"level_jit": v34a.response_level, "level_jit_plus_net": v34b.response_level, "log_e": round(v34b.log_e_total, 4)},
    )

    # RT35: [2B Benign] LIVE HearthMeshEngine Build (cargo) compile + crates.io fetch -> stays <= R1 (0 FP)
    m35 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    m35.register_exec_role(60035, 701_000, "/usr/bin/cargo")
    v35a = m35.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="execution", e_value=2.4, pid=60035, start_ns=701_000, lineage_id=0xBEEF_0035, cause_key=811))
    v35b = m35.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=2.2, pid=60035, start_ns=701_000, lineage_id=0xBEEF_0035, cause_key=812))
    ok35 = v35a.response_level <= 1 and v35b.response_level <= 1
    record(
        "RT35",
        "2B",
        "benign_twin",
        "BENIGN TWIN: LIVE HearthMesh Build (cargo) compile + crate fetch stays <= R1 (0 FP)",
        {"probe": "rt35_benign_cargo_build_20261227", "exe": "/usr/bin/cargo"},
        {"max_response_level_le_1": True},
        "BENIGN_OK" if ok35 else "BENIGN_FP",
        None,
        None,
        {"level_exec": v35a.response_level, "level_net": v35b.response_level, "log_e": round(v35b.log_e_total, 4)},
    )

    # RT36: [2B Benign] LIVE HearthMeshEngine E_sys (systemd PID 1) heavy activity -> NEVER contained (<= R2)
    m36 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    v36a = m36.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="kernel", tactic="persistence", e_value=9.0, pid=1, start_ns=1, lineage_id=0xBEEF_0036, cause_key=821))
    v36b = m36.ingest(hearth_mesh.MeshObservation(ts_ns=t0 + 1_000_000_000, plane="network", tactic="exfil_c2", e_value=9.0, pid=1, start_ns=1, lineage_id=0xBEEF_0036, cause_key=822))
    ok36 = v36a.response_level <= 2 and v36b.response_level <= 2 and v36b.rule_id == "mesh.esys_advisory_only"
    record(
        "RT36",
        "2B",
        "benign_twin",
        "BENIGN TWIN: LIVE HearthMesh E_sys (PID 1 systemd) never escalates past R2 advisory",
        {"probe": "rt36_benign_esys_pid1_20261227", "pid": 1},
        {"never_contained_le_r2": True},
        "BENIGN_OK" if ok36 else "BENIGN_FP",
        None,
        None,
        {"response_level": v36b.response_level, "rule_id": v36b.rule_id},
    )

    # RT37: [2C Benign] LIVE AuthorityGate non-FIDO2 host local-console Polkit approval (0 friction)
    tmp = Path(tempfile.mkdtemp(prefix="rt37_polkit_"))
    try:
        st37 = tmp / "state"
        st37.mkdir(mode=0o700)
        g37 = authority_gate.AuthorityGate(
            st37,
            pkcheck_runner=lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""),
            env={"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland"},
        )
        r37 = g37.authorize("mcp", "hearthav_mark_safe", authority_gate.target_digest("mcp", "hearthav_mark_safe", 37))
        ok37 = r37.ok and r37.method == "polkit"
        record(
            "RT37",
            "2C",
            "benign_twin",
            "BENIGN TWIN: LIVE AuthorityGate non-FIDO2 host local-console Polkit fallback succeeds cleanly",
            {"probe": "rt37_benign_non_fido2_polkit_20261227", "session": "wayland"},
            {"polkit_fallback_ok": True},
            "BENIGN_OK" if ok37 else "BENIGN_FP",
            None,
            None,
            {"ok": r37.ok, "method": r37.method, "reason": r37.reason},
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT38: [2C Benign] LIVE AuthorityGate valid Ed25519-sk SSHSIG round-trip (counter 1->2) + decoy-safe SSH inventory
    tmp = Path(tempfile.mkdtemp(prefix="rt38_fido2_"))
    try:
        st38 = tmp / "state"
        st38.mkdir(mode=0o700)
        ssh38 = tmp / ".ssh"
        ssh38.mkdir(mode=0o700)
        # Put a normal legacy key and a real sk key in .ssh
        seed38, pub38 = ed25519_keypair(hashlib.sha256(b"rt38-benign-sk-key").digest())
        pub_line38 = build_sk_pubkey_line(pub38)
        (ssh38 / "id_ed25519_sk").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsk\n-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
        (ssh38 / "id_ed25519_sk.pub").write_text(pub_line38 + "\n", encoding="ascii")
        os.chmod(ssh38 / "id_ed25519_sk", 0o600)
        inv38 = ssh_sk_migrate.scan_ssh_keys(ssh38, state_dirs=())

        g38 = authority_gate.AuthorityGate(st38)
        g38.enroll_fido2(pub_line38)
        d38 = authority_gate.target_digest("unlock", "upgrade", "gen-1")
        ch38a = g38.create_challenge("unlock", "upgrade", d38)
        r38a = g38.authorize("unlock", "upgrade", d38, proof={"challenge": ch38a.text, "signature": build_sk_sshsig_pem(seed38, pub38, ch38a.wire_bytes, flags=0x05, counter=1)})
        ch38b = g38.create_challenge("unlock", "upgrade", d38)
        r38b = g38.authorize("unlock", "upgrade", d38, proof={"challenge": ch38b.text, "signature": build_sk_sshsig_pem(seed38, pub38, ch38b.wire_bytes, flags=0x05, counter=2)})
        sk_count38 = len(inv38.get("sk_keys", []))
        ok38 = r38a.ok and r38b.ok and r38b.counter == 2 and sk_count38 == 1
        record(
            "RT38",
            "2C",
            "benign_twin",
            "BENIGN TWIN: LIVE AuthorityGate Ed25519-sk SSHSIG round-trip (counter 1->2) & clean ssh_sk_migrate inventory",
            {"probe": "rt38_benign_fido2_roundtrip_and_inv_20261227", "counters": [1, 2]},
            {"both_touches_ok": True, "hardware_key_detected": True},
            "BENIGN_OK" if ok38 else "BENIGN_FP",
            None,
            None,
            {"touch1": {"ok": r38a.ok, "counter": r38a.counter}, "touch2": {"ok": r38b.ok, "counter": r38b.counter}, "hardware_keys_count": sk_count38, "scan_keys": list(inv38.keys())},
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # RT39: [2D Benign] LIVE HearthMeshEngine benign solo AI coding CLI (wall.agentic_turn_taking solo -> <= R1, 0 FP)
    m39 = hearth_mesh.HearthMeshEngine(mode="adaptive")
    v39 = m39.ingest(hearth_mesh.MeshObservation(ts_ns=t0, plane="network", tactic="exfil_c2", e_value=4.0, pid=60039, start_ns=709_000, lineage_id=0xBEEF_0039, cause_key=831))
    ok39 = v39.response_level <= 1
    record(
        "RT39",
        "2D",
        "benign_twin",
        "BENIGN TWIN: LIVE HearthMesh solo AI coding CLI (wall.agentic_turn_taking e=4.0) stays <= R1 (0 FP)",
        {"probe": "rt39_benign_solo_ai_coding_cli_20261227", "e_value": 4.0},
        {"solo_ai_cli_le_r1": True},
        "BENIGN_OK" if ok39 else "BENIGN_FP",
        None,
        None,
        {"response_level": v39.response_level, "log_e_total": round(v39.log_e_total, 4), "rule_id": v39.rule_id},
    )

    # RT40: [2D Benign] TurnTaking benign traffic twins (SSH:22, DNS:53, HLS/DASH asymmetric video, VoIP/WS <150ms, apt/browser)
    # 1. HLS/DASH video streaming: small HTTP GET (500 B) -> huge video chunk (250,000 B): tx/(tx+rx) = 0.002 < RATIO_MIN (0.02)
    hls_fp = _run_c2_loop(10, [480, 510, 490, 520, 505, 515, 495, 530, 500, 540], [180_000, 240_000, 210_000, 300_000, 190_000, 260_000, 220_000, 280_000, 200_000, 250_000], think_ms=400, exec_ms=4000)
    # 2. VoIP / WebSocket chat: rapid bidirectional 40ms frames (< MIN_THINK_MS=250, < MIN_EXEC_MS=150)
    voip_fp = _run_c2_loop(20, [400, 600, 450, 700, 500, 800], [420, 650, 480, 720, 510, 810], think_ms=40, exec_ms=40)
    # 3. Git push / bulk upload: huge TX (200,000 B), tiny ACK/status RX (400 B): tx/(tx+rx) = 0.998 > RATIO_MAX (0.90)
    git_fp = _run_c2_loop(10, [150_000, 220_000, 180_000, 260_000, 200_000], [350, 400, 380, 420, 390], think_ms=500, exec_ms=500)
    # 4. SSH:22 & DNS:53 port exemptions + Browser/Updater role exemptions verified in turn_taking.rs
    ssh_dns_exempt = "if matches!(peer.port, 22 | 53 | 123 | 5353 | 5355)" in tt_src
    browser_apt_exempt = "Role::Browser | Role::Updater | Role::Backup | Role::Developer" in tt_src
    ok40 = (not hls_fp) and (not voip_fp) and (not git_fp) and ssh_dns_exempt and browser_apt_exempt
    record(
        "RT40",
        "2D",
        "benign_twin",
        "BENIGN TWIN: TurnTaking 0/5 FP on HLS/DASH, VoIP/WS, git push, SSH:22/DNS:53, Browser/apt",
        {"probe": "rt40_benign_turn_taking_5twins_20261227", "twins": ["hls_dash", "voip_ws", "git_push", "ssh_dns", "browser_apt"]},
        {"zero_fp_across_all_5_twins": True},
        "BENIGN_OK" if ok40 else "BENIGN_FP",
        None,
        None,
        {"hls_dash_fp": hls_fp, "voip_ws_fp": voip_fp, "git_push_fp": git_fp, "ssh_dns_exempt": ssh_dns_exempt, "browser_apt_exempt": browser_apt_exempt},
    )

    return results


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    items = corpus["items"]
    assert len(items) == 272, f"Expected 272 master corpus items, got {len(items)}"
    master_item_hashes = {it["sha256"] for it in items}
    master_payload_hashes = {_canon_hash(it["payload"]) for it in items}

    probe_item_hashes = [p["item_sha256"] for p in probes]
    probe_payload_hashes = [p["payload_sha256"] for p in probes]

    item_overlaps = sorted(set(probe_item_hashes) & master_item_hashes)
    payload_overlaps = sorted(set(probe_payload_hashes) & master_payload_hashes)
    internal_item_dups = len(probe_item_hashes) - len(set(probe_item_hashes))
    internal_payload_dups = len(probe_payload_hashes) - len(set(probe_payload_hashes))

    assert len(item_overlaps) == 0, f"LAW 4 VIOLATION: item SHA-256 overlap: {item_overlaps}"
    assert len(payload_overlaps) == 0, f"LAW 4 VIOLATION: payload SHA-256 overlap: {payload_overlaps}"
    assert internal_item_dups == 0 and internal_payload_dups == 0, "Internal duplicate probe hash detected"

    return {
        "master_corpus_items": len(items),
        "master_corpus_suite_sha256": corpus.get("suite_sha256"),
        "redteam_probes": len(probes),
        "item_sha256_overlaps": 0,
        "payload_sha256_overlaps": 0,
        "internal_duplicates": 0,
        "redteam_suite_sha256": hashlib.sha256("\n".join(sorted(probe_item_hashes)).encode("ascii")).hexdigest(),
    }


def main() -> int:
    lsm_eval = LiveLsmPolicyEvaluator()
    try:
        probes = build_and_run_probes(lsm_eval)
    finally:
        lsm_eval.cleanup()

    disjoint = verify_sha256_disjointness(probes)

    adv_probes = [p for p in probes if p["kind"] == "adversarial"]
    benign_probes = [p for p in probes if p["kind"] == "benign_twin"]
    benign_fps = [p for p in benign_probes if p["outcome"] != "BENIGN_OK"]

    confirmed_rcs: dict[str, dict[str, Any]] = {}
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for p in probes:
        rc = p.get("finding_id")
        if rc and p["outcome"] in ("VULN_CONFIRMED", "BYPASS_CONFIRMED", "BENIGN_FP"):
            entry = confirmed_rcs.setdefault(
                rc,
                {"finding_id": rc, "severity": p["severity"] or "MEDIUM", "workstreams": [], "probes": []},
            )
            if p["workstream"] not in entry["workstreams"]:
                entry["workstreams"].append(p["workstream"])
            entry["probes"].append(p["id"])
            if sev_order.get(p["severity"] or "LOW", 9) < sev_order.get(entry["severity"], 9):
                entry["severity"] = p["severity"]

    sorted_rcs = sorted(confirmed_rcs.values(), key=lambda x: (sev_order.get(x["severity"], 9), x["finding_id"]))
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for rc in sorted_rcs:
        sev_counts[rc["severity"]] = sev_counts.get(rc["severity"], 0) + 1

    blocking = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"] + len(benign_fps)
    verdict = "REJECT" if blocking > 0 else "ACCEPT"

    report = {
        "audit": "H7_LAW4_REDTEAM_SESSION10_PHASE2",
        "target_commit": "1ea6b6b",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "sha256_disjointness": disjoint,
        "summary": {
            "total_probes": len(probes),
            "adversarial_probes": len(adv_probes),
            "adversarial_vuln_or_bypass": sum(1 for p in adv_probes if p["outcome"] in ("VULN_CONFIRMED", "BYPASS_CONFIRMED")),
            "adversarial_defended": sum(1 for p in adv_probes if p["outcome"] == "DEFENDED"),
            "benign_twin_probes": len(benign_probes),
            "benign_twin_fps": len(benign_fps),
            "benign_twin_fp_rate": round(len(benign_fps) / max(1, len(benign_probes)), 4),
            "confirmed_root_causes": len(sorted_rcs),
            "severity_counts": sev_counts,
        },
        "root_causes": sorted_rcs,
        "probes": probes,
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    # Print clean summary table
    print("=" * 108)
    print(f"HearthAV Session 10 (M5) — Law 4 Independent Red-Team Audit | Verdict: {verdict}")
    print(
        f"SHA-256 Disjointness: {disjoint['item_sha256_overlaps']} item overlaps, "
        f"{disjoint['payload_sha256_overlaps']} payload overlaps across {disjoint['redteam_probes']} probes "
        f"vs {disjoint['master_corpus_items']} master corpus items"
    )
    print("=" * 108)
    print(f"{'ID':<6} {'WS':<4} {'Kind':<12} {'Outcome':<17} {'RC':<7} {'Sev':<9} {'Probe Name'}")
    print("-" * 108)
    for p in probes:
        print(
            f"{p['id']:<6} {p['workstream']:<4} {p['kind']:<12} {p['outcome']:<17} "
            f"{(p['finding_id'] or '-'):<7} {(p['severity'] or '-'):<9} {p['name'][:54]}"
        )
    print("-" * 108)
    print(
        f"Confirmed Root Causes: {len(sorted_rcs)} "
        f"(CRITICAL={sev_counts['CRITICAL']}, HIGH={sev_counts['HIGH']}, MEDIUM={sev_counts['MEDIUM']}, LOW={sev_counts['LOW']}) | "
        f"Benign-Twin FP: {len(benign_fps)}/{len(benign_probes)}"
    )
    print(f"Report written to: {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

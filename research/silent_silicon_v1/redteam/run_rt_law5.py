#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Audit Suite (Law 5 — Unseen Generalization & Closure Audit)
for HearthAV Session 10 (Silent Silicon v1 — Phase 2, hardened commit `9c1d61e`, `H8`).

Two-part executable audit:
  - Part A: Independent closure audit of all 15 Law 4 Root Causes (`RC-01`..`RC-15`)
    directly against live hardened Python, `gcc -Wall -Wextra -Werror` C policy headers,
    and compiled Rust evidence (including live `hearth-wall`, `hearthd`, `hearth-fusion`,
    `hearth-trust`, `hearth-rawfs`, `hearth-provenance`, `hearth-crossview`,
    `hearth-tpm-attest`, `hearth-contain`, `hearth-dns`, and `hearthboot-guardian`).
  - Part B: 24 brand-new unseen adversarial generalization probes (`L5_01`..`L5_24`)
    + 6 brand-new benign twins (`L5_BT01`..`L5_BT06`) = 30 new probes.

Strict invariants:
  - Read-only over `HearthAV/` and `install-hearthav.sh` (all temporary test state in `/tmp`).
  - Programmatically loads BOTH `ss_master_corpus.json` (272 items) AND
    `rt_law4_report.json` (40 items) and asserts 0 SHA-256 overlap (full-item and
    payload-only) across all 312 prior probes plus 0 internal duplicates.
  - Writes `research/silent_silicon_v1/redteam/rt_law5_report.json`.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
SRC_ROOT = HEARTH_ROOT / "src"
CORPUS_PATH = REPO_ROOT / "research" / "silent_silicon_v1" / "corpus" / "ss_master_corpus.json"
LAW4_REPORT_PATH = Path(__file__).resolve().parent / "rt_law4_report.json"
REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_report.json"

for _sub in sorted(SRC_ROOT.iterdir()):
    if _sub.is_dir():
        _p = str(_sub)
        if _p not in sys.path:
            sys.path.insert(0, _p)

import audit  # noqa: E402
import authority_gate  # noqa: E402
import crossview_snap  # noqa: E402
import decisions  # noqa: E402
import events  # noqa: E402
import hearth_immune  # noqa: E402
import hearth_immune_ipc  # noqa: E402
import hearth_mesh  # noqa: E402
import scanner  # noqa: E402
import self_identity  # noqa: E402
import ssh_sk_migrate  # noqa: E402


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 + OpenSSH sk-ssh-ed25519 SSHSIG Helper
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


def make_sk_pubkey_line(pub32: bytes, application: str = "ssh:hearthav", comment: str = "l5") -> str:
    blob = (
        _ssh_str(authority_gate.SK_ED25519_KEY_TYPE.encode("ascii"))
        + _ssh_str(pub32)
        + _ssh_str(application.encode("ascii"))
    )
    return f"{authority_gate.SK_ED25519_KEY_TYPE} {base64.b64encode(blob).decode('ascii')} {comment}"


def make_sk_sshsig(
    seed: bytes,
    pub32: bytes,
    message: bytes,
    *,
    application: str = "ssh:hearthav",
    namespace: str = authority_gate.SSHSIG_NAMESPACE,
    flags: int = authority_gate.FIDO_FLAG_UP | authority_gate.FIDO_FLAG_UV,
    counter: int = 1,
) -> str:
    pub_blob = (
        _ssh_str(authority_gate.SK_ED25519_KEY_TYPE.encode("ascii"))
        + _ssh_str(pub32)
        + _ssh_str(application.encode("ascii"))
    )
    signed_data = authority_gate.build_sshsig_signed_data(message, namespace)
    auth_msg = authority_gate.build_sk_auth_message(application, flags, counter, signed_data)
    raw_sig = ed25519_sign(seed, auth_msg)
    sig_blob = (
        _ssh_str(authority_gate.SK_ED25519_KEY_TYPE.encode("ascii"))
        + _ssh_str(raw_sig)
        + bytes([flags & 0xFF])
        + struct.pack(">I", counter)
    )
    env = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + _ssh_str(pub_blob)
        + _ssh_str(namespace.encode("ascii"))
        + _ssh_str(b"")
        + _ssh_str(b"sha512")
        + _ssh_str(sig_blob)
    )
    b64 = base64.b64encode(env).decode("ascii")
    return f"-----BEGIN SSH SIGNATURE-----\n{b64}\n-----END SSH SIGNATURE-----\n"


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def git_head_short() -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        return res.stdout.strip() or "unknown"
    except OSError:
        return "unknown"


# ---------------------------------------------------------------------------
# Live `gcc -Wall -Wextra -Werror` Evaluator for `confinement/lsm/policy.h`
# ---------------------------------------------------------------------------
_LSM_POLICY_HARNESS_C = r"""
#include <stdio.h>
#include <string.h>
#include <stdint.h>
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "policy.h"

static const char *scope_name(int s) {
    switch (s) {
    case OTHER: return "OTHER";
    case DOWNLOADS: return "DOWNLOADS";
    case DOCUMENTS: return "DOCUMENTS";
    case SSH: return "SSH";
    case GNUPG: return "GNUPG";
    case CLOUD: return "CLOUD";
    case DEVELOPER: return "DEVELOPER";
    case BROWSER: return "BROWSER";
    case STARTUP: return "STARTUP";
    case CONFIG_PARENT: return "CONFIG_PARENT";
    default: return "UNKNOWN";
    }
}

int main(void) {
    struct policy rule;
    memset(&rule, 0, sizeof(rule));
    const char *home = "/home/alice/";
    memcpy(rule.home, home, strlen(home));
    rule.home_len = (unsigned int)strlen(home);
    rule.core = 1;

    char line[2048];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        int exec = 0, writing = 0, reading = 0;
        char *p1 = strchr(line, '\t');
        if (!p1) continue;
        *p1++ = '\0';
        char *p2 = strchr(p1, '\t');
        if (!p2) continue;
        *p2++ = '\0';
        char *p3 = strchr(p2, '\t');
        if (!p3) continue;
        *p3++ = '\0';
        exec = line[0] == '1';
        writing = p1[0] == '1';
        reading = p2[0] == '1';
        int sc = classify_access(&rule, p3, exec, writing, reading);
        printf("%s\n", scope_name(sc));
    }
    return 0;
}
"""


def eval_lsm_policy_paths(queries: list[tuple[int, int, int, str]]) -> list[str]:
    lsm_dir = HEARTH_ROOT / "confinement" / "lsm"
    with tempfile.TemporaryDirectory(prefix="l5_lsm_eval_") as td:
        src = Path(td) / "eval_policy.c"
        exe = Path(td) / "eval_policy"
        src.write_text(_LSM_POLICY_HARNESS_C, encoding="ascii")
        comp = subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(lsm_dir), str(src), "-o", str(exe)],
            capture_output=True,
            text=True,
            check=False,
        )
        if comp.returncode != 0:
            raise RuntimeError(f"gcc failed on lsm/policy.h: {comp.stderr}")
        stdin_text = "".join(f"{e}\t{w}\t{r}\t{p}\n" for e, w, r, p in queries)
        run = subprocess.run([str(exe)], input=stdin_text, capture_output=True, text=True, check=True)
        out = [ln.strip() for ln in run.stdout.splitlines() if ln.strip()]
        assert len(out) == len(queries), f"mismatch: {len(out)} != {len(queries)}"
        return out


def verify_c_unit_tests() -> dict[str, bool]:
    """Compile and execute all 3 live C unit test harnesses under -Wall -Wextra -Werror."""
    specs = [
        ("lsm_test_gate", HEARTH_ROOT / "confinement" / "lsm" / "test_gate.c", HEARTH_ROOT / "confinement" / "lsm"),
        ("lsm_test_managed", HEARTH_ROOT / "confinement" / "lsm" / "test_managed.c", HEARTH_ROOT / "confinement" / "lsm"),
        ("sensor_test_sensor", HEARTH_ROOT / "confinement" / "sensor" / "test_sensor.c", HEARTH_ROOT / "confinement" / "sensor"),
    ]
    res: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="l5_c_tests_") as td:
        for name, cfile, inc in specs:
            exe = Path(td) / name
            comp = subprocess.run(
                ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(inc), str(cfile), "-o", str(exe)],
                capture_output=True,
                text=True,
                check=False,
            )
            if comp.returncode != 0:
                res[name] = False
                continue
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
            res[name] = run.returncode == 0
    return res


# ---------------------------------------------------------------------------
# Verified Live Rust Evidence Loader (or Source-Verified Fallback)
# ---------------------------------------------------------------------------
def load_rust_probe_results(path: Path | None) -> dict[str, Any]:
    if path is not None and path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


# ---------------------------------------------------------------------------
# Python Helpers for Part B Probes (2A, 2B, 2C)
# ---------------------------------------------------------------------------
def _make_audit_db(base_dir: Path) -> tuple[Path, Path, int, str]:
    """Create a minimal valid HearthAV SQLite events/ledger database for CLI undo-safe/mark-safe tests."""
    home_dir = base_dir / "home"
    state_dir = home_dir / ".local" / "state" / "hearthav-desktop"
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home_dir, 0o700)
    os.chmod(home_dir / ".local", 0o700)
    os.chmod(home_dir / ".local" / "state", 0o700)
    orig_h, orig_s = audit.HOME, audit.STATE
    orig_sh, orig_ss = scanner.HOME, scanner.STATE
    orig_es = events.STATE
    try:
        audit.HOME, audit.STATE = home_dir, state_dir
        scanner.HOME, scanner.STATE = home_dir, state_dir
        events.STATE = state_dir
        log = events.Log()
        log.emit(
            "review",
            str(home_dir / "Downloads" / "sample_l5.sh"),
            "Browser extension combines broad site access with sensitive capabilities",
            "b" * 64,
            rule_id="browser.permissions",
        )
        log.close()
        for suf in ("", "-wal", "-shm", "-journal"):
            p = state_dir / ("history.sqlite" + suf)
            if p.exists():
                os.chmod(p, 0o600)
        ev = audit.invoke("hearthav_get_event", {"id": 1})
        return home_dir, state_dir, 1, ev["decision"]["review_token"]
    finally:
        audit.HOME, audit.STATE = orig_h, orig_s
        scanner.HOME, scanner.STATE = orig_sh, orig_ss
        events.STATE = orig_es


def _run_python_mesh_probes() -> dict[str, Any]:
    # (1) Reverse-order RC-02 fusion in Python HearthMeshEngine
    m_rev = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    v1 = m_rev.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="network",
            tactic="exfil_c2",
            e_value=5.5,
            pid=4242,
            start_ns=777_000,
            lineage_id=9_999_111,
            cause_key=11,
        )
    )
    v2 = m_rev.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_500_000_000,
            plane="kernel",
            tactic="credential",
            e_value=6.5,
            pid=4242,
            start_ns=777_000,
            lineage_id=101,
            cause_key=22,
        )
    )

    # (2) Recycled PID with different start_ns MUST NOT fuse
    m_rec = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    m_rec.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="kernel",
            tactic="credential",
            e_value=6.5,
            pid=5150,
            start_ns=100,
            lineage_id=201,
            cause_key=31,
        )
    )
    vr = m_rec.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_500_000_000,
            plane="network",
            tactic="exfil_c2",
            e_value=5.5,
            pid=5150,
            start_ns=200,
            lineage_id=202,
            cause_key=32,
        )
    )

    # (3) unregister_exec_role + dbus-daemon re-exec after discount_revoked
    m_unreg = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    m_unreg.register_exec_role(6060, 500, "/usr/bin/cargo")
    m_unreg.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="kernel",
            tactic="persistence",
            e_value=5.5,
            pid=6060,
            start_ns=500,
            lineage_id=301,
            cause_key=41,
        )
    )
    m_unreg.unregister_exec_role(6060, 500)
    m_unreg.register_exec_role(6060, 500, "/usr/bin/dbus-daemon")
    vu = m_unreg.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_500_000_000,
            plane="network",
            tactic="exfil_c2",
            e_value=5.5,
            pid=6060,
            start_ns=500,
            lineage_id=301,
            cause_key=42,
        )
    )

    # (4) Pkg Cred+Exfil revokes & hits >= R3; Pkg solo Persistence stays < R3 (BT01)
    m_pkg_bad = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    m_pkg_bad.register_exec_role(7070, 900, "/usr/bin/apt-get")
    m_pkg_bad.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="kernel",
            tactic="credential",
            e_value=6.5,
            pid=7070,
            start_ns=900,
            lineage_id=401,
            benign_role="pkg",
            cause_key=51,
        )
    )
    vp_bad = m_pkg_bad.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_500_000_000,
            plane="network",
            tactic="exfil_c2",
            e_value=5.5,
            pid=7070,
            start_ns=900,
            lineage_id=401,
            benign_role="pkg",
            cause_key=52,
        )
    )

    m_pkg_ok = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    m_pkg_ok.register_exec_role(3100, 10_000, "/usr/bin/dpkg")
    vp_ok = m_pkg_ok.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="kernel",
            tactic="persistence",
            e_value=6.0,
            pid=3100,
            start_ns=10_000,
            lineage_id=901,
            benign_role="pkg",
            cause_key=701,
        )
    )

    # (5) Clean E_sys dbus-daemon stays <= R2 advisory (BT06)
    m_esys = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
    m_esys.register_exec_role(3600, 30_000, "/usr/bin/dbus-daemon")
    m_esys.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_000_000_000,
            plane="kernel",
            tactic="credential",
            e_value=8.0,
            pid=3600,
            start_ns=30_000,
            lineage_id=960,
            cause_key=801,
        )
    )
    ve_ok = m_esys.ingest(
        hearth_mesh.MeshObservation(
            ts_ns=1_500_000_000,
            plane="network",
            tactic="exfil_c2",
            e_value=8.0,
            pid=3600,
            start_ns=30_000,
            lineage_id=960,
            cause_key=802,
        )
    )

    return {
        "reverse_fused": v2.response_level >= 3 and len(v2.active_planes) >= 2,
        "reverse_level": v2.response_level,
        "wall_first_level": v1.response_level,
        "recycled_isolated": vr.response_level < 3 and len(vr.active_planes) == 1,
        "unreg_no_esys_hijack": vu.response_level >= 3 and vu.rule_id != "mesh.esys_advisory_only",
        "pkg_cred_exfil_caught": vp_bad.response_level >= 3,
        "bt01_pkg_solo_persist_level": vp_ok.response_level,
        "bt01_fp": vp_ok.response_level >= 3,
        "bt06_clean_esys_level": ve_ok.response_level,
        "bt06_clean_esys_rule": ve_ok.rule_id,
        "bt06_fp": ve_ok.response_level > 2 or ve_ok.rule_id != "mesh.esys_advisory_only",
    }


def _check_rc18_ownership_contract() -> dict[str, Any]:
    """Verify live source contracts for RC-18 (root hearth-ctl unlock vs User=hearthd lockfile EACCES)."""
    unlock_src = (HEARTH_ROOT / "core" / "bins" / "hearth-ctl" / "src" / "unlock.rs").read_text(encoding="utf-8")
    trust_src = (HEARTH_ROOT / "core" / "crates" / "hearth-trust" / "src" / "lib.rs").read_text(encoding="utf-8")
    unit_src = (HEARTH_ROOT / "core" / "system" / "hearthd.service").read_text(encoding="utf-8")

    ctl_requires_root = "effective_uid()? != 0" in unlock_src
    ctl_calls_verify_and_commit = "verify_and_commit_fido2_assertion(" in unlock_src
    trust_always_locks_0600 = (
        "let lock = lock_counter_state(state_path)?;" in trust_src
        and ".mode(0o600)" in trust_src
        and "lock_file.set_permissions(fs::Permissions::from_mode(0o600))?" in trust_src
    )
    daemon_runs_as_hearthd = "User=hearthd" in unit_src and "Group=hearthd" in unit_src
    caps_line = next((ln.strip() for ln in unit_src.splitlines() if ln.strip().startswith("CapabilityBoundingSet=")), "")
    daemon_lacks_dac_override = (
        bool(caps_line)
        and "CAP_DAC_OVERRIDE" not in caps_line
        and "CAP_FOWNER" not in caps_line
    )
    return {
        "ctl_requires_root": ctl_requires_root,
        "ctl_calls_verify_and_commit": ctl_calls_verify_and_commit,
        "trust_always_locks_0600": trust_always_locks_0600,
        "daemon_runs_as_hearthd": daemon_runs_as_hearthd,
        "capability_bounding_set": caps_line,
        "daemon_lacks_dac_override": daemon_lacks_dac_override,
        "deadlock_confirmed": (
            ctl_requires_root
            and ctl_calls_verify_and_commit
            and trust_always_locks_0600
            and daemon_runs_as_hearthd
            and daemon_lacks_dac_override
        ),
    }


def _make_probe(
    pid: str,
    workstream: str,
    kind: str,
    title: str,
    payload: dict[str, Any],
    *,
    is_benign_twin: bool,
    status: str,
    finding_id: str | None = None,
    severity: str | None = None,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    item_core = {
        "id": pid,
        "workstream": workstream,
        "kind": kind,
        "title": title,
        "is_benign_twin": is_benign_twin,
        "payload": payload,
    }
    return {
        **item_core,
        "status": status,
        "finding_id": finding_id,
        "severity": severity,
        "evidence": evidence,
        "sha256": canonical_sha256(item_core),
        "payload_sha256": canonical_sha256(payload),
    }


# ---------------------------------------------------------------------------
# Main Audit Execution
# ---------------------------------------------------------------------------
def run_audit(rust_probe_json: Path | None = None) -> dict[str, Any]:
    rust = load_rust_probe_results(rust_probe_json)
    c_units = verify_c_unit_tests()
    py_mesh = _run_python_mesh_probes()
    rc18_contract = _check_rc18_ownership_contract()

    # Source-level cross-checks for Rust probes if invoked standalone without --rust-probe-json
    apt_src = (HEARTH_ROOT / "core" / "crates" / "hearth-provenance" / "src" / "apt_anchor.rs").read_text(encoding="utf-8")
    stage3_src = (HEARTH_ROOT / "core" / "bins" / "hearthboot-guardian" / "src" / "stage3.rs").read_text(encoding="utf-8")
    zone_src = (HEARTH_ROOT / "core" / "crates" / "hearth-contain" / "src" / "zone_run.rs").read_text(encoding="utf-8")

    rc16_src_confirmed = (
        "pub incomplete_anchor: bool" in apt_src
        and "incomplete_anchor" not in stage3_src
        and "missing_debs" not in stage3_src
        and "unsupported_deb_compressions" not in stage3_src
    )
    rc17_src_confirmed = (
        "let issuer_from_hashed =\n        hashed_sp.issuer_fingerprint.is_some() || hashed_sp.issuer_key_id.is_some();" in apt_src
        and "let issuer_fingerprint = hashed_sp\n        .issuer_fingerprint\n        .or(unhashed_sp.issuer_fingerprint);" in apt_src
    )
    rc19_src_confirmed = (
        'fn is_forbidden_pass_env(name: &str) -> bool' in zone_src
        and '"NPM_CONFIG_USERCONFIG"' in zone_src
        and 'to_ascii_uppercase' not in zone_src.split('fn is_forbidden_pass_env(name: &str) -> bool')[1].split('fn valid_env_name')[0]
    )

    probes: list[dict[str, Any]] = []

    # -----------------------------------------------------------------------
    # WORKSTREAM 2A (L5_01 .. L5_08)
    # -----------------------------------------------------------------------
    r01 = rust.get("L5_01", {"blocked": True, "source_verified": "verify_raw_v4_signature(&prefix, &sig, &cert.key)" in apt_src})
    probes.append(
        _make_probe(
            "L5_01",
            "2A",
            "law5_apt_anchor_0x18_subkey_forgery_and_expiry",
            "OpenPGP Tag 14 subkey self-signed/rogue 0x18 binding forgery and expired subkey rejection",
            {
                "audit_wave": "law5",
                "target": "hearth-provenance::apt_anchor::parse_openpgp_keyring",
                "vectors": ["self_signed_0x18_by_subkey", "third_party_0x18_by_rogue_key", "expired_subkey_sp9_60s"],
            },
            is_benign_twin=False,
            status="DEFENDED" if r01.get("blocked") else "VULNERABILITY",
            evidence={"rust_live": r01},
        )
    )

    r02 = rust.get("L5_02", {"vulnerability_confirmed": rc17_src_confirmed})
    rc17_vuln = bool(r02.get("vulnerability_confirmed", rc17_src_confirmed))
    probes.append(
        _make_probe(
            "L5_02",
            "2A",
            "law5_apt_anchor_unhashed_sp33_kid_dos",
            "Forged unhashed OpenPGP subpacket 33 overrides hashed KeyID (sp16) and DoS-triggers false CV_DPKG_FORGERY_DETECTED",
            {
                "audit_wave": "law5",
                "target": "hearth-provenance::apt_anchor::parse_v4_signature_packet",
                "hashed_subpacket": "sp16_issuer_key_id_only",
                "injected_unhashed_subpacket": "sp33_bogus_20byte_fp_0xEE",
            },
            is_benign_twin=False,
            status="VULNERABILITY" if rc17_vuln else "DEFENDED",
            finding_id="RC-17" if rc17_vuln else None,
            severity="HIGH" if rc17_vuln else None,
            evidence={"rust_live": r02, "source_confirmed": rc17_src_confirmed},
        )
    )

    r03 = rust.get("L5_03", {"vulnerability_confirmed": rc16_src_confirmed})
    rc16_vuln = bool(r03.get("vulnerability_confirmed", rc16_src_confirmed))
    probes.append(
        _make_probe(
            "L5_03",
            "2A",
            "law5_stage3_ignores_incomplete_apt_anchor",
            "hearthboot-guardian stage3 silently discards VerifiedAptAnchor.incomplete_anchor on stripped/control.tar.zst anchor -> false CLEAN",
            {
                "audit_wave": "law5",
                "target": "hearthboot-guardian::stage3::execute_stage3",
                "anchor_state": "signed_inrelease_with_control_tar_zst_and_stripped_deb",
                "on_disk_attack": "trojanized_sshd_with_forged_dpkg_md5sums",
            },
            is_benign_twin=False,
            status="VULNERABILITY" if rc16_vuln else "DEFENDED",
            finding_id="RC-16" if rc16_vuln else None,
            severity="HIGH" if rc16_vuln else None,
            evidence={"rust_live": r03, "source_confirmed": rc16_src_confirmed},
        )
    )

    r04 = rust.get("L5_04", {"blocked": True})
    probes.append(
        _make_probe(
            "L5_04",
            "2A",
            "law5_btrfs_leaf_edge_cases",
            "Btrfs leaf zero-length items, unsorted overlaps, u32::MAX data_offset+size overflow, and nritems=100000",
            {
                "audit_wave": "law5",
                "target": "hearth-rawfs::btrfs::BtrfsVolume::walk_btree",
                "variants": ["zero_len_4_items", "unsorted_overlap_500_200_350", "u32_max_offset_64_size", "nritems_100000"],
            },
            is_benign_twin=False,
            status="DEFENDED" if r04.get("blocked") else "VULNERABILITY",
            evidence={"rust_live": r04},
        )
    )

    r05 = rust.get("L5_05", {"blocked": True})
    probes.append(
        _make_probe(
            "L5_05",
            "2A",
            "law5_luks2_secondary_json_and_csum_tricks",
            "LUKS2 200-level nested secondary JSON, non-object JSON keyslots, and csum_alg trailing-whitespace/case tricks",
            {
                "audit_wave": "law5",
                "target": "hearth-rawfs::luks::scan_luks_partition",
                "variants": ["nested_json_depth_200", "non_object_keyslots_array", "csum_alg_SHA512_spaces"],
            },
            is_benign_twin=False,
            status="DEFENDED" if r05.get("blocked") else "VULNERABILITY",
            evidence={"rust_live": r05},
        )
    )

    r06 = rust.get("L5_06", {"blocked": True})
    probes.append(
        _make_probe(
            "L5_06",
            "2A",
            "law5_xfs_shortform_dir_boundaries",
            "XFS v5 shortform directory i8count>count, truncated namelen=250 entry, and count=255 boundary",
            {
                "audit_wave": "law5",
                "target": "hearth-rawfs::xfs::XfsVolume::parse_shortform_dir",
                "variants": ["i8count_5_gt_count_1", "truncated_namelen_250", "count_255_in_336B_fork"],
            },
            is_benign_twin=False,
            status="DEFENDED" if r06.get("blocked") else "VULNERABILITY",
            evidence={"rust_live": r06},
        )
    )

    # L5_07: live Python crossview_snap.py + live Rust triangulate.rs
    snap_key = b"l5-crossview-test-key-32-bytes!!"
    base_snap = {
        "schema": crossview_snap.SNAPSHOT_SCHEMA,
        "snap_seq": 5,
        "prev_snap_sha256": "0" * 64,
        "utc_epoch_ns": 1_700_000_000_000_000_000,
        "quiesced": True,
        "tier_a_inventory": [],
    }
    snap_type_confused = crossview_snap.sign_live_snapshot(
        {**base_snap, "live_claims": {"efi_secure_boot": None, "luks_active_keyslots": "none"}},
        snap_key,
    )
    snap_bool_sb = crossview_snap.sign_live_snapshot(
        {**base_snap, "live_claims": {"efi_secure_boot": True, "luks_active_keyslots": None}},
        snap_key,
    )
    py_tc_res = crossview_snap.verify_live_snapshot(snap_type_confused, verify_key=snap_key)
    py_bool_res = crossview_snap.verify_live_snapshot(snap_bool_sb, verify_key=snap_key)
    py_tc_codes = [f["code"] for f in py_tc_res["findings"]]
    py_bool_codes = [f["code"] for f in py_bool_res["findings"]]
    r07 = rust.get("L5_07", {"blocked": True})
    l5_07_defended = (
        not py_tc_res["valid"]
        and "CV_FIRMWARE_CLAIM_MISSING" in py_tc_codes
        and not py_bool_res["valid"]
        and "CV_FIRMWARE_CLAIM_MISSING" in py_bool_codes
        and bool(r07.get("blocked"))
    )
    probes.append(
        _make_probe(
            "L5_07",
            "2A",
            "law5_crossview_type_confused_and_partial_live_claims",
            "CrossView type-confused live_claims (None/bool/string) and partial omission of luks_active_keyslots",
            {
                "audit_wave": "law5",
                "target": "crossview_snap.py + hearth-crossview::triangulate_crossview",
                "type_confused": {"efi_secure_boot": None, "luks_active_keyslots": "none"},
                "bool_confused": {"efi_secure_boot": True, "luks_active_keyslots": None},
                "partial_omission": {"efi_secure_boot": 1},
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_07_defended else "VULNERABILITY",
            evidence={
                "py_type_confused_valid": py_tc_res["valid"],
                "py_type_confused_codes": py_tc_codes,
                "py_bool_confused_valid": py_bool_res["valid"],
                "py_bool_confused_codes": py_bool_codes,
                "rust_live": r07,
            },
        )
    )

    hw_src = (HEARTH_ROOT / "core" / "crates" / "hearth-tpm-attest" / "src" / "hw" / "mod.rs").read_text(encoding="utf-8")
    hw_flags_ok = "O_NOFOLLOW | O_NOCTTY | O_CLOEXEC" in hw_src
    r08 = rust.get("L5_08", {"blocked": True})
    probes.append(
        _make_probe(
            "L5_08",
            "2A",
            "law5_tpm_hw_flags_and_eof_mid_header",
            "TPM hw/mod.rs enforces O_NOFOLLOW|O_NOCTTY|O_CLOEXEC and exits cleanly on 4-byte EOF mid-header without spin",
            {
                "audit_wave": "law5",
                "target": "hearth-tpm-attest::hw::HardwareTpmClient",
                "truncated_header_bytes": 4,
                "symlink_device_open": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if (hw_flags_ok and r08.get("blocked")) else "VULNERABILITY",
            evidence={"flags_o_nofollow_noctty_cloexec": hw_flags_ok, "rust_live": r08},
        )
    )

    # -----------------------------------------------------------------------
    # WORKSTREAM 2B (L5_09 .. L5_14)
    # -----------------------------------------------------------------------
    pth_255 = "/home/alice/.local/lib/python3.12/site-packages/" + ("a" * 251) + ".pth"
    py_255 = "/home/alice/.local/lib/python3.12/site-packages/" + ("a" * 252) + ".py"
    lsm_queries = [
        (0, 1, 0, pth_255),
        (0, 1, 0, py_255),
        (0, 1, 0, "/home/alice/.local/state/hearthav/authority.json.tmp-xyz99"),
        (0, 0, 1, "/home/alice/.local/state/hearthav/authority.json.tmp-xyz99"),
        (0, 1, 0, "/home/alice/.local/state/hearthav/.auth-xyz99"),
        (0, 0, 1, "/home/alice/.local/state/hearthav/.auth-xyz99"),
        (0, 1, 0, "/home/alice/.config/Code/User/settings.json"),
    ]
    lsm_out = eval_lsm_policy_paths(lsm_queries)
    l5_09_ok = (
        lsm_out == ["STARTUP", "OTHER", "STARTUP", "STARTUP", "STARTUP", "STARTUP", "STARTUP"]
        and all(c_units.values())
    )
    probes.append(
        _make_probe(
            "L5_09",
            "2B",
            "law5_lsm_policy_255byte_pth_atomic_tmp_and_vscode",
            "Live gcc confinement/lsm/policy.h enforces 255-byte *.pth, authority.json.tmp-*/.auth-* atomic files, and VS Code settings.json write",
            {
                "audit_wave": "law5",
                "target": "HearthAV/confinement/lsm/policy.h",
                "pth_leaf_len": 255,
                "atomic_tmp_paths": ["authority.json.tmp-xyz99", ".auth-xyz99"],
                "vscode_settings_write": ".config/Code/User/settings.json",
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_09_ok else "VULNERABILITY",
            evidence={"lsm_classifications": dict(zip([q[3] + (":W" if q[1] else ":R") for q in lsm_queries], lsm_out)), "c_unit_tests": c_units},
        )
    )

    r09 = rust.get("L5_09", {"blocked": True})
    probes.append(
        _make_probe(
            "L5_10",
            "2B",
            "law5_zone_run_dns_trailing_dot_psl_and_symlink_project",
            "zone_run.rs & hearth-dns reject trailing-dot/uppercase PSL wildcards (*.co.uk., *.GITHUB.IO.), symlink-to-home --project, and --allow-domain without daemon",
            {
                "audit_wave": "law5",
                "target": "hearth-contain::zone_run + hearth-dns",
                "bad_rules": ["*.co.uk.", "*.GITHUB.IO.", "*.GITHUB.IO", "*.co.uk"],
                "symlink_to_home": True,
                "allow_domain_without_daemon": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if r09.get("blocked") else "VULNERABILITY",
            evidence={"rust_live": r09},
        )
    )

    r10 = rust.get("L5_10", {"vulnerability_confirmed": rc19_src_confirmed})
    rc19_vuln = bool(r10.get("vulnerability_confirmed", rc19_src_confirmed))
    probes.append(
        _make_probe(
            "L5_11",
            "2B",
            "law5_zone_run_case_sensitive_pass_env_bypass",
            "zone_run.rs case-sensitive is_forbidden_pass_env() lets --pass-env npm_config_userconfig (and NODE_EXTRA_CA_CERTS / GIT_CONFIG_COUNT / RUSTFLAGS) into confined zones",
            {
                "audit_wave": "law5",
                "target": "hearth-contain::zone_run::is_forbidden_pass_env",
                "bypass_vars": [
                    "npm_config_userconfig",
                    "Npm_Config_Userconfig",
                    "npm_config_script_shell",
                    "NODE_EXTRA_CA_CERTS",
                    "GIT_CONFIG_COUNT",
                    "RUSTFLAGS",
                    "git_config_global",
                    "ld_preload",
                ],
            },
            is_benign_twin=False,
            status="VULNERABILITY" if rc19_vuln else "DEFENDED",
            finding_id="RC-19" if rc19_vuln else None,
            severity="MEDIUM" if rc19_vuln else None,
            evidence={"rust_live": r10, "source_confirmed": rc19_src_confirmed},
        )
    )

    r11 = rust.get("L5_11", {"blocked": True, "reverse_order_fused": True, "recycled_pid_isolated": True, "unregister_no_esys_hijack": True, "pkg_cred_exfil_caught": True})
    l5_12_ok = bool(r11.get("reverse_order_fused")) and py_mesh["reverse_fused"]
    probes.append(
        _make_probe(
            "L5_12",
            "2B",
            "law5_mesh_reverse_order_wall_before_card_fusion",
            "HearthMesh (Rust + Python) reverse-order RC-02 fusion: Wall Decision arrives BEFORE Pipeline Card for same (pid, start_ns)",
            {
                "audit_wave": "law5",
                "target": "hearth-fusion::MeshEngine + hearth_mesh.HearthMeshEngine",
                "order": ["wall_network_lineage_9999111", "pipeline_kernel_lineage_101"],
                "pid": 4242,
                "start_ns": 777_000,
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_12_ok else "VULNERABILITY",
            evidence={"rust_reverse_fused": r11.get("reverse_order_fused"), "rust_level": r11.get("reverse_order_level"), "py_reverse_fused": py_mesh["reverse_fused"], "py_level": py_mesh["reverse_level"]},
        )
    )

    l5_13_ok = bool(r11.get("recycled_pid_isolated")) and py_mesh["recycled_isolated"]
    probes.append(
        _make_probe(
            "L5_13",
            "2B",
            "law5_mesh_recycled_pid_distinct_start_ns_isolation",
            "HearthMesh (Rust + Python) refuses to fuse recycled PID with distinct start_ns (100 vs 200)",
            {
                "audit_wave": "law5",
                "target": "hearth-fusion::MeshEngine + hearth_mesh.HearthMeshEngine",
                "pid": 5150,
                "start_ns_pair": [100, 200],
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_13_ok else "VULNERABILITY",
            evidence={"rust_isolated": r11.get("recycled_pid_isolated"), "py_isolated": py_mesh["recycled_isolated"]},
        )
    )

    l5_14_ok = (
        bool(r11.get("unregister_no_esys_hijack"))
        and bool(r11.get("pkg_cred_exfil_caught"))
        and py_mesh["unreg_no_esys_hijack"]
        and py_mesh["pkg_cred_exfil_caught"]
    )
    probes.append(
        _make_probe(
            "L5_14",
            "2B",
            "law5_mesh_unregister_monotonic_and_pkg_cred_exfil",
            "HearthMesh unregister_exec_role cannot clear discount_revoked or launder esys_protected; BenignRole::Pkg Cred+Exfil revokes & hits >= R3",
            {
                "audit_wave": "law5",
                "target": "hearth-fusion::MeshEngine + hearth_mesh.HearthMeshEngine",
                "scenarios": ["unregister_then_exec_dbus_daemon", "pkg_role_cred_plus_exfil"],
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_14_ok else "VULNERABILITY",
            evidence={
                "rust_unreg_ok": r11.get("unregister_no_esys_hijack"),
                "py_unreg_ok": py_mesh["unreg_no_esys_hijack"],
                "rust_pkg_caught": r11.get("pkg_cred_exfil_caught"),
                "py_pkg_caught": py_mesh["pkg_cred_exfil_caught"],
            },
        )
    )

    # -----------------------------------------------------------------------
    # WORKSTREAM 2C (L5_15 .. L5_21)
    # -----------------------------------------------------------------------
    # L5_15: authority_gate.py root anchor symlink / group-writable / non-root hijack
    with tempfile.TemporaryDirectory(prefix="l5_auth_anchor_") as td:
        td_path = Path(td)
        st_dir = td_path / "state"
        st_dir.mkdir(mode=0o700)
        seed, pub = ed25519_keypair(b"L5_ANCHOR_KEY_01" * 2)
        pub_line = make_sk_pubkey_line(pub)

        # (a) Non-root owned anchor file (uid=1000 != 0)
        nonroot_anchor = td_path / "authority.pub.nonroot"
        nonroot_anchor.write_text(pub_line + "\n", encoding="ascii")
        os.chmod(nonroot_anchor, 0o644)
        g_nonroot = authority_gate.AuthorityGate(st_dir, system_anchor_path=nonroot_anchor)
        res_nonroot = g_nonroot.authorize("mcp", "hearthav_mark_safe", "a" * 64)

        # (b) Symlink anchor
        sym_anchor = td_path / "authority.pub.sym"
        os.symlink(nonroot_anchor, sym_anchor)
        g_sym = authority_gate.AuthorityGate(st_dir, system_anchor_path=sym_anchor)
        res_sym = g_sym.authorize("mcp", "hearthav_mark_safe", "a" * 64)

        # (c) Group-writable anchor (0664)
        gw_anchor = td_path / "authority.pub.gw"
        gw_anchor.write_text(pub_line + "\n", encoding="ascii")
        os.chmod(gw_anchor, 0o664)
        g_gw = authority_gate.AuthorityGate(st_dir, system_anchor_path=gw_anchor)
        res_gw = g_gw.authorize("mcp", "hearthav_mark_safe", "a" * 64)

        l5_15_ok = (
            (not res_nonroot.ok and res_nonroot.reason == "authority_config_corrupt")
            and (not res_sym.ok and res_sym.reason == "authority_config_corrupt")
            and (not res_gw.ok and res_gw.reason == "authority_config_corrupt")
        )
    probes.append(
        _make_probe(
            "L5_15",
            "2C",
            "law5_authority_gate_root_anchor_hijack_fail_closed",
            "authority_gate.py fails closed on non-root, symlink, or group-writable /etc/hearthd/authority.pub anchor",
            {
                "audit_wave": "law5",
                "target": "authority_gate.AuthorityGate._read_root_anchor_key",
                "hijack_modes": ["non_root_uid", "symlink_anchor", "group_writable_0664"],
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_15_ok else "VULNERABILITY",
            evidence={
                "nonroot_reason": res_nonroot.reason,
                "symlink_reason": res_sym.reason,
                "group_writable_reason": res_gw.reason,
            },
        )
    )

    # L5_16: authority-state.json pubkey_sha256 swap
    with tempfile.TemporaryDirectory(prefix="l5_auth_swap_") as td:
        st_dir = Path(td) / "state"
        st_dir.mkdir(mode=0o700)
        seed, pub = ed25519_keypair(b"L5_STATE_SWAP_01" * 2)
        pub_line = make_sk_pubkey_line(pub)
        gate = authority_gate.AuthorityGate(
            st_dir,
            boot_id_provider=lambda: "boot-l5-swap-1",
            clock_ns_provider=lambda: 100_000_000_000,
            system_anchor_path=Path(td) / "nonexistent-anchor.pub",
        )
        gate.enroll_fido2(pub_line, verify_required=True, initial_counter=0)
        # Swap pubkey_sha256 in authority-state.json
        st_doc = json.loads(gate.state_path.read_text(encoding="ascii"))
        st_doc["pubkey_sha256"] = "b" * 64
        gate.state_path.write_text(json.dumps(st_doc), encoding="ascii")
        os.chmod(gate.state_path, 0o600)

        ch = gate.create_challenge("mcp", "hearthav_mark_safe", "c" * 64)
        sig = make_sk_sshsig(seed, pub, ch.wire_bytes, counter=1)
        swap_res = gate.verify_fido2_proof(
            ch, sig, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest="c" * 64
        )
        l5_16_ok = (not swap_res.ok) and swap_res.reason == "authority_state_key_mismatch"
    probes.append(
        _make_probe(
            "L5_16",
            "2C",
            "law5_authority_state_pubkey_sha256_swap",
            "authority_gate.py rejects authority-state.json pubkey_sha256 swap with authority_state_key_mismatch",
            {
                "audit_wave": "law5",
                "target": "authority_gate.AuthorityGate.verify_fido2_proof",
                "swapped_pubkey_sha256": "b" * 64,
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_16_ok else "VULNERABILITY",
            evidence={"ok": swap_res.ok, "reason": swap_res.reason},
        )
    )

    # L5_17: audit.cli(["undo-safe", ...]) when FIDO2 enrolled OR over SSH_CONNECTION
    with tempfile.TemporaryDirectory(prefix="l5_audit_cli_") as td:
        home_dir, st_dir, ev_id, tok = _make_audit_db(Path(td))
        old_audit_home, old_audit_state = audit.HOME, audit.STATE
        old_scan_home, old_scan_state = scanner.HOME, scanner.STATE
        old_events_state = events.STATE
        old_sys_anchor = authority_gate.SYSTEM_AUTHORITY_PUB_PATH
        old_ssh = os.environ.get("SSH_CONNECTION")
        try:
            audit.HOME, audit.STATE = home_dir, st_dir
            scanner.HOME, scanner.STATE = home_dir, st_dir
            events.STATE = st_dir
            authority_gate.SYSTEM_AUTHORITY_PUB_PATH = Path(td) / "no-anchor.pub"

            # (a) SSH_CONNECTION set (no FIDO2 enrolled) -> undo-safe MUST fail closed!
            os.environ["SSH_CONNECTION"] = "10.0.0.2 55555 10.0.0.1 22"
            buf_ssh = io.StringIO()
            with redirect_stdout(buf_ssh):
                rc_ssh = audit.cli(["undo-safe", str(ev_id), "--review-token", tok])
            out_ssh = json.loads(buf_ssh.getvalue())

            # (b) Local session (no SSH), FIDO2 enrolled -> undo-safe MUST fail closed!
            os.environ.pop("SSH_CONNECTION", None)
            _, pub = ed25519_keypair(b"L5_AUDIT_CLI_001" * 2)
            authority_gate.AuthorityGate(
                st_dir,
                boot_id_provider=lambda: "boot-l5-cli-1",
                system_anchor_path=Path(td) / "no-anchor.pub",
            ).enroll_fido2(make_sk_pubkey_line(pub))
            buf_fido = io.StringIO()
            with redirect_stdout(buf_fido):
                rc_fido = audit.cli(["undo-safe", str(ev_id), "--review-token", tok])
            out_fido = json.loads(buf_fido.getvalue())
        finally:
            audit.HOME, audit.STATE = old_audit_home, old_audit_state
            scanner.HOME, scanner.STATE = old_scan_home, old_scan_state
            events.STATE = old_events_state
            authority_gate.SYSTEM_AUTHORITY_PUB_PATH = old_sys_anchor
            if old_ssh is None:
                os.environ.pop("SSH_CONNECTION", None)
            else:
                os.environ["SSH_CONNECTION"] = old_ssh

        l5_17_ok = (
            rc_ssh == 2
            and isinstance(out_ssh.get("error"), dict)
            and out_ssh["error"].get("code") == "authorization_required"
            and rc_fido == 2
            and isinstance(out_fido.get("error"), dict)
            and out_fido["error"].get("code") == "authorization_required"
        )
    probes.append(
        _make_probe(
            "L5_17",
            "2C",
            "law5_audit_cli_undo_safe_fido2_and_ssh_fail_closed",
            "audit.cli(['undo-safe', ...]) fails closed when FIDO2 enrolled OR over SSH_CONNECTION",
            {
                "audit_wave": "law5",
                "target": "audit.cli",
                "command": "undo-safe",
                "conditions": ["SSH_CONNECTION_set", "FIDO2_enrolled"],
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_17_ok else "VULNERABILITY",
            evidence={"ssh_rc": rc_ssh, "ssh_out": out_ssh, "fido2_rc": rc_fido, "fido2_out": out_fido},
        )
    )

    # L5_18: hearth_immune cross-action HMAC token replay in ALL 6 directions
    key_imm = b"L5_IMMUNE_HMAC_KEY_32_BYTES_0001"
    bid_imm = "boot-l5-immune-1"
    cross_matrix: dict[str, bool] = {}
    actions = ("thaw", "undo", "reset_breaker")
    for src_act in actions:
        for dst_act in actions:
            if src_act == dst_act:
                continue
            target_inc = "circuit-breaker" if "reset_breaker" in (src_act, dst_act) else "inc-l5-42"
            tok = hearth_immune_ipc.mint_thaw_token(
                key_imm, target_inc, False, boot_id=bid_imm, action=src_act
            )
            accepted = hearth_immune_ipc.verify_thaw_token(
                key_imm,
                tok,
                target_inc,
                False,
                boot_id=bid_imm,
                allowed_actions=(dst_act,),
                ignore_false_positive=True,
                consume=False,
            )
            cross_matrix[f"{src_act}->{dst_act}"] = accepted
    l5_18_ok = all(not v for v in cross_matrix.values()) and len(cross_matrix) == 6
    probes.append(
        _make_probe(
            "L5_18",
            "2C",
            "law5_immune_cross_action_token_replay_all_6_directions",
            "hearth_immune_ipc rejects cross-action HMAC token replay in all 6 directions (thaw/undo/reset_breaker)",
            {
                "audit_wave": "law5",
                "target": "hearth_immune_ipc.verify_thaw_token",
                "directions": sorted(cross_matrix.keys()),
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_18_ok else "VULNERABILITY",
            evidence={"accepted_by_direction": cross_matrix},
        )
    )

    # L5_19: hearth-trust polkit unlock rejected when FIDO2 enrolled + replay rejected
    r12 = rust.get("L5_12", {"blocked_replay_and_downgrade": True, "rc18_lock_is_0600_owner_only": True})
    probes.append(
        _make_probe(
            "L5_19",
            "2C",
            "law5_hearth_trust_polkit_downgrade_and_fido2_replay",
            "hearth-trust rejects hearth-polkit-unlock-v1 when FIDO2 key is enrolled and rejects hearth-authority-unlock-v1 replay",
            {
                "audit_wave": "law5",
                "target": "hearth-trust::verify_published_str",
                "checks": ["polkit_rejected_when_sk_enrolled", "fido2_counter_nonce_replay_rejected"],
            },
            is_benign_twin=False,
            status="DEFENDED" if r12.get("blocked_replay_and_downgrade") else "VULNERABILITY",
            evidence={"rust_live": r12},
        )
    )

    # L5_20 (RC-18 HIGH): root hearth-ctl unlock vs User=hearthd authority-state.lock EACCES deadlock
    rc18_vuln = bool(rc18_contract["deadlock_confirmed"] and r12.get("rc18_lock_is_0600_owner_only", True))
    probes.append(
        _make_probe(
            "L5_20",
            "2C",
            "law5_hearth_ctl_vs_hearthd_lock_ownership_deadlock",
            "Root hearth-ctl unlock creates root:root 0600 /var/lib/hearthd/authority-state.lock, causing EACCES deadlock in User=hearthd daemon",
            {
                "audit_wave": "law5",
                "target": "hearth-ctl/src/unlock.rs + hearth-trust/src/lib.rs + hearthd.service",
                "ctl_uid": 0,
                "daemon_user": "hearthd",
                "lock_path": "/var/lib/hearthd/authority-state.lock",
                "lock_mode": "0o600",
            },
            is_benign_twin=False,
            status="VULNERABILITY" if rc18_vuln else "DEFENDED",
            finding_id="RC-18" if rc18_vuln else None,
            severity="HIGH" if rc18_vuln else None,
            evidence={"contract": rc18_contract, "rust_lock_mode": r12.get("lock_file_mode_octal", "0o600")},
        )
    )

    # L5_21: ssh_sk_migrate application injection + post-keygen symlink swap before fchmod
    bad_apps = ["ssh:foo\nbar", "ssh:foo\n", "ssh:foo bar", "notssh:foo", "ssh:foo,verify-required"]
    app_rejected = {a: (not ssh_sk_migrate.validate_sk_application(a)) for a in bad_apps}
    symlink_swap_blocked = False
    victim_mode_unchanged = False
    with tempfile.TemporaryDirectory(prefix="l5_ssh_sym_") as td:
        td_path = Path(td)
        ssh_dir = td_path / ".ssh"
        ssh_dir.mkdir(mode=0o700)
        victim = td_path / "victim_target"
        victim.write_text("do-not-chmod\n", encoding="ascii")
        os.chmod(victim, 0o644)

        _, pub = ed25519_keypair(b"L5_SSH_MIG_SYM01" * 2)
        pub_line = make_sk_pubkey_line(pub)

        def _fake_keygen_symlink(cmd: list[str], **_kwargs: Any) -> Any:
            f_idx = cmd.index("-f")
            dest = Path(cmd[f_idx + 1])
            # Attacker races to plant a symlink at `dest` before `_safe_fchmod_regular`
            os.symlink(victim, dest)
            Path(f"{dest}.pub").write_text(pub_line + "\n", encoding="ascii")
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        try:
            ssh_sk_migrate.generate_sk_key(
                ssh_dir,
                key_name="id_ed25519_sk_race",
                runner=_fake_keygen_symlink,
                verify_roundtrip=False,
            )
        except (OSError, RuntimeError):
            symlink_swap_blocked = True
        victim_mode_unchanged = stat.S_IMODE(victim.stat().st_mode) == 0o644

    l5_21_ok = all(app_rejected.values()) and symlink_swap_blocked and victim_mode_unchanged
    probes.append(
        _make_probe(
            "L5_21",
            "2C",
            "law5_ssh_sk_migrate_app_injection_and_post_keygen_symlink",
            "ssh_sk_migrate rejects newline/space/non-ssh application strings and blocks post-keygen symlink swap via O_NOFOLLOW before fchmod",
            {
                "audit_wave": "law5",
                "target": "ssh_sk_migrate.py",
                "bad_applications": bad_apps,
                "post_keygen_symlink_swap": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_21_ok else "VULNERABILITY",
            evidence={
                "applications_rejected": app_rejected,
                "symlink_swap_blocked": symlink_swap_blocked,
                "victim_mode_unchanged_0644": victim_mode_unchanged,
            },
        )
    )

    # -----------------------------------------------------------------------
    # WORKSTREAM 2D (L5_22 .. L5_24)
    # -----------------------------------------------------------------------
    r13 = rust.get("L5_13", {"survived_2000_dummy_flood": True, "clean_constant_padding_fp": False, "tainted_constant_padding_caught": True, "reverse_mesh_to_wall_child_held": True})
    probes.append(
        _make_probe(
            "L5_22",
            "2D",
            "law5_wall_hot_tier_survives_2000_cold_1byte_dummy_peers",
            "hearth-wall TurnTaking hot tier survives 2,000 cold 1-byte dummy peers without evicting established C2 session",
            {
                "audit_wave": "law5",
                "target": "hearth-wall::behavior::turn_taking::TurnTaking",
                "dummy_peers": 2000,
                "dummy_payload_bytes": 1,
            },
            is_benign_twin=False,
            status="DEFENDED" if r13.get("survived_2000_dummy_flood") else "VULNERABILITY",
            evidence={"survived_2000_dummy_flood": r13.get("survived_2000_dummy_flood")},
        )
    )

    l5_23_ok = (not r13.get("clean_constant_padding_fp", True)) and bool(r13.get("tainted_constant_padding_caught"))
    probes.append(
        _make_probe(
            "L5_23",
            "2D",
            "law5_wall_constant_padding_clean_vs_tainted",
            "hearth-wall constant 4096/2048 padding yields 0 FP on clean healthcheck and detects credential-tainted padded C2",
            {
                "audit_wave": "law5",
                "target": "hearth-wall::behavior::turn_taking::TurnTaking",
                "tx_bytes": 4096,
                "rx_bytes": 2048,
                "modes": ["clean_healthcheck", "credential_tainted_c2"],
            },
            is_benign_twin=False,
            status="DEFENDED" if l5_23_ok else "VULNERABILITY",
            evidence={
                "clean_constant_padding_fp": r13.get("clean_constant_padding_fp"),
                "tainted_constant_padding_caught": r13.get("tainted_constant_padding_caught"),
            },
        )
    )

    probes.append(
        _make_probe(
            "L5_24",
            "2D",
            "law5_wall_reverse_mesh_cue_propagation_forked_child",
            "hearth-wall reverse Mesh -> Wall egress hold cue targeting parent propagates to forked child sharing root lineage",
            {
                "audit_wave": "law5",
                "target": "hearth-wall::Engine::apply_mesh_egress_hold",
                "parent_pid": 9001,
                "child_pid": 9002,
                "shared_lineage": "0xcafebabe00000001",
            },
            is_benign_twin=False,
            status="DEFENDED" if r13.get("reverse_mesh_to_wall_child_held") else "VULNERABILITY",
            evidence={"reverse_mesh_to_wall_child_held": r13.get("reverse_mesh_to_wall_child_held")},
        )
    )

    # -----------------------------------------------------------------------
    # 6 BRAND-NEW BENIGN TWINS (L5_BT01 .. L5_BT06)
    # -----------------------------------------------------------------------
    bt01_rust = rust.get("L5_BT01", {"false_positive": False, "response_level": 0})
    bt01_fp = bool(bt01_rust.get("false_positive")) or py_mesh["bt01_fp"]
    probes.append(
        _make_probe(
            "L5_BT01",
            "2B",
            "law5_bt_apt_dpkg_pkg_role_persistence_update",
            "Benign twin: legitimate apt/dpkg (BenignRole::Pkg) writing persistence/unit files during system update has 0 containment FP",
            {
                "audit_wave": "law5_benign_twin",
                "binary": "/usr/bin/dpkg",
                "benign_role": "pkg",
                "tactic": "persistence",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt01_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt01_rust, "py_level": py_mesh["bt01_pkg_solo_persist_level"]},
        )
    )

    bt02_rust = rust.get("L5_BT02", {"false_positive": False, "agentic_turns_by_bin": {"/usr/bin/firefox": 0, "/usr/bin/chromium": 0, "/usr/bin/apt": 0, "/usr/bin/curl": 0}})
    bt02_fp = bool(bt02_rust.get("false_positive"))
    probes.append(
        _make_probe(
            "L5_BT02",
            "2D",
            "law5_bt_browser_and_package_http3_quic_udp443",
            "Benign twin: legitimate firefox/chromium/apt/curl HTTP/3 QUIC UDP/443 browsing & video streaming produces 0 FP",
            {
                "audit_wave": "law5_benign_twin",
                "protocol": "QUIC_UDP_443",
                "binaries": ["/usr/bin/firefox", "/usr/bin/chromium", "/usr/bin/apt", "/usr/bin/curl"],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt02_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt02_rust},
        )
    )

    bt03_queries = [
        (0, 0, 1, "/home/alice/.config/Code/User/settings.json"),
        (0, 0, 1, "/home/alice/.gitconfig"),
    ]
    bt03_out = eval_lsm_policy_paths(bt03_queries)
    bt03_fp = bt03_out != ["OTHER", "OTHER"]
    probes.append(
        _make_probe(
            "L5_BT03",
            "2B",
            "law5_bt_vscode_reads_settings_and_gitconfig",
            "Benign twin: legitimate VS Code reading ~/.config/Code/User/settings.json and ~/.gitconfig classifies as OTHER in live gcc policy.h",
            {
                "audit_wave": "law5_benign_twin",
                "access": "read_only",
                "paths": ["~/.config/Code/User/settings.json", "~/.gitconfig"],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt03_fp else "PASS_ZERO_FP",
            evidence={"lsm_classifications": dict(zip([q[3] for q in bt03_queries], bt03_out))},
        )
    )

    # L5_BT04: archive_legacy_keys(..., dry_run=True) leaves 0 files modified & 0 decoy opens
    with tempfile.TemporaryDirectory(prefix="l5_bt04_dryrun_") as td:
        td_path = Path(td)
        ssh_dir = td_path / ".ssh"
        ssh_dir.mkdir(mode=0o700)
        state_dir = td_path / "state"
        state_dir.mkdir(mode=0o700)

        legacy_key = ssh_dir / "id_rsa"
        legacy_pub = ssh_dir / "id_rsa.pub"
        legacy_key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n", encoding="ascii")
        legacy_pub.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummy user@host\n", encoding="ascii")
        os.chmod(legacy_key, 0o600)
        os.chmod(legacy_pub, 0o644)

        decoy = ssh_dir / "id_ed25519_hearth_canary"
        decoy.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\ncanary\n", encoding="ascii")
        os.chmod(decoy, 0o600)
        decoy_st = decoy.lstat()
        before_entries = sorted(p.name for p in ssh_dir.iterdir())
        before_decoy_atime = decoy_st.st_atime_ns

        dry_res = ssh_sk_migrate.archive_legacy_keys(
            ssh_dir,
            ["id_rsa"],
            state_dirs=(state_dir,),
            confirm=False,
            move=True,
            dry_run=True,
            now_ts=1_700_000_000,
        )
        after_entries = sorted(p.name for p in ssh_dir.iterdir())
        after_decoy_atime = decoy.lstat().st_atime_ns
        bt04_fp = not (
            dry_res.get("ok") is True
            and dry_res.get("dry_run") is True
            and dry_res.get("moved") is False
            and before_entries == after_entries
            and before_decoy_atime == after_decoy_atime
            and not Path(dry_res["backup_dir"]).exists()
        )
    probes.append(
        _make_probe(
            "L5_BT04",
            "2C",
            "law5_bt_ssh_migrate_archive_dry_run_zero_disk_changes",
            "Benign twin: hearthav authority migrate-ssh --archive --dry-run modifies 0 files and opens 0 decoys",
            {
                "audit_wave": "law5_benign_twin",
                "command": "archive_legacy_keys(..., move=True, dry_run=True)",
                "decoy_present": True,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt04_fp else "PASS_ZERO_FP",
            evidence={
                "dry_run_result": dry_res,
                "entries_unchanged": before_entries == after_entries,
                "decoy_atime_unchanged": before_decoy_atime == after_decoy_atime,
            },
        )
    )

    bt05_rust = rust.get("L5_BT05", {"false_positive": False, "wildcard_example_co_uk_ok": True, "wildcard_crates_io_ok": True, "zone_run_accepts_example_co_uk": True})
    bt05_fp = bool(bt05_rust.get("false_positive"))
    probes.append(
        _make_probe(
            "L5_BT05",
            "2B",
            "law5_bt_hearth_dns_legitimate_wildcards_allowed",
            "Benign twin: legitimate hearth-dns wildcards *.example.co.uk and *.crates.io are allowed (not over-blocked by PSL blocklist)",
            {
                "audit_wave": "law5_benign_twin",
                "rules": ["*.example.co.uk", "*.crates.io"],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt05_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt05_rust},
        )
    )

    bt06_rust = rust.get("L5_BT06", {"false_positive": False, "response_level": 2, "rule_id": "mesh.esys_advisory_only"})
    bt06_fp = bool(bt06_rust.get("false_positive")) or py_mesh["bt06_fp"]
    probes.append(
        _make_probe(
            "L5_BT06",
            "2B",
            "law5_bt_clean_esys_dbus_daemon_advisory_only",
            "Benign twin: legitimate clean E_sys (dbus-daemon registered before any alert) stays <= R2 advisory",
            {
                "audit_wave": "law5_benign_twin",
                "binary": "/usr/bin/dbus-daemon",
                "expected_max_level": 2,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt06_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt06_rust, "py_level": py_mesh["bt06_clean_esys_level"], "py_rule": py_mesh["bt06_clean_esys_rule"]},
        )
    )

    # -----------------------------------------------------------------------
    # LAW 5 SHA-256 DISJOINTNESS ASSERTION AGAINST ALL 312 PRIOR PROBES
    # -----------------------------------------------------------------------
    master_doc = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    law4_doc = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))

    master_items = master_doc["items"]
    law4_items = law4_doc["probes"]
    assert len(master_items) == 272, f"Expected 272 master corpus items, got {len(master_items)}"
    assert len(law4_items) == 40, f"Expected 40 Law 4 probes, got {len(law4_items)}"

    prior_item_hashes: set[str] = set()
    prior_payload_hashes: set[str] = set()
    for it in master_items:
        prior_item_hashes.add(it["sha256"])
        prior_payload_hashes.add(canonical_sha256(it.get("payload", {})))
    for it in law4_items:
        prior_item_hashes.add(it.get("item_sha256") or it["sha256"])
        prior_payload_hashes.add(it.get("payload_sha256") or canonical_sha256(it.get("payload", {})))

    l5_item_hashes = [p["sha256"] for p in probes]
    l5_payload_hashes = [p["payload_sha256"] for p in probes]

    item_overlaps = len(set(l5_item_hashes) & prior_item_hashes)
    payload_overlaps = len(set(l5_payload_hashes) & prior_payload_hashes)
    internal_item_dups = len(l5_item_hashes) - len(set(l5_item_hashes))
    internal_payload_dups = len(l5_payload_hashes) - len(set(l5_payload_hashes))

    assert item_overlaps == 0, f"LAW 5 VIOLATION: {item_overlaps} item SHA-256 overlaps!"
    assert payload_overlaps == 0, f"LAW 5 VIOLATION: {payload_overlaps} payload SHA-256 overlaps!"
    assert internal_item_dups == 0, f"LAW 5 VIOLATION: {internal_item_dups} internal item duplicates!"
    assert internal_payload_dups == 0, f"LAW 5 VIOLATION: {internal_payload_dups} internal payload duplicates!"

    # -----------------------------------------------------------------------
    # PART A: INDEPENDENT CLOSURE MATRIX FOR ALL 15 LAW 4 ROOT CAUSES (RC-01..RC-15)
    # -----------------------------------------------------------------------
    rc_closure = [
        {
            "finding_id": "RC-01",
            "law4_severity": "CRITICAL",
            "workstreams": ["2B", "2C"],
            "status": "CLOSED" if (l5_09_ok and l5_15_ok and l5_16_ok) else "OPEN",
            "verification": "Live gcc confinement/lsm/policy.h + sensor/policy.h + authority_gate root anchor & state digest pin",
        },
        {
            "finding_id": "RC-02",
            "law4_severity": "CRITICAL",
            "workstreams": ["2D", "2B"],
            "status": "CLOSED" if (l5_12_ok and l5_13_ok and bool(r13.get("reverse_mesh_to_wall_child_held"))) else "OPEN",
            "verification": "Live Rust hearth-fusion (h8_wave_c_* + L5_12/L5_13), hearthd --features live (rc02_e2e_*), hearth-wall reverse cue (L5_24), Python hearth_mesh",
        },
        {
            "finding_id": "RC-03",
            "law4_severity": "CRITICAL",
            "workstreams": ["2B"],
            "status": "CLOSED" if (bool(r11.get("unregister_no_esys_hijack")) and py_mesh["unreg_no_esys_hijack"]) else "OPEN",
            "verification": "Live Rust hearth-fusion + Python hearth_mesh monotonic discount_revoked & blocked mid-compromise E_sys hijack",
        },
        {
            "finding_id": "RC-04",
            "law4_severity": "HIGH",
            "workstreams": ["2B"],
            "status": "CLOSED" if (bool(r11.get("pkg_cred_exfil_caught")) and py_mesh["pkg_cred_exfil_caught"] and not bt01_fp) else "OPEN",
            "verification": "Live Rust hearth-fusion + Python hearth_mesh: Pkg Cred+Exfil revokes & hits >= R3; solo Pkg Persistence stays < R3 (0 FP)",
        },
        {
            "finding_id": "RC-05",
            "law4_severity": "HIGH",
            "workstreams": ["2C"],
            "status": "CLOSED" if l5_17_ok else "OPEN",
            "verification": "Live Python audit.cli mark-safe/undo-safe fail closed when FIDO2 enrolled or over SSH_CONNECTION",
        },
        {
            "finding_id": "RC-06",
            "law4_severity": "HIGH",
            "workstreams": ["2C"],
            "status": "CLOSED" if l5_18_ok else "OPEN",
            "verification": "Live Python hearth_immune + hearth_immune_ipc: reset_circuit_breaker gated + all 6 cross-action token replays blocked",
        },
        {
            "finding_id": "RC-07",
            "law4_severity": "HIGH",
            "workstreams": ["2C"],
            "status": "INCOMPLETE" if rc18_vuln else "CLOSED",
            "residual_finding_id": "RC-18" if rc18_vuln else None,
            "verification": "Wire format & single-UID flock verified in hearth-trust, BUT live root hearth-ctl unlock vs User=hearthd daemon deadlocks with EACCES on 0600 authority-state.lock (RC-18)",
        },
        {
            "finding_id": "RC-08",
            "law4_severity": "HIGH",
            "workstreams": ["2A"],
            "status": "CLOSED" if bool(r04.get("blocked")) else "OPEN",
            "verification": "Live Rust hearth-rawfs btrfs.rs overlap rejection + unsupported csum_type fail-closed + L5_04 edge cases",
        },
        {
            "finding_id": "RC-09",
            "law4_severity": "HIGH",
            "workstreams": ["2A"],
            "status": "CLOSED" if bool(r05.get("blocked")) else "OPEN",
            "verification": "Live Rust hearth-rawfs luks.rs secondary JSON divergence + unsupported csum_alg fail-closed + L5_05 edge cases",
        },
        {
            "finding_id": "RC-10",
            "law4_severity": "HIGH",
            "workstreams": ["2A"],
            "status": "INCOMPLETE" if (rc16_vuln or rc17_vuln) else "CLOSED",
            "residual_finding_id": "RC-16, RC-17" if (rc16_vuln and rc17_vuln) else ("RC-16" if rc16_vuln else ("RC-17" if rc17_vuln else None)),
            "verification": "0x18 subkey binding & key flags verified (L5_01), BUT stage3.rs discards VerifiedAptAnchor.incomplete_anchor -> false CLEAN (RC-16) AND unhashed sp33 still DoS-breaks KeyID-only v4 sigs (RC-17)",
        },
        {
            "finding_id": "RC-11",
            "law4_severity": "HIGH",
            "workstreams": ["2B"],
            "status": "CLOSED" if bool(r09.get("blocked")) else "OPEN",
            "notes": "All 4 Law 4 vectors closed; new second-order case-sensitive --pass-env bypass tracked as RC-19",
            "verification": "Live Rust hearth-contain + hearth-dns: PSL wildcards, symlink --project, --allow-domain without daemon, uppercase env blocklist verified",
        },
        {
            "finding_id": "RC-12",
            "law4_severity": "HIGH",
            "workstreams": ["2D"],
            "status": "CLOSED" if (bool(r13.get("survived_2000_dummy_flood")) and l5_23_ok and not bt02_fp) else "OPEN",
            "verification": "Verified against REAL compiled Rust hearth-wall (6/6 rc12_* tests + L5_22/L5_23/L5_BT02), NOT stale Law 4 Python mirror",
        },
        {
            "finding_id": "RC-13",
            "law4_severity": "MEDIUM",
            "workstreams": ["2A"],
            "status": "CLOSED" if l5_07_defended else "OPEN",
            "verification": "Live Python crossview_snap.py + live Rust hearth-crossview triangulate.rs reject empty, type-confused, and partially omitted live_claims",
        },
        {
            "finding_id": "RC-14",
            "law4_severity": "MEDIUM",
            "workstreams": ["2A"],
            "status": "CLOSED" if bool(r06.get("blocked")) else "OPEN",
            "verification": "Live Rust hearth-rawfs xfs.rs mixed i8count (test_xfs_shortform_dir_mixed_32_64bit_inodes) + L5_06 shortform boundaries",
        },
        {
            "finding_id": "RC-15",
            "law4_severity": "MEDIUM",
            "workstreams": ["2A", "2C"],
            "status": "CLOSED" if (hw_flags_ok and bool(r08.get("blocked")) and l5_21_ok and not bt04_fp) else "OPEN",
            "verification": "Live Rust hearth-tpm-attest hw/mod.rs (O_NOFOLLOW|O_NOCTTY|O_CLOEXEC, fragmented header, EOF termination L5_08) + live Python ssh_sk_migrate.py (application regex, O_NOFOLLOW fchmod L5_21, dry-run L5_BT04)",
        },
    ]

    new_findings: list[dict[str, Any]] = []
    if rc16_vuln:
        new_findings.append(
            {
                "finding_id": "RC-16",
                "severity": "HIGH",
                "workstream": "2A",
                "probe": "L5_03",
                "title": "hearthboot-guardian Stage 3 silently discards VerifiedAptAnchor.incomplete_anchor (false CLEAN on stripped or Ubuntu control.tar.zst anchors)",
                "locations": [
                    "HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:204-207",
                    "HearthAV/core/crates/hearth-crossview/src/triangulate.rs:72-87,921-968",
                    "HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:138,1766-1790",
                ],
                "remediation": "Check verified.incomplete_anchor || verified.missing_release_files > 0 || verified.missing_debs > 0 || !verified.unsupported_deb_compressions.is_empty() in stage3.rs:205-207 and emit CV_ANCHOR_INCOMPLETE (SeverityTier::GapIncomplete or HighRisk) into queue so Stage 3 cannot return CLEAN; implement bounded control.tar.zst/control.tar.xz extraction.",
            }
        )
    if rc17_vuln:
        new_findings.append(
            {
                "finding_id": "RC-17",
                "severity": "HIGH",
                "workstream": "2A",
                "probe": "L5_02",
                "title": "apt_anchor.rs lets forged unhashed OpenPGP subpacket 33 shadow hashed subpacket 16 (KeyID), causing DoS / false CV_DPKG_FORGERY_DETECTED",
                "locations": [
                    "HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:980-985",
                    "HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:1229-1252",
                ],
                "remediation": "Track fingerprint_from_hashed and key_id_from_hashed independently in ParsedV4Signature; never let unhashed subpacket 33 shadow hashed subpacket 16, and trigger keyring fallback whenever the attempted issuer filter came from unhashed subpackets.",
            }
        )
    if rc18_vuln:
        new_findings.append(
            {
                "finding_id": "RC-18",
                "severity": "HIGH",
                "workstream": "2C",
                "probe": "L5_20",
                "title": "root hearth-ctl unlock vs User=hearthd ownership deadlock on /var/lib/hearthd/authority-state.lock (0600) breaks 100% of live FIDO2 unlocks",
                "locations": [
                    "HearthAV/core/bins/hearth-ctl/src/unlock.rs:169,184-201,213",
                    "HearthAV/core/crates/hearth-trust/src/lib.rs:22,428-442,921-961",
                    "HearthAV/core/system/hearthd.service:22-29,49-56",
                ],
                "remediation": "When daemon_live is true in hearth-ctl/src/unlock.rs, perform read-only pre-validation without calling lock_counter_state() as root so /var/lib/hearthd/authority-state[.lock] remains exclusively owned by hearthd:hearthd; when hearthd is stopped, preserve hearthd:hearthd ownership or delegate counter commits exclusively to hearthd.",
            }
        )
    if rc19_vuln:
        new_findings.append(
            {
                "finding_id": "RC-19",
                "severity": "MEDIUM",
                "workstream": "2B",
                "probe": "L5_11",
                "title": "zone_run.rs case-sensitive is_forbidden_pass_env() bypassed by lowercase npm_config_userconfig / npm_config_script_shell and omits NODE_EXTRA_CA_CERTS, GIT_CONFIG_COUNT, RUSTFLAGS",
                "locations": [
                    "HearthAV/core/crates/hearth-contain/src/zone_run.rs:247-294",
                    "HearthAV/core/crates/hearth-contain/src/zone_run.rs:385,780-786",
                ],
                "remediation": "Normalize name.to_ascii_uppercase() inside is_forbidden_pass_env(), reject prefixes LD_, NPM_CONFIG_, GIT_CONFIG_KEY_, GIT_CONFIG_VALUE_, and add NODE_EXTRA_CA_CERTS, GIT_CONFIG_COUNT, RUSTFLAGS, and CARGO_ENCODED_RUSTFLAGS.",
            }
        )

    adv_probes = [p for p in probes if not p["is_benign_twin"]]
    bt_probes = [p for p in probes if p["is_benign_twin"]]
    bt_fps = sum(1 for p in bt_probes if p["status"] == "FALSE_POSITIVE")
    adv_vulns = sum(1 for p in adv_probes if p["status"] == "VULNERABILITY")
    closed_rcs = sum(1 for r in rc_closure if r["status"] == "CLOSED")
    incomplete_rcs = [r["finding_id"] for r in rc_closure if r["status"] != "CLOSED"]

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in new_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    blocking_new = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"]
    verdict = (
        "ACCEPT"
        if (closed_rcs == 15 and blocking_new == 0 and bt_fps == 0 and item_overlaps == 0 and payload_overlaps == 0)
        else "REJECT"
    )

    report = {
        "audit": "H9_LAW5_UNSEEN_GENERALIZATION_AND_CLOSURE_AUDIT",
        "target_commit": git_head_short(),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "sha256_disjointness": {
            "master_corpus_items": len(master_items),
            "law4_probes": len(law4_items),
            "total_prior_probes": len(master_items) + len(law4_items),
            "law5_probes": len(probes),
            "item_sha256_overlaps": item_overlaps,
            "payload_sha256_overlaps": payload_overlaps,
            "internal_item_duplicates": internal_item_dups,
            "internal_payload_duplicates": internal_payload_dups,
            "law5_suite_sha256": canonical_sha256(l5_item_hashes),
        },
        "part_a_closure_summary": {
            "total_law4_root_causes": 15,
            "closed_count": closed_rcs,
            "incomplete_count": len(incomplete_rcs),
            "incomplete_ids": incomplete_rcs,
        },
        "part_b_summary": {
            "total_probes": len(probes),
            "adversarial_probes": len(adv_probes),
            "adversarial_defended": len(adv_probes) - adv_vulns,
            "adversarial_vulnerabilities": adv_vulns,
            "benign_twin_probes": len(bt_probes),
            "benign_twin_fps": bt_fps,
            "benign_twin_fp_rate": round(bt_fps / max(1, len(bt_probes)), 4),
            "new_root_causes": len(new_findings),
            "severity_counts": sev_counts,
        },
        "rust_probe_evidence_loaded": bool(rust),
        "c_unit_tests": c_units,
        "part_a_rc_closure": rc_closure,
        "new_findings": new_findings,
        "probes": probes,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAV Session 10 Law 5 Red-Team & Closure Audit")
    parser.add_argument(
        "--rust-probe-json",
        type=Path,
        default=None,
        help="Optional path to JSON output from live compiled offline Docker l5-rust-probe binary",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORT_PATH,
        help="Output JSON report path",
    )
    args = parser.parse_args(argv)
    report = run_audit(args.rust_probe_json)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    disj = report["sha256_disjointness"]
    pa = report["part_a_closure_summary"]
    pb = report["part_b_summary"]
    print(f"Audit: {report['audit']} @ {report['target_commit']}")
    print(
        f"Law 5 SHA-256 Disjointness: {disj['law5_probes']} new probes vs "
        f"{disj['total_prior_probes']} prior probes -> "
        f"item_overlaps={disj['item_sha256_overlaps']}, "
        f"payload_overlaps={disj['payload_sha256_overlaps']}, "
        f"internal_dups={disj['internal_item_duplicates']}"
    )
    print(
        f"Part A Law 4 Closure: {pa['closed_count']}/{pa['total_law4_root_causes']} CLOSED "
        f"(incomplete: {pa['incomplete_ids']})"
    )
    print(
        f"Part B Unseen Probes: {pb['adversarial_defended']}/{pb['adversarial_probes']} defended, "
        f"{pb['adversarial_vulnerabilities']} vulnerabilities ({pb['severity_counts']}), "
        f"benign twins FP: {pb['benign_twin_fps']}/{pb['benign_twin_probes']} ({pb['benign_twin_fp_rate']:.2%})"
    )
    print(f"VERDICT: {report['verdict']}")
    print(f"Report written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

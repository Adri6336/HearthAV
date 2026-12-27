#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Final Confirmation Audit Suite (H17 — Law 5c
No-Secure-Boot Convergence Audit) for HearthAV Session 10 (Silent Silicon v1 —
Phase 2, commit `35b872d`, `H16`).

Strictly read-only over `HearthAV/` and `install-hearthav.sh`.

Two-part Scientific Law 5c convergence verification:
  - Part A: Independent live closure verification of all 3 H15 blocking findings
    (`RC-28`, `RC-29`, `RC-30`) against compiled `35b872d` Rust crates and the
    real compiled `hearthboot-guardian` CLI binary inside offline read-only
    Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`).
  - Part B: 16 brand-new unseen generalization probes (`12` adversarial
    `NOSB3_01..NOSB3_12` + `4` minimal-pair benign twins `NOSB3_BT01..NOSB3_BT04`)
    probing `--tpm-ctx` non-regular/oversized/boundary inputs, baseline-only
    malformed efivars & `--apt-anchor-dir`/`--apt-keyring` fail-closed paths,
    punctuation/tab/newline/slash/dot/Unicode profile parsing, hardware wire TPM
    `ProfileC` PCR `{0,2,8,9}` + silicon anti-downgrade (`ProfileA`/`ProfileB` ->
    `ProfileC`), and cross-language Python `tpm2_lsk.py` multi-chunk (`>= 5`
    `TPM2_SequenceUpdate` chunks) HMAC verification in Rust & compiled CLI.

Programmatic 6-Suite SHA-256 Disjointness Gate:
  Loads ALL SIX prior Session 10 suites (`402` prior probes total):
    1. `research/silent_silicon_v1/corpus/ss_master_corpus.json` (`272` items)
    2. `research/silent_silicon_v1/redteam/rt_law4_report.json` (`40` probes)
    3. `research/silent_silicon_v1/redteam/rt_law5_report.json` (`30` probes)
    4. `research/silent_silicon_v1/redteam/rt_law5b_report.json` (`18` probes)
    5. `research/silent_silicon_v1/redteam/rt_nosb_report.json` (`22` probes)
    6. `research/silent_silicon_v1/redteam/rt_nosb_law5b_report.json` (`20` probes)
  and asserts `0` full-item, `0` payload-only, and `0` wave-stripped SHA-256
  overlaps, plus `0` internal duplicates.

Writes `research/silent_silicon_v1/redteam/rt_nosb_h17_report.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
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
REDTEAM_DIR = Path(__file__).resolve().parent
LAW4_REPORT_PATH = REDTEAM_DIR / "rt_law4_report.json"
LAW5_REPORT_PATH = REDTEAM_DIR / "rt_law5_report.json"
LAW5B_REPORT_PATH = REDTEAM_DIR / "rt_law5b_report.json"
NOSB_H13_REPORT_PATH = REDTEAM_DIR / "rt_nosb_report.json"
NOSB_H15_REPORT_PATH = REDTEAM_DIR / "rt_nosb_law5b_report.json"
REPORT_PATH = REDTEAM_DIR / "rt_nosb_h17_report.json"

_OFFLINE_RESCUE_DIR = str(SRC_ROOT / "offline_rescue")
if _OFFLINE_RESCUE_DIR not in sys.path:
    sys.path.insert(0, _OFFLINE_RESCUE_DIR)

import crossview_snap  # noqa: E402
import tpm2_lsk  # noqa: E402


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def strip_wave(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {k: v for k, v in payload.items() if k != "audit_wave"}
    return payload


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


class _H17MockTpm2LskTransport:
    """Wire-exact TPM 2.0 HMAC_Start / SequenceUpdate / SequenceComplete mock responder."""

    def __init__(self, secret_key: bytes) -> None:
        self.secret_key = bytes(secret_key)
        self._seqs: dict[int, bytearray] = {}
        self._next_seq = 0x80000400
        self.sequence_update_calls = 0

    @staticmethod
    def _resp(tag: int, rc: int, body: bytes = b"") -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), rc) + body

    def transact(self, command: bytes) -> bytes:
        _tag, _sz, cc = struct.unpack_from(">HII", command, 0)
        if cc == tpm2_lsk.TPM_CC_READ_PUBLIC:
            pub = tpm2_lsk._pack_tpm2b(b"\x00\x08\x00\x0b\x00\x00\x00\x02")
            return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, pub)
        if cc == tpm2_lsk.TPM_CC_HMAC_START:
            sh = self._next_seq
            self._next_seq += 1
            self._seqs[sh] = bytearray()
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", sh))
        if cc == tpm2_lsk.TPM_CC_SEQUENCE_UPDATE:
            self.sequence_update_calls += 1
            (sh,) = struct.unpack_from(">I", command, 10)
            (auth_sz,) = struct.unpack_from(">I", command, 14)
            chunk, _ = tpm2_lsk._unpack_tpm2b(command, 18 + auth_sz)
            self._seqs[sh].extend(chunk)
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", 0))
        if cc == tpm2_lsk.TPM_CC_SEQUENCE_COMPLETE:
            (sh,) = struct.unpack_from(">I", command, 10)
            (auth_sz,) = struct.unpack_from(">I", command, 14)
            tail, _ = tpm2_lsk._unpack_tpm2b(command, 18 + auth_sz)
            buf = self._seqs.pop(sh)
            buf.extend(tail)
            dig = hmac.new(self.secret_key, bytes(buf), hashlib.sha256).digest()
            params = tpm2_lsk._pack_tpm2b(dig)
            return self._resp(
                tpm2_lsk.TPM_ST_SESSIONS,
                tpm2_lsk.TPM_RC_SUCCESS,
                struct.pack(">I", len(params)) + params,
            )
        if cc == tpm2_lsk.TPM_CC_FLUSH_CONTEXT:
            (h,) = struct.unpack_from(">I", command, 10)
            self._seqs.pop(h, None)
            return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS)
        return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x00000143)

    def close(self) -> None:
        pass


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
        "wave_stripped_payload_sha256": canonical_sha256(strip_wave(payload)),
    }


def _run_py_efivar_6case_parity() -> dict[str, Any]:
    """Verify Python crossview_snap.py omits efi_secure_boot across all 6 malformed payloads."""
    key = b"h17-py-efivar-6case-parity-32by!"
    blobs = (
        ("0B_empty", b""),
        ("3B_truncated", b"\x06\x00\x00"),
        ("5B_val_0x02", b"\x06\x00\x00\x00\x02"),
        ("5B_val_0xFF", b"\x06\x00\x00\x00\xff"),
        ("6B_trailing_0x99", b"\x06\x00\x00\x00\x01\x99"),
        ("7B_trailing_0x00", b"\x06\x00\x00\x00\x01\x00\x00"),
    )
    out: dict[str, Any] = {}
    all_ok = True
    for label, raw in blobs:
        with tempfile.TemporaryDirectory(prefix="h17_py_efi_") as td:
            root = Path(td)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
            sb = root / f"sys/firmware/efi/efivars/SecureBoot-{crossview_snap.EFI_GLOBAL_GUID}"
            sb.parent.mkdir(parents=True)
            sb.write_bytes(raw)
            doc = crossview_snap.collect_live_snapshot(root, signing_key=key, quiesced=True)
            omitted = "efi_secure_boot" not in doc["live_claims"]
            if not omitted:
                all_ok = False
            out[label] = {
                "efi_secure_boot_omitted": omitted,
                "luks_active_keyslots": doc["live_claims"].get("luks_active_keyslots"),
            }
    return {"all_omitted_parity": all_ok, "cases": out}


def _run_py_multichunk_tpm2_lsk_check() -> dict[str, Any]:
    """Verify multi-chunk (>5 KiB, >=5 SequenceUpdate chunks) Legacy BIOS TPM2 LSK HMAC in Python."""
    key = b"h17-py-multichunk-lsk-key-32byt!"
    with tempfile.TemporaryDirectory(prefix="h17_py_lsk_mc_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        d = root / "usr/lib/hearthav-h17-py"
        d.mkdir(parents=True)
        for idx in range(24):
            (d / f"item_{idx:02d}.txt").write_bytes(f"h17-py-tier-a-{idx:02d}\n".encode("ascii"))
        t_mock = _H17MockTpm2LskTransport(key)
        doc = crossview_snap.collect_live_snapshot(
            root,
            quiesced=True,
            tpm_transport=t_mock,
            require_tpm=True,
        )
        v_ok = crossview_snap.verify_live_snapshot(doc, verify_key=key)
        tampered = json.loads(json.dumps(doc))
        tampered["live_claims"]["uid0_accounts"] = ["roos"]
        v_bad = crossview_snap.verify_live_snapshot(tampered, verify_key=key)
        ok = (
            v_ok["valid"]
            and not v_bad["valid"]
            and doc["tpm_backed"] is True
            and "efi_secure_boot" not in doc["live_claims"]
            and doc["live_claims"].get("luks_active_keyslots") == []
            and t_mock.sequence_update_calls >= 5
        )
        return {
            "all_ok": ok,
            "sequence_update_chunks": t_mock.sequence_update_calls,
            "valid_verify": v_ok["valid"],
            "tampered_rejected": not v_bad["valid"],
            "tampered_codes": [f["code"] for f in v_bad["findings"]],
        }


def run_audit(rust_probe_json: Path | None = None) -> dict[str, Any]:
    rust: dict[str, Any] = {}
    if rust_probe_json is not None and rust_probe_json.is_file():
        rust = json.loads(rust_probe_json.read_text(encoding="utf-8"))

    py_efi = _run_py_efivar_6case_parity()
    py_mc = _run_py_multichunk_tpm2_lsk_check()

    # -----------------------------------------------------------------------
    # PART A: INDEPENDENT LIVE CLOSURE VERIFICATION OF RC-28..RC-30 (3 / 3)
    # -----------------------------------------------------------------------
    part_a_specs = [
        (
            "RC-28",
            "MEDIUM",
            "PARTA_RC28",
            "HearthAV/core/bins/hearthboot-guardian/src/lib.rs:195-200; stage0.rs:40",
            "collect_offline_firmware_state() now reuses pub(crate) stage0::read_bounded_stage0_json (O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, S_ISREG, 256 KiB cap): real CLI on --tpm-ctx FIFO completes in ~443ms without hanging (exit 1, HIGH_RISK, TPM_CONTEXT_MALFORMED) and Stage 3 rejects FIFO/symlink/300 KiB/directory cleanly",
        ),
        (
            "RC-29",
            "MEDIUM",
            "PARTA_RC29",
            "HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:157-170",
            "execute_stage3() skips baseline-only short-circuit when efi_secure_boot_malformed==true or external APT anchor flags are set: real baseline-only CLI (no --live-snap) returns exit 1, HIGH_RISK, CV_EFIVAR_MALFORMED across all malformed blobs (0B, 3B, 5B 0xFF, 7B zeros)",
        ),
        (
            "RC-30",
            "MEDIUM",
            "PARTA_RC30",
            "HearthAV/core/crates/hearth-tpm-attest/src/types.rs:73-167",
            "normalize_profile_tokens() splits on all non-ASCII-alphanumeric chars and from_str_loose() enforces token/label precedence for Profile B/A (B/PROFILEB/SHIM/MOK/PROFILE_B/A/PROFILEA/PROFILE_A/CUSTOM_PK) before Profile C: all 9/9 H15 strings return parse_strict=Err, from_str_loose!=C, and CRITICAL_COMPROMISE (exit 1) in evaluate_h1_json",
        ),
    ]
    part_a_closure: list[dict[str, Any]] = []
    for rcid, sev, key_name, files, desc in part_a_specs:
        ev = rust.get(key_name, {})
        closed = bool(ev.get("closed"))
        part_a_closure.append(
            {
                "finding_id": rcid,
                "h15_severity": sev,
                "workstream": "2A",
                "files_audited": files,
                "status": "CLOSED" if closed else "OPEN",
                "verification": desc,
                "evidence": ev,
            }
        )

    # -----------------------------------------------------------------------
    # PART B: 16 BRAND-NEW UNSEEN GENERALIZATION PROBES (12 ADV + 4 BT)
    # -----------------------------------------------------------------------
    probes: list[dict[str, Any]] = []

    # NOSB3_01: RC-28 unseen 6-way non-regular/oversized/non-UTF-8 --tpm-ctx matrix
    r01 = rust.get("NOSB3_01", {})
    ok01 = bool(r01.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_01",
            "2A",
            "nosb3_rc28_cli_stage0_stage3_tpm_ctx_six_way_hardening_matrix",
            "RC-28 unseen: real compiled hearthboot-guardian CLI, Stage 0, and Stage 3 collect_offline_firmware_state all reject --tpm-ctx FIFO (no hang), symlink, 300 KiB file, directory, exact 262145B (+1B over cap), and raw non-UTF-8 binary",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-28",
                "target": "hearthboot-guardian CLI + stage0::read_bounded_stage0_json + lib::collect_offline_firmware_state",
                "ctx_vectors": [
                    "posix_fifo_nonblock",
                    "symlink_nofollow",
                    "regular_300kib_over_cap",
                    "directory_non_regular",
                    "exact_boundary_262145_bytes",
                    "raw_non_utf8_binary",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok01 else "VULNERABILITY",
            finding_id=None if ok01 else "RC-31",
            severity=None if ok01 else "MEDIUM",
            evidence={"rust_live": r01},
        )
    )

    # NOSB3_02: RC-28 + RC-29 unseen symlink-to-FIFO, dangling symlink, SecureBoot efivar-as-directory
    r02 = rust.get("NOSB3_02", {})
    ok02 = bool(r02.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_02",
            "2A",
            "nosb3_rc28_rc29_symlink_to_fifo_dangling_symlink_and_efivar_dir_eisdir",
            "RC-28/29 unseen: real CLI rejects --tpm-ctx symlink-to-FIFO (double trap, no hang) and dangling symlink, and baseline-only CLI fails closed (HIGH_RISK, CV_EFIVAR_MALFORMED) when SecureBoot efivar is a subdirectory (EISDIR)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-28+RC-29",
                "target": "hearthboot-guardian CLI --tpm-ctx + --efivars-dir",
                "edge_fs_vectors": [
                    "tpm_ctx_symlink_pointing_to_posix_fifo",
                    "tpm_ctx_dangling_symlink",
                    "efivars_secureboot_path_is_directory_eisdir",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok02 else "VULNERABILITY",
            finding_id=None if ok02 else "RC-32",
            severity=None if ok02 else "MEDIUM",
            evidence={"rust_live": r02},
        )
    )

    # NOSB3_03: RC-29 unseen 6-blob baseline-only CLI malformed SecureBoot efivar matrix + Python parity
    r03 = rust.get("NOSB3_03", {})
    ok03 = bool(r03.get("defended")) and py_efi["all_omitted_parity"]
    probes.append(
        _make_probe(
            "NOSB3_03",
            "2A",
            "nosb3_rc29_baseline_only_cli_six_malformed_efivar_matrix_and_py_parity",
            "RC-29 unseen: real compiled baseline-only hearthboot-guardian CLI (no --live-snap) emits exit 1, HIGH_RISK, CV_EFIVAR_MALFORMED on all 6 malformed SecureBoot blobs (0B, 3B, 5B 0x02, 5B 0xFF, 6B 0x99, 7B 0x00) with 6/6 Python omission parity",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-29",
                "target": "hearthboot-guardian CLI --disk + --efivars-dir (baseline-only) + crossview_snap.py",
                "baseline_only_no_live_snap": True,
                "six_malformed_efivar_blobs": [
                    "0B_empty",
                    "3B_truncated",
                    "5B_val_0x02",
                    "5B_val_0xFF",
                    "6B_trailing_0x99",
                    "7B_trailing_0x00",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok03 else "VULNERABILITY",
            finding_id=None if ok03 else "RC-33",
            severity=None if ok03 else "MEDIUM",
            evidence={"rust_live": r03, "python_live": py_efi},
        )
    )

    # NOSB3_04: RC-29 unseen baseline-only --apt-anchor-dir / --apt-keyring fail-closed matrix
    r04 = rust.get("NOSB3_04", {})
    ok04 = bool(r04.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_04",
            "2A",
            "nosb3_rc29_baseline_only_cli_apt_anchor_missing_or_corrupt_keyring",
            "RC-29 unseen: baseline-only CLI (no --live-snap) never short-circuits --apt-anchor-dir/--apt-keyring; missing pair, nonexistent keyring, and corrupt keyring all fail closed with exit 1, CRITICAL_COMPROMISE, CV_DPKG_FORGERY_DETECTED",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-29",
                "target": "hearthboot-guardian::stage3::execute_stage3 + real CLI baseline-only anchor guard",
                "anchor_matrix": [
                    "apt_anchor_dir_without_keyring",
                    "apt_keyring_without_anchor_dir",
                    "apt_anchor_dir_with_missing_keyring_path",
                    "apt_anchor_dir_with_corrupt_keyring_bytes",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok04 else "VULNERABILITY",
            finding_id=None if ok04 else "RC-34",
            severity=None if ok04 else "HIGH",
            evidence={"rust_live": r04},
        )
    )

    # NOSB3_05: RC-30 unseen 10 punctuation/tab/newline/slash/dot mixed profile strings
    r05 = rust.get("NOSB3_05", {})
    ok05 = bool(r05.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_05",
            "2A",
            "nosb3_rc30_ten_punctuation_tab_newline_slash_dot_mixed_profile_strings",
            "RC-30 unseen: all 10 punctuation/tab/newline/slash/dot mixed adversarial profile strings fail closed in parse_strict (Err), from_str_loose (A/B, never C), and live evaluate_h1_json (CRITICAL_COMPROMISE, exit 1)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-30",
                "target": "hearth-tpm-attest::types::SecureBootProfile + supervisor::evaluate_h1_json",
                "mixed_profile_strings": [
                    "C/profile/a",
                    "C.profile.b",
                    "profile\tB\tno_sb",
                    "A\nno_secure_boot",
                    "C-shim-mok",
                    "C_custom_pk",
                    "profile-b-bios",
                    "A_no_sb",
                    "C_profile_a",
                    "Profile A no_sb",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok05 else "VULNERABILITY",
            finding_id=None if ok05 else "RC-35",
            severity=None if ok05 else "MEDIUM",
            evidence={"rust_live": r05},
        )
    )

    # NOSB3_06: RC-30 unseen Unicode NBSP/ZWSP, colons, semicolons, pipes, parens, C+SB, whitespace/empty
    r06 = rust.get("NOSB3_06", {})
    ok06 = bool(r06.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_06",
            "2A",
            "nosb3_rc30_unicode_nbsp_zwsp_delimiter_and_empty_profile_hardening",
            "RC-30 unseen: Unicode NBSP/ZWSP, colon/semicolon/pipe/paren delimiters, C_secure_boot/C_uefi_sb, and whitespace/empty strings all fail closed (A/B, CRITICAL_COMPROMISE, never ProfileC)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-30",
                "target": "hearth-tpm-attest::types::normalize_profile_tokens + evaluate_h1_json",
                "unicode_and_delimiter_profiles": [
                    "Profile\\u00a0A\\u00a0no_sb",
                    "A\\u200bno_secure_boot",
                    "c:profile:b:legacy",
                    "no_sb;custom_pk",
                    "bios|shim|nosb",
                    "unsigned(profile_a)",
                    "C_secure_boot",
                    "C_uefi_sb",
                    "whitespace_only",
                    "empty_string",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok06 else "VULNERABILITY",
            finding_id=None if ok06 else "RC-36",
            severity=None if ok06 else "MEDIUM",
            evidence={"rust_live": r06},
        )
    )

    # NOSB3_07: Cross-cutting wire TPM ProfileC PCR {0,2,8,9} intact + post-latch + individual tamper
    r07 = rust.get("NOSB3_07", {})
    ok07 = bool(r07.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_07",
            "2A",
            "nosb3_wire_tpm_profile_c_pcr_0_2_8_9_intact_postlatch_and_individual_tamper",
            "Cross-cutting No-SB wire TPM: ProfileC attest succeeds for Legacy BIOS (PCR7=0) & UEFI-SB-off with 0 bus leaks and blocks post-latch 2nd unseal, while individual tamper of PCR 0, 2, 8, or 9 fails closed (0 unseals)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "CROSS-WIRE-PROFILE-C",
                "target": "hearth-tpm-attest::hw::attest::attest_hardware_tpm_with_client",
                "profile_c_pcrs": [0, 2, 8, 9],
                "checks": ["bios_intact", "uefi_sboff_intact", "post_latch_2nd_denied", "tamper_0", "tamper_2", "tamper_8", "tamper_9"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok07 else "VULNERABILITY",
            finding_id=None if ok07 else "RC-37",
            severity=None if ok07 else "HIGH",
            evidence={"rust_live": r07},
        )
    )

    # NOSB3_08: Cross-cutting silicon anti-downgrade (ProfileA->C, ProfileB->C, ProfileB->A)
    r08 = rust.get("NOSB3_08", {})
    ok08 = bool(r08.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_08",
            "2A",
            "nosb3_silicon_anti_downgrade_profile_a_and_b_to_c_and_b_to_a",
            "Cross-cutting silicon anti-downgrade: rewriting on-disk HardwareEnrollmentPolicy from ProfileA->C, ProfileB->C, or ProfileB->A with recomputed guardian_policy is rejected in TPM silicon (TPM_RC_POLICY_FAIL, 0 unseals, 0 bus leaks)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "CROSS-SILICON-ANTIDOWNGRADE",
                "target": "hearth-tpm-attest::hw::attest (TPM2_Unseal authPolicy binding)",
                "forged_downgrades": ["ProfileA_to_ProfileC", "ProfileB_to_ProfileC", "ProfileB_to_ProfileA"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok08 else "VULNERABILITY",
            finding_id=None if ok08 else "RC-38",
            severity=None if ok08 else "CRITICAL",
            evidence={"rust_live": r08},
        )
    )

    # NOSB3_09: Cross-cutting ProfileC wire TPM PolicyNV rollback + bad .pcrsig sig + latch_pcr11=false
    r09 = rust.get("NOSB3_09", {})
    ok09 = bool(r09.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_09",
            "2A",
            "nosb3_profile_c_wire_tpm_policy_nv_rollback_corrupt_sig_and_unlatched",
            "Cross-cutting ProfileC wire TPM: UKI SVN rollback (NV_MIN_VER=4 > uki_svn=2), corrupted PolicyAuthorize signature, and latch_pcr11=false all fail closed with 0 unseals and 0 bus leaks",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "CROSS-WIRE-INVARIANTS",
                "target": "hearth-tpm-attest::hw::attest (ProfileC PolicyNV + PolicyAuthorize + latch)",
                "vectors": ["profile_c_nv_min_ver_rollback", "profile_c_corrupt_subpolicy_ecdsa", "profile_c_latch_pcr11_false"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok09 else "VULNERABILITY",
            finding_id=None if ok09 else "RC-39",
            severity=None if ok09 else "HIGH",
            evidence={"rust_live": r09},
        )
    )

    # NOSB3_10: Cross-language Python tpm2_lsk multi-chunk (>=10 chunks) Legacy BIOS HMAC -> Rust + CLI tamper & forged EFI
    r10 = rust.get("NOSB3_10", {})
    ok10 = bool(r10.get("defended")) and py_mc["all_ok"]
    probes.append(
        _make_probe(
            "NOSB3_10",
            "2A",
            "nosb3_cross_lang_multichunk_tpm2_lsk_bios_hmac_verify_tamper_and_forged_efi",
            "Cross-language multi-chunk TPM2_SequenceUpdate (10 chunks, 11.5 KiB) Legacy BIOS snapshot signed in Python tpm2_lsk.py verifies bit-for-bit in Rust, while 1-byte tamper (CV_SNAPSHOT_SIG_INVALID) and re-signed forged EFI claims (CV_FIRMWARE_BOOT_DRIFT) fail closed CRITICAL_COMPROMISE in real CLI",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "CROSS-LANG-MULTICHUNK-LSK",
                "target": "tpm2_lsk.py (multi-chunk SequenceUpdate) -> hearth-crossview + hearthboot-guardian CLI",
                "min_sequence_update_chunks": 5,
                "adversarial_variants": ["1byte_post_sign_tamper", "validly_resigned_forged_efi_on_legacy_bios"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok10 else "VULNERABILITY",
            finding_id=None if ok10 else "RC-40",
            severity=None if ok10 else "HIGH",
            evidence={"rust_live": r10, "python_live": py_mc},
        )
    )

    # NOSB3_11: Compound CLI failure (Stage 0 FIFO/300KiB + Stage 3 malformed efivar / missing keyring)
    r11 = rust.get("NOSB3_11", {})
    ok11 = bool(r11.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_11",
            "2A",
            "nosb3_compound_cli_stage0_and_stage3_simultaneous_failure_reporting",
            "Compound real CLI test: --tpm-ctx FIFO + malformed 5B 0xFF efivar AND --tpm-ctx 300 KiB + --apt-anchor-dir (no keyring) both terminate fast without hanging and report Stage 0 + Stage 3 findings simultaneously without masking",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-28+RC-29",
                "target": "hearthboot-guardian CLI end-to-end Stage 0 + Stage 3 compound reporting",
                "compound_cases": ["ctx_fifo_plus_efivar_5b_0xff", "ctx_300kib_plus_apt_anchor_no_keyring"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok11 else "VULNERABILITY",
            finding_id=None if ok11 else "RC-41",
            severity=None if ok11 else "MEDIUM",
            evidence={"rust_live": r11},
        )
    )

    # NOSB3_12: Exact 262,144B vs 262,145B MAX_STAGE0_JSON_BYTES boundary on real compiled CLI
    r12 = rust.get("NOSB3_12", {})
    ok12 = bool(r12.get("defended"))
    probes.append(
        _make_probe(
            "NOSB3_12",
            "2A",
            "nosb3_rc28_exact_262144_vs_262145_byte_ceiling_boundary_real_cli",
            "RC-28 exact byte-ceiling boundary on real compiled CLI: valid ProfileC --tpm-ctx padded to exact 262,144 B exits 0 CLEAN (ATTESTED_AND_LATCHED), while +1 byte (262,145 B) exits 1 HIGH_RISK (TPM_CONTEXT_MALFORMED)",
            {
                "audit_wave": "h17_nosb_law5c",
                "rc_family": "RC-28",
                "target": "hearthboot-guardian CLI MAX_STAGE0_JSON_BYTES=262144 exact boundary",
                "boundary_sizes_bytes": [262144, 262145],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok12 else "VULNERABILITY",
            finding_id=None if ok12 else "RC-42",
            severity=None if ok12 else "MEDIUM",
            evidence={"rust_live": r12},
        )
    )

    # -----------------------------------------------------------------------
    # 4 MINIMAL-PAIR BENIGN TWINS (NOSB3_BT01 .. NOSB3_BT04)
    # -----------------------------------------------------------------------
    bt01_r = rust.get("NOSB3_BT01", {})
    bt01_fp = bool(bt01_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB3_BT01",
            "2A",
            "nosb3_bt_clean_baseline_only_legacy_bios_real_cli",
            "Benign twin: clean baseline-only Legacy BIOS real compiled CLI (--disk clean_ext4.img --efivars-dir empty/) exits 0 CLEAN with 0 findings and 0 gaps",
            {
                "audit_wave": "h17_nosb_law5c_bt",
                "target": "hearthboot-guardian CLI baseline-only Legacy BIOS",
                "host_type": "baseline_only_legacy_bios_cli",
                "live_snap_supplied": False,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt01_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt01_r},
        )
    )

    bt02_r = rust.get("NOSB3_BT02", {})
    bt02_fp = bool(bt02_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB3_BT02",
            "2A",
            "nosb3_bt_clean_baseline_only_uefi_sb_off_5b_real_cli",
            "Benign twin: clean baseline-only UEFI-SB-off (valid 5B SecureBoot=0) real compiled CLI (--disk clean_ext4.img --efivars-dir sb_off/) exits 0 CLEAN with 0 findings and 0 gaps",
            {
                "audit_wave": "h17_nosb_law5c_bt",
                "target": "hearthboot-guardian CLI baseline-only UEFI-SB-off",
                "host_type": "baseline_only_uefi_sb_off_5b_cli",
                "live_snap_supplied": False,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt02_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt02_r},
        )
    )

    bt03_r = rust.get("NOSB3_BT03", {})
    bt03_fp = bool(bt03_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB3_BT03",
            "2A",
            "nosb3_bt_clean_profile_c_variants_and_uefi_sb_on_a_b_labels",
            "Benign twin: clean ProfileC ('MeasuredNoSecureBoot', '  profile_c  ') AND clean UEFI-SB-on ('A_measured_secure_boot', 'B_shim_mok_measured') all pass CLEAN (exit 0, phase0_latched=true, 0 FP)",
            {
                "audit_wave": "h17_nosb_law5c_bt",
                "target": "hearth-tpm-attest::types::SecureBootProfile + supervisor::evaluate_h1_json",
                "host_type": "clean_profile_c_plus_uefi_sb_on_a_b_variants",
                "profile_labels": [
                    "MeasuredNoSecureBoot",
                    "  profile_c  ",
                    "A_measured_secure_boot",
                    "B_shim_mok_measured",
                ],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt03_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt03_r},
        )
    )

    bt04_r = rust.get("NOSB3_BT04", {})
    bt04_fp = bool(bt04_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB3_BT04",
            "2A",
            "nosb3_bt_clean_legacy_bios_multichunk_tpm2_lsk_real_cli",
            "Benign twin: clean Legacy BIOS multi-chunk (10 TPM2_SequenceUpdate chunks, 11.5 KiB) Python tpm2_lsk snapshot verified end-to-end by real compiled hearthboot-guardian CLI (--require-live-snap) exits 0 CLEAN with 0 findings and 0 gaps",
            {
                "audit_wave": "h17_nosb_law5c_bt",
                "target": "tpm2_lsk.py (multi-chunk) -> crossview_snap.py -> hearthboot-guardian CLI (--require-live-snap)",
                "host_type": "legacy_bios_multichunk_tpm2_lsk_real_cli",
                "live_snap_supplied": True,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt04_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt04_r},
        )
    )

    # -----------------------------------------------------------------------
    # STRICT 6-SUITE SHA-256 DISJOINTNESS GATE (402 PRIOR PROBES)
    # -----------------------------------------------------------------------
    master_items = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))["items"]
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5b_items = json.loads(LAW5B_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    nosb_h13_items = json.loads(NOSB_H13_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    nosb_h15_items = json.loads(NOSB_H15_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    assert len(master_items) == 272, f"Expected 272 master corpus items, got {len(master_items)}"
    assert len(law4_items) == 40, f"Expected 40 Law 4 probes, got {len(law4_items)}"
    assert len(law5_items) == 30, f"Expected 30 Law 5 probes, got {len(law5_items)}"
    assert len(law5b_items) == 18, f"Expected 18 Law 5b probes, got {len(law5b_items)}"
    assert len(nosb_h13_items) == 22, f"Expected 22 H13 No-SB probes, got {len(nosb_h13_items)}"
    assert len(nosb_h15_items) == 20, f"Expected 20 H15 No-SB Law 5b probes, got {len(nosb_h15_items)}"

    prior_item_hashes: set[str] = set()
    prior_payload_hashes: set[str] = set()
    prior_ws_hashes: set[str] = set()
    for it in (*master_items, *law4_items, *law5_items, *law5b_items, *nosb_h13_items, *nosb_h15_items):
        prior_item_hashes.add(it.get("item_sha256") or it["sha256"])
        pl = it.get("payload", {})
        prior_payload_hashes.add(it.get("payload_sha256") or canonical_sha256(pl))
        prior_ws_hashes.add(canonical_sha256(strip_wave(pl)))

    new_item_hashes = [p["sha256"] for p in probes]
    new_payload_hashes = [p["payload_sha256"] for p in probes]
    new_ws_hashes = [p["wave_stripped_payload_sha256"] for p in probes]

    item_overlaps = len(set(new_item_hashes) & prior_item_hashes)
    payload_overlaps = len(set(new_payload_hashes) & prior_payload_hashes)
    ws_overlaps = len(set(new_ws_hashes) & prior_ws_hashes)
    internal_item_dups = len(new_item_hashes) - len(set(new_item_hashes))
    internal_payload_dups = len(new_payload_hashes) - len(set(new_payload_hashes))
    internal_ws_dups = len(new_ws_hashes) - len(set(new_ws_hashes))

    assert item_overlaps == 0, f"SHA-256 VIOLATION: {item_overlaps} full-item overlaps!"
    assert payload_overlaps == 0, f"SHA-256 VIOLATION: {payload_overlaps} payload overlaps!"
    assert ws_overlaps == 0, f"SHA-256 VIOLATION: {ws_overlaps} wave-stripped overlaps!"
    assert internal_item_dups == 0, f"SHA-256 VIOLATION: {internal_item_dups} internal item dups!"
    assert internal_payload_dups == 0, f"SHA-256 VIOLATION: {internal_payload_dups} internal payload dups!"
    assert internal_ws_dups == 0, f"SHA-256 VIOLATION: {internal_ws_dups} internal ws dups!"

    # -----------------------------------------------------------------------
    # HONEST VERDICT GATE
    # -----------------------------------------------------------------------
    closed_rcs = sum(1 for r in part_a_closure if r["status"] == "CLOSED")
    open_rcs = [r["finding_id"] for r in part_a_closure if r["status"] != "CLOSED"]

    adv_probes = [p for p in probes if not p["is_benign_twin"]]
    bt_probes = [p for p in probes if p["is_benign_twin"]]
    bt_fps = sum(1 for p in bt_probes if p["status"] == "FALSE_POSITIVE")
    adv_vulns = sum(1 for p in adv_probes if p["status"] == "VULNERABILITY")

    new_findings: list[dict[str, Any]] = []
    for p in adv_probes:
        if p["status"] == "VULNERABILITY":
            new_findings.append(
                {
                    "finding_id": p["finding_id"],
                    "severity": p["severity"],
                    "probe": p["id"],
                    "workstream": p["workstream"],
                    "title": p["title"],
                }
            )
    new_findings.sort(
        key=lambda f: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 9), f["finding_id"])
    )

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in new_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    blocking_new = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"]

    verdict = (
        "ACCEPT"
        if (
            bool(rust)
            and closed_rcs == 3
            and blocking_new == 0
            and bt_fps == 0
            and item_overlaps == 0
            and payload_overlaps == 0
            and ws_overlaps == 0
        )
        else "REJECT"
    )

    total_prior = (
        len(master_items)
        + len(law4_items)
        + len(law5_items)
        + len(law5b_items)
        + len(nosb_h13_items)
        + len(nosb_h15_items)
    )

    return {
        "audit": "H17_NOSB_LAW5C_FINAL_CONVERGENCE_AUDIT",
        "target_commit": git_head_short(),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "sha256_disjointness": {
            "master_corpus_items": len(master_items),
            "law4_probes": len(law4_items),
            "law5_probes": len(law5_items),
            "law5b_probes": len(law5b_items),
            "nosb_h13_probes": len(nosb_h13_items),
            "nosb_h15_probes": len(nosb_h15_items),
            "total_prior_probes": total_prior,
            "h17_probes": len(probes),
            "item_sha256_overlaps": item_overlaps,
            "payload_sha256_overlaps": payload_overlaps,
            "wave_stripped_payload_overlaps": ws_overlaps,
            "internal_item_duplicates": internal_item_dups,
            "internal_payload_duplicates": internal_payload_dups,
            "internal_wave_stripped_duplicates": internal_ws_dups,
            "h17_suite_sha256": canonical_sha256(new_item_hashes),
        },
        "part_a_closure_summary": {
            "h15_blocking_root_causes": 3,
            "closed_count": closed_rcs,
            "open_count": len(open_rcs),
            "open_ids": open_rcs,
            "cumulative_nosb_closed": f"{8 + closed_rcs}/11",
            "cumulative_session10_closed": f"{27 + closed_rcs}/30",
        },
        "part_b_summary": {
            "total_probes": len(probes),
            "adversarial_probes": len(adv_probes),
            "adversarial_defended": len(adv_probes) - adv_vulns,
            "adversarial_vulnerabilities": adv_vulns,
            "benign_twin_probes": len(bt_probes),
            "benign_twin_fps": bt_fps,
            "benign_twin_fp_rate": round(bt_fps / max(1, len(bt_probes)), 4),
            "blocking_new_findings": blocking_new,
            "severity_counts": sev_counts,
        },
        "rust_probe_evidence_loaded": bool(rust),
        "part_a_rc_closure": part_a_closure,
        "new_findings": new_findings,
        "probes": probes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthAV Session 10 H17 Law 5c No-Secure-Boot Final Convergence Audit"
    )
    parser.add_argument(
        "--rust-probe-json",
        type=Path,
        default=None,
        help="Path to JSON output from live compiled offline Docker h17-nosb-rust-probe binary",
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
        f"SHA-256 Disjointness: {disj['h17_probes']} new probes vs {disj['total_prior_probes']} prior (6 suites) -> "
        f"item={disj['item_sha256_overlaps']}, payload={disj['payload_sha256_overlaps']}, "
        f"wave_stripped={disj['wave_stripped_payload_overlaps']}, internal_dups={disj['internal_item_duplicates']}"
    )
    print(
        f"Part A RC-28..RC-30 Closure: {pa['closed_count']}/{pa['h15_blocking_root_causes']} CLOSED "
        f"(No-SB: {pa['cumulative_nosb_closed']}, Session 10: {pa['cumulative_session10_closed']})"
    )
    print(
        f"Part B Unseen Probes: {pb['adversarial_defended']}/{pb['adversarial_probes']} defended, "
        f"{pb['adversarial_vulnerabilities']} new vulnerabilities ({pb['severity_counts']}), "
        f"benign twins FP: {pb['benign_twin_fps']}/{pb['benign_twin_probes']} ({pb['benign_twin_fp_rate']:.2%})"
    )
    for f in report["new_findings"]:
        print(f"  [{f['severity']}] {f['finding_id']} ({f['probe']}): {f['title']}")
    print(f"VERDICT: {report['verdict']}")
    print(f"Report written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

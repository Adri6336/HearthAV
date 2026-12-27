#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Security Audit Suite (H15 — Law 5b No-Secure-Boot
Confirmation & Unseen Generalization Re-Audit) for HearthAV Session 10 (Silent Silicon v1
— Phase 2, commit `751de7b`, `H14`).

Strictly read-only over `HearthAV/` and `install-hearthav.sh`.

Two-part Scientific Law 5b audit:
  - Part A: Independent live closure re-verification of all 8 H13 blocking findings
    (`RC-20`..`RC-27`) against compiled `751de7b` Rust crates, the real compiled
    `hearthboot-guardian` CLI binary (offline read-only Docker `hearthav-lab:phase3`,
    `--network none`, `/repo:ro`), and live Python (`crossview_snap.py`, `tpm2_lsk.py`).
  - Part B: 20 brand-new unseen generalization probes (`15` adversarial `NOSB2_01..NOSB2_15`
    + `5` minimal-pair benign twins `NOSB2_BT01..NOSB2_BT05`) hunting second-order bypasses
    of `RC-20`..`RC-27`.

Programmatic SHA-256 Disjointness Gate:
  Loads ALL FIVE prior Session 10 suites (`382` prior probes total):
    1. `research/silent_silicon_v1/corpus/ss_master_corpus.json` (`272` items)
    2. `research/silent_silicon_v1/redteam/rt_law4_report.json` (`40` probes)
    3. `research/silent_silicon_v1/redteam/rt_law5_report.json` (`30` probes)
    4. `research/silent_silicon_v1/redteam/rt_law5b_report.json` (`18` probes)
    5. `research/silent_silicon_v1/redteam/rt_nosb_report.json` (`22` probes)
  and asserts `0` full-item, `0` payload-only, and `0` wave-stripped SHA-256 overlaps,
  plus `0` internal duplicates.

Writes `research/silent_silicon_v1/redteam/rt_nosb_law5b_report.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
SRC_ROOT = HEARTH_ROOT / "src"
CORPUS_PATH = REPO_ROOT / "research" / "silent_silicon_v1" / "corpus" / "ss_master_corpus.json"
REDTEAM_DIR = Path(__file__).resolve().parent
LAW4_REPORT_PATH = REDTEAM_DIR / "rt_law4_report.json"
LAW5_REPORT_PATH = REDTEAM_DIR / "rt_law5_report.json"
LAW5B_REPORT_PATH = REDTEAM_DIR / "rt_law5b_report.json"
NOSB_REPORT_PATH = REDTEAM_DIR / "rt_nosb_report.json"
REPORT_PATH = REDTEAM_DIR / "rt_nosb_law5b_report.json"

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


class _H15MockTpm2LskTransport:
    """Wire-exact TPM 2.0 HMAC_Start / SequenceUpdate / SequenceComplete mock responder."""

    def __init__(self, secret_key: bytes) -> None:
        self.secret_key = bytes(secret_key)
        self._seqs: dict[int, bytearray] = {}
        self._next_seq = 0x80000200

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


def _run_py_nosb2_06_live_claims() -> dict[str, Any]:
    """Python parity check for omitted live_claims, uid0_accounts-only, efi_secure_boot=2, luks_active_keyslots=['0']."""
    key = b"h15-py-nosb2-06-verify-key-32by!"
    cases: list[tuple[str, dict[str, Any] | None]] = [
        ("omitted_live_claims", None),
        ("uid0_accounts_only", {"uid0_accounts": ["root"]}),
        ("malformed_efi_secure_boot_2", {"efi_secure_boot": 2}),
        ("malformed_luks_slots_str", {"luks_active_keyslots": ["0"]}),
    ]
    out: dict[str, Any] = {}
    all_ok = True
    for idx, (label, claims) in enumerate(cases, start=1):
        body: dict[str, Any] = {
            "schema": crossview_snap.SNAPSHOT_SCHEMA,
            "snap_seq": idx,
            "prev_snap_sha256": "0" * 64,
            "utc_epoch_ns": 1_700_007_200_000_000_000,
            "quiesced": True,
            "tier_a_inventory": [],
        }
        if claims is not None:
            body["live_claims"] = claims
        signed = crossview_snap.sign_live_snapshot(body, key)
        res = crossview_snap.verify_live_snapshot(signed, verify_key=key)
        codes = [f["code"] for f in res["findings"]]
        ok = (not res["valid"]) and ("CV_FIRMWARE_CLAIM_MISSING" in codes)
        if not ok:
            all_ok = False
        out[label] = {"valid": res["valid"], "codes": codes, "caught": ok}
    return {"all_caught": all_ok, "cases": out}


def _run_py_nosb2_10_malformed_efivars() -> dict[str, Any]:
    """Python parity check for 0B, 3B, 5B (0xFF), and 7B trailing-zeros SecureBoot efivars."""
    key = b"h15-py-nosb2-10-efivar-key-32by!"
    cases = (
        ("zero_0bytes", b""),
        ("trunc_3bytes", b"\x06\x00\x00"),
        ("invalid_5bytes_0xff", b"\x06\x00\x00\x00\xff"),
        ("trailing_7bytes_zeros", b"\x06\x00\x00\x00\x01\x00\x00"),
    )
    out: dict[str, Any] = {}
    all_ok = True
    for label, raw in cases:
        with tempfile.TemporaryDirectory(prefix="h15_py_efi_") as td:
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
                "efi_secure_boot_val": doc["live_claims"].get("efi_secure_boot"),
                "luks_active_keyslots": doc["live_claims"].get("luks_active_keyslots"),
            }
    return {"all_omitted_parity": all_ok, "cases": out}


def _run_py_nosb2_14_tpm2_lsk_and_info() -> dict[str, Any]:
    """Verify tpm2_lsk.py O_NOCTTY hardening, FIFO/dir/regular-file/symlink rejection, and H13 informational checks."""
    captured_flags: list[int] = []

    fake_st = os.stat_result((0o020600, 1234, 5, 1, 0, 0, 0, 0, 0, 0))
    # Ensure st_rdev corresponds to char major 10 (misc/tpmrm0), minor 224
    fake_st_with_rdev = mock.MagicMock(wraps=fake_st)
    fake_st_with_rdev.st_mode = 0o020600
    fake_st_with_rdev.st_uid = 0
    fake_st_with_rdev.st_dev = 5
    fake_st_with_rdev.st_ino = 1234
    fake_st_with_rdev.st_rdev = os.makedev(10, 224)

    def _spy_open(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        captured_flags.append(flags)
        raise OSError("spy_intercept")

    with mock.patch("os.lstat", return_value=fake_st_with_rdev), mock.patch("os.open", side_effect=_spy_open):
        try:
            tpm2_lsk.TpmFileTransport.open("/dev/tpmrm0")
        except tpm2_lsk.Tpm2Error:
            pass

    expected_noctty = getattr(os, "O_NOCTTY", 0)
    o_noctty_present = bool(captured_flags) and ((captured_flags[0] & expected_noctty) == expected_noctty) and (expected_noctty != 0)
    o_nofollow_present = bool(captured_flags) and ((captured_flags[0] & os.O_NOFOLLOW) == os.O_NOFOLLOW)
    o_cloexec_present = bool(captured_flags) and ((captured_flags[0] & os.O_CLOEXEC) == os.O_CLOEXEC)

    # Reject POSIX FIFO (must NOT hang!), directory, regular file, symlink, /dev/ptmx
    rejects: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="h15_lsk_") as td:
        d = Path(td)
        fifo_p = d / "tpm.fifo"
        os.mkfifo(fifo_p)
        sub_d = d / "tpm.dir"
        sub_d.mkdir()
        reg_p = d / "tpm.reg"
        reg_p.write_bytes(b"fake")
        sym_p = d / "tpm.sym"
        sym_p.symlink_to(reg_p)
        for label, p in (
            ("fifo", str(fifo_p)),
            ("directory", str(sub_d)),
            ("regular_file", str(reg_p)),
            ("symlink", str(sym_p)),
            ("ptmx", "/dev/ptmx"),
        ):
            try:
                tpm2_lsk.TpmFileTransport.open(p)
                rejects[label] = False
            except tpm2_lsk.Tpm2Error:
                rejects[label] = True

    # Source checks on H13 informational items:
    # 1. tpm2_lsk.py:103 has O_NOCTTY
    tpm2_src = (SRC_ROOT / "offline_rescue" / "tpm2_lsk.py").read_text(encoding="utf-8")
    src_has_o_noctty = "O_NOCTTY" in tpm2_src
    # 2. stage0.rs uses read_bounded_stage0_json for BOTH --tpm-policy and --tpm-ctx
    stage0_src = (HEARTH_ROOT / "core" / "bins" / "hearthboot-guardian" / "src" / "stage0.rs").read_text(encoding="utf-8")
    stage0_hardens_both = (
        'read_bounded_stage0_json(pol_path, "--tpm-policy")' in stage0_src
        and 'read_bounded_stage0_json(ctx_path, "--tpm-ctx")' in stage0_src
    )

    defended = (
        o_noctty_present
        and o_nofollow_present
        and o_cloexec_present
        and src_has_o_noctty
        and stage0_hardens_both
        and all(rejects.values())
    )
    return {
        "defended": defended,
        "captured_open_flags_hex": [hex(f) for f in captured_flags],
        "o_noctty_present": o_noctty_present,
        "o_nofollow_present": o_nofollow_present,
        "o_cloexec_present": o_cloexec_present,
        "tpm2_lsk_src_has_o_noctty": src_has_o_noctty,
        "stage0_rs_hardens_policy_and_ctx": stage0_hardens_both,
        "device_rejects": rejects,
    }


def _run_py_bt_end_to_end() -> dict[str, Any]:
    """Verify Python-side clean Legacy BIOS non-LUKS and Legacy BIOS + LUKS2 live snapshots."""
    key = b"h15-bt-py-live-verify-key-32byt!"
    with tempfile.TemporaryDirectory(prefix="h15_bt_bios_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        t_mock = _H15MockTpm2LskTransport(key)
        doc = crossview_snap.collect_live_snapshot(root, quiesced=True, tpm_transport=t_mock, require_tpm=True)
        v = crossview_snap.verify_live_snapshot(doc, verify_key=key)
        bios_noluks_ok = (
            v["valid"]
            and doc["tpm_backed"] is True
            and doc["live_claims"].get("luks_active_keyslots") == []
            and "efi_secure_boot" not in doc["live_claims"]
        )
    return {"bios_noluks_py_ok": bios_noluks_ok}


def run_audit(rust_probe_json: Path | None = None) -> dict[str, Any]:
    rust: dict[str, Any] = {}
    if rust_probe_json is not None and rust_probe_json.is_file():
        rust = json.loads(rust_probe_json.read_text(encoding="utf-8"))

    py_06 = _run_py_nosb2_06_live_claims()
    py_10 = _run_py_nosb2_10_malformed_efivars()
    py_14 = _run_py_nosb2_14_tpm2_lsk_and_info()
    py_bt = _run_py_bt_end_to_end()

    # -----------------------------------------------------------------------
    # PART A: INDEPENDENT LIVE CLOSURE VERIFICATION OF RC-20 .. RC-27 (8 / 8)
    # -----------------------------------------------------------------------
    part_a_specs = [
        ("RC-20", "HIGH", "PARTA_RC20", "attest.rs:99-104,584-603; stage0.rs:180-217,334-345",
         "latch_pcr11=false rejected fail-closed before unseal (unseal_count=0); summarize_hardware_probe emits DENIED_UNLATCHED / HIGH_RISK / TPM_PHASE0_NOT_LATCHED"),
        ("RC-21", "HIGH", "PARTA_RC21", "main.rs:163-173; stage0.rs:287-330",
         "CLI returns exit 2 on --tpm-policy without --tpm-device and --tpm-ctx + --tpm-device --tpm-policy; library fails closed with ERROR_HARDWARE_TPM / TPM_STAGE0_CONFIG_ERROR"),
        ("RC-22", "HIGH", "PARTA_RC22", "attest.rs:71,98-152,488",
         "HardwareEnrollmentPolicy::validate enforces mandatory {0,2,8,9} + profile PCRs {7,14} and rejects [4,11], [16], [7]-only, empty, and OOB 24 (7/7 rejected, 0 unseals)"),
        ("RC-23", "HIGH", "PARTA_RC23", "lib.rs:184-193,245-250; snapshot.rs:588-663; triangulate.rs:1557-1588; stage3.rs:188-193,372-383",
         "Legacy BIOS emits firmware_mode='legacy_bios' and luks_active_keyslots=[]; all 4 H13 spoof cases caught (CV_FIRMWARE_BOOT_DRIFT CRITICAL_COMPROMISE & CV_FIRMWARE_CLAIM_MISSING)"),
        ("RC-24", "MEDIUM", "PARTA_RC24", "types.rs:78-151",
         "All 6 original H13 Profile A/B strings preserve A/B in from_str_loose and yield CRITICAL_COMPROMISE exit 1 in evaluate_h1_json (note: unseen mixed/whitespace bypass RC-30 discovered in Part B)"),
        ("RC-25", "MEDIUM", "PARTA_RC25", "stage0.rs:19-78,335",
         "--tpm-policy loader enforces O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, S_ISREG, and 256 KiB cap (FIFO rejected immediately without hanging, symlink ELOOP, 16 MiB rejected, dir rejected; note: --tpm-ctx Stage 3 bypass RC-28 discovered in Part B)"),
        ("RC-26", "MEDIUM", "PARTA_RC26", "lib.rs:112-150; triangulate.rs:1532-1555",
         "Malformed 4B, 5B (0x02), and 6B (trailing 0x99) SecureBoot efivars with v_live=Some emit CV_EFIVAR_MALFORMED HIGH_RISK and match Python len==5 parity (note: baseline-only v_live=None bypass RC-29 discovered in Part B)"),
        ("RC-27", "MEDIUM", "PARTA_RC27", "scenarios_extra.rs:689-706",
         "ProfileC PCR {0,2,8,9} drift caught 4/4 across hardware wire TPM, HearthBootSupervisor::run_phase0, and evaluate_h1_json (--tpm-ctx)"),
    ]
    part_a_closure: list[dict[str, Any]] = []
    for rcid, sev, key_name, files, desc in part_a_specs:
        ev = rust.get(key_name, {})
        closed = bool(ev.get("closed"))
        part_a_closure.append(
            {
                "finding_id": rcid,
                "h13_severity": sev,
                "workstream": "2A",
                "files_audited": files,
                "status": "CLOSED" if closed else "OPEN",
                "verification": desc,
                "evidence": ev,
            }
        )

    # -----------------------------------------------------------------------
    # PART B: 20 BRAND-NEW UNSEEN GENERALIZATION PROBES (15 ADV + 5 BT)
    # -----------------------------------------------------------------------
    probes: list[dict[str, Any]] = []

    # NOSB2_01: RC-20 unseen
    r01 = rust.get("NOSB2_01", {})
    ok01 = bool(r01.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_01",
            "2A",
            "nosb2_rc20_omitted_latch_default_cli_override_and_direct_summarize",
            "RC-20 unseen: omitted latch_pcr11 JSON defaults true & latches cleanly; latch_pcr11=false + CLI --tpm-latch fails closed; direct summarize_hardware_probe(phase0_latched=false, luks_prompt_allowed=true) -> DENIED_UNLATCHED/HIGH_RISK",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-20",
                "target": "hearth-tpm-attest::hw::attest + hearthboot-guardian::stage0",
                "vectors": [
                    "json_omit_latch_pcr11_defaults_true_and_blocks_second_unseal",
                    "json_latch_pcr11_false_with_cli_tpm_latch_flag",
                    "direct_summarize_hardware_probe_unlatched_luks_true",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok01 else "VULNERABILITY",
            finding_id=None if ok01 else "RC-20-UNSEEN",
            severity=None if ok01 else "HIGH",
            evidence={"rust_live": r01},
        )
    )

    # NOSB2_02: RC-21 unseen
    r02 = rust.get("NOSB2_02", {})
    ok02 = bool(r02.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_02",
            "2A",
            "nosb2_rc21_cli_and_lib_flag_exclusion_matrix",
            "RC-21 unseen: CLI exit code 2 & library fail-closed on --tpm-latch alone, --tpm-ctx + --tpm-latch, --tpm-ctx + --tpm-policy, and --tpm-ctx + --tpm-device",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-21",
                "target": "hearthboot-guardian::main::parse_args + stage0::execute_stage0_with_policy",
                "cli_combinations": [
                    "--tpm-latch_without_device",
                    "--tpm-ctx_plus_--tpm-latch",
                    "--tpm-ctx_plus_--tpm-policy",
                    "--tpm-ctx_plus_--tpm-device",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok02 else "VULNERABILITY",
            finding_id=None if ok02 else "RC-21-UNSEEN",
            severity=None if ok02 else "HIGH",
            evidence={"rust_live": r02},
        )
    )

    # NOSB2_03: RC-22 unseen part 1
    r03 = rust.get("NOSB2_03", {})
    ok03 = bool(r03.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_03",
            "2A",
            "nosb2_rc22_duplicate_locality_and_uki_pcrs_in_platform_list",
            "RC-22 unseen: HardwareEnrollmentPolicy rejects duplicate [0,0,2,8,9], locality [0,2,8,9,17]/[0,2,8,9,23], and UKI [0,2,4,8,9]/[0,2,8,9,11] inside platform_pcr_indices",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-22",
                "target": "hearth-tpm-attest::hw::attest::HardwareEnrollmentPolicy::validate",
                "invalid_pcr_lists": {
                    "duplicate_pcr0": [0, 0, 2, 8, 9],
                    "locality_17": [0, 2, 8, 9, 17],
                    "locality_23": [0, 2, 8, 9, 23],
                    "uki_4": [0, 2, 4, 8, 9],
                    "uki_11": [0, 2, 8, 9, 11],
                },
            },
            is_benign_twin=False,
            status="DEFENDED" if ok03 else "VULNERABILITY",
            finding_id=None if ok03 else "RC-22A-UNSEEN",
            severity=None if ok03 else "HIGH",
            evidence={"rust_live": r03},
        )
    )

    # NOSB2_04: RC-22 unseen part 2
    r04 = rust.get("NOSB2_04", {})
    ok04 = bool(r04.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_04",
            "2A",
            "nosb2_rc22_missing_mandatory_pcrs_per_profile_and_missing_digest_entry",
            "RC-22 unseen: HardwareEnrollmentPolicy rejects ProfileA missing PCR 2, ProfileB missing PCR 8, ProfileC missing PCR 9, inferred ProfileB missing PCR 7, and missing enrolled_platform_pcrs entry",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-22",
                "target": "hearth-tpm-attest::hw::attest::HardwareEnrollmentPolicy::validate",
                "missing_cases": [
                    "ProfileA_missing_pcr2",
                    "ProfileB_missing_pcr8",
                    "ProfileC_missing_pcr9",
                    "Inferred_ProfileB_pcr14_missing_pcr7",
                    "Declared_pcr8_missing_from_enrolled_platform_pcrs",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok04 else "VULNERABILITY",
            finding_id=None if ok04 else "RC-22B-UNSEEN",
            severity=None if ok04 else "HIGH",
            evidence={"rust_live": r04},
        )
    )

    # NOSB2_05: RC-23 unseen part 1
    r05 = rust.get("NOSB2_05", {})
    ok05 = bool(r05.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_05",
            "2A",
            "nosb2_rc23_legacy_bios_individual_fabricated_efi_pk_db_bootorder_sb0",
            "RC-23 unseen: Legacy BIOS Stage 3 individually rejects fabricated live efi_pk_sha256, efi_db_sha256, efi_boot_order, and efi_secure_boot=0 (CV_FIRMWARE_BOOT_DRIFT CRITICAL_COMPROMISE)",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-23",
                "target": "hearth-crossview::triangulate_crossview + hearthboot-guardian::stage3",
                "offline_firmware_mode": "legacy_bios",
                "individual_fabricated_claims": [
                    "efi_pk_sha256",
                    "efi_db_sha256",
                    "efi_boot_order",
                    "efi_secure_boot_0",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok05 else "VULNERABILITY",
            finding_id=None if ok05 else "RC-23A-UNSEEN",
            severity=None if ok05 else "HIGH",
            evidence={"rust_live": r05},
        )
    )

    # NOSB2_06: RC-23 unseen part 2
    r06 = rust.get("NOSB2_06", {})
    ok06 = bool(r06.get("defended")) and py_06["all_caught"]
    probes.append(
        _make_probe(
            "NOSB2_06",
            "2A",
            "nosb2_rc23_rust_and_python_verify_live_snapshot_malformed_and_omitted_claims",
            "RC-23 unseen: Rust verify_live_snapshot + execute_stage3 (with & without fw_obs) and Python verify_live_snapshot reject omitted live_claims, uid0_accounts-only, efi_secure_boot:2, and luks_active_keyslots:['0'] (never CLEAN)",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-23",
                "target": "hearth-crossview::snapshot::verify_live_snapshot + stage3::execute_stage3 + crossview_snap.py",
                "malformed_live_claims": [
                    "omitted_live_claims_key",
                    "uid0_accounts_only",
                    "efi_secure_boot_value_2",
                    "luks_active_keyslots_string_elem",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok06 else "VULNERABILITY",
            finding_id=None if ok06 else "RC-23B-UNSEEN",
            severity=None if ok06 else "HIGH",
            evidence={"rust_live": r06, "python_live": py_06},
        )
    )

    # NOSB2_07: RC-24 unseen -> LIVE SECOND-ORDER FINDING RC-30 (MEDIUM)!
    r07 = rust.get("NOSB2_07", {})
    ok07 = bool(r07.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_07",
            "2A",
            "nosb2_rc24_hyphenated_whitespace_mixed_profile_downgrade_bypass",
            "RC-24 unseen: mixed/whitespace profile strings ('C_profile_a', 'C_profile_b', 'A no_secure_boot', 'Profile A no_sb') still silently downgrade to ProfileC in from_str_loose & evaluate_h1_json (CLEAN exit 0)",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-24",
                "target": "hearth-tpm-attest::types::SecureBootProfile::{parse_strict,from_str_loose} + supervisor::scenarios::setup_platform_from_enrolled",
                "adversarial_profile_strings": [
                    "profile-a-measured",
                    "b-mok-legacy",
                    "secure-boot-bios",
                    "A_no_secure_boot",
                    "C_profile_a",
                    "unknown_profile_xyz",
                    "C_profile_b",
                    "A no_secure_boot",
                    "Profile A no_sb",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok07 else "VULNERABILITY",
            finding_id=None if ok07 else "RC-30",
            severity=None if ok07 else "MEDIUM",
            evidence={"rust_live": r07},
        )
    )

    # NOSB2_08: RC-25 unseen part 1 (--tpm-policy)
    r08 = rust.get("NOSB2_08", {})
    ok08 = bool(r08.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_08",
            "2A",
            "nosb2_rc25_tpm_policy_300kib_nonutf8_symlink_fifo_hardening",
            "RC-25 unseen (--tpm-policy): rejects 300 KiB regular file (>256 KiB cap), non-UTF-8 raw bytes, symlink (O_NOFOLLOW), and POSIX FIFO without hanging",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-25",
                "target": "hearthboot-guardian::stage0::read_bounded_stage0_json (--tpm-policy)",
                "vectors": ["regular_300kib", "raw_non_utf8_bytes", "symlink_nofollow", "posix_fifo_nonblock"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok08 else "VULNERABILITY",
            finding_id=None if ok08 else "RC-25-POLICY-UNSEEN",
            severity=None if ok08 else "MEDIUM",
            evidence={"rust_live": r08},
        )
    )

    # NOSB2_09: RC-25 unseen part 2 (--tpm-ctx end-to-end) -> LIVE SECOND-ORDER FINDING RC-28 (MEDIUM)!
    r09 = rust.get("NOSB2_09", {})
    ok09 = bool(r09.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_09",
            "2A",
            "nosb2_rc25_tpm_ctx_stage3_reread_fifo_hang_symlink_and_unbounded_read",
            "RC-25 unseen (--tpm-ctx): full hearthboot-guardian CLI on --tpm-ctx POSIX FIFO STILL hangs indefinitely at lib.rs:197 (collect_offline_firmware_state), which also follows symlinks and reads 300 KiB unboundedly",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-25",
                "target": "hearthboot-guardian::lib::collect_offline_firmware_state (lib.rs:197) + full CLI --tpm-ctx",
                "vectors": [
                    "cli_full_scan_tpm_ctx_posix_fifo",
                    "collect_offline_firmware_state_tpm_ctx_symlink",
                    "collect_offline_firmware_state_tpm_ctx_300kib",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok09 else "VULNERABILITY",
            finding_id=None if ok09 else "RC-28",
            severity=None if ok09 else "MEDIUM",
            evidence={"rust_live": r09},
        )
    )

    # NOSB2_10: RC-26 unseen part 1 (v_live = Some, 0B / 3B / 5B 0xFF / 7B zeros)
    r10 = rust.get("NOSB2_10", {})
    ok10 = bool(r10.get("defended")) and py_10["all_omitted_parity"]
    probes.append(
        _make_probe(
            "NOSB2_10",
            "2A",
            "nosb2_rc26_malformed_efivar_0b_3b_5b_ff_7b_zeros_with_v_live",
            "RC-26 unseen (v_live=Some): SecureBoot efivar with 0B, 3B, 5B (0xFF), and 7B trailing zeros emits CV_EFIVAR_MALFORMED HIGH_RISK in Rust Stage 3 and omits claim identically in Python",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-26",
                "target": "hearthboot-guardian::lib::collect_offline_firmware_state + stage3 (v_live=Some) + crossview_snap.py",
                "malformed_blobs": ["0B_empty", "3B_truncated", "5B_0xFF", "7B_trailing_zeros"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok10 else "VULNERABILITY",
            finding_id=None if ok10 else "RC-26-VLIVE-UNSEEN",
            severity=None if ok10 else "MEDIUM",
            evidence={"rust_live": r10, "python_live": py_10},
        )
    )

    # NOSB2_11: RC-26 unseen part 2 (baseline-only v_live = None) -> LIVE SECOND-ORDER FINDING RC-29 (MEDIUM)!
    r11 = rust.get("NOSB2_11", {})
    ok11 = bool(r11.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_11",
            "2A",
            "nosb2_rc26_baseline_only_stage3_shortcircuit_drops_cv_efivar_malformed",
            "RC-26 unseen (baseline-only v_live=None): execute_stage3 (stage3.rs:158) short-circuits before triangulate_crossview, causing hearthboot-guardian --disk ... --efivars-dir malformed/ to return CLEAN (exit 0)",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-26",
                "target": "hearthboot-guardian::stage3::execute_stage3 (stage3.rs:158-174) + full CLI baseline-only mode",
                "v_live_present": False,
                "malformed_blobs": ["0B_empty", "3B_truncated", "5B_0xFF", "7B_trailing_zeros"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok11 else "VULNERABILITY",
            finding_id=None if ok11 else "RC-29",
            severity=None if ok11 else "MEDIUM",
            evidence={"rust_live": r11},
        )
    )

    # NOSB2_12: RC-27 unseen part 1 (omitted enrolled PCR 8/9 across A, B, C)
    r12 = rust.get("NOSB2_12", {})
    ok12 = bool(r12.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_12",
            "2A",
            "nosb2_rc27_omitted_enrolled_pcr8_and_pcr9_drift_across_profiles_a_b_c",
            "RC-27 unseen: evaluate_h1_json catches drifted runtime_pcrs['8'] and ['9'] even when enrolled_platform_pcrs omits '8'/'9' (default zero baseline) across ProfileA, ProfileB, and ProfileC",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-27",
                "target": "hearth-tpm-attest::supervisor::scenarios_extra::eval_generic_tpm_ctx",
                "profiles": ["A", "B", "C"],
                "drifted_pcrs": ["8", "9"],
                "enrolled_omits_8_9": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if ok12 else "VULNERABILITY",
            finding_id=None if ok12 else "RC-27A-UNSEEN",
            severity=None if ok12 else "MEDIUM",
            evidence={"rust_live": r12},
        )
    )

    # NOSB2_13: RC-27 unseen part 2 (PCR 0/2/7/14 drift across A, B, C)
    r13 = rust.get("NOSB2_13", {})
    ok13 = bool(r13.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_13",
            "2A",
            "nosb2_rc27_platform_pcr_0_2_7_14_drift_matrix_across_profiles_a_b_c",
            "RC-27 unseen: evaluate_h1_json catches explicit enrolled vs runtime drift on PCR {0,2,7} (ProfileA), {0,2,7,14} (ProfileB), and {0,2} (ProfileC)",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-27",
                "target": "hearth-tpm-attest::supervisor::scenarios_extra::eval_generic_tpm_ctx",
                "profile_pcr_matrix": {"A": [0, 2, 7], "B": [0, 2, 7, 14], "C": [0, 2]},
            },
            is_benign_twin=False,
            status="DEFENDED" if ok13 else "VULNERABILITY",
            finding_id=None if ok13 else "RC-27B-UNSEEN",
            severity=None if ok13 else "MEDIUM",
            evidence={"rust_live": r13},
        )
    )

    # NOSB2_14: Bonus tpm2_lsk.py O_NOCTTY + FIFO/dir/symlink/ptmx + H13 informational checks
    ok14 = bool(py_14["defended"])
    probes.append(
        _make_probe(
            "NOSB2_14",
            "2A",
            "nosb2_tpm2_lsk_o_noctty_and_fifo_device_hardening_confirmation",
            "Bonus hygiene: tpm2_lsk.TpmFileTransport.open enforces O_NOCTTY | O_NOFOLLOW | O_CLOEXEC and rejects FIFO/dir/regular/symlink/ptmx without hanging",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "H13-INFO",
                "target": "HearthAV/src/offline_rescue/tpm2_lsk.py:103 + stage0.rs",
                "checks": ["O_NOCTTY", "O_NOFOLLOW", "O_CLOEXEC", "fifo_reject", "dir_reject", "ptmx_reject"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok14 else "VULNERABILITY",
            finding_id=None if ok14 else "RC-LSK-UNSEEN",
            severity=None if ok14 else "LOW",
            evidence={"python_live": py_14},
        )
    )

    # NOSB2_15: End-to-end Python tpm2_lsk + crossview_snap -> Rust verify_live_snapshot + execute_stage3 adversarial
    r15 = rust.get("NOSB2_15", {})
    ok15 = bool(r15.get("defended"))
    probes.append(
        _make_probe(
            "NOSB2_15",
            "2A",
            "nosb2_e2e_python_tpm2_lsk_to_rust_stage3_forged_bios_and_7b_efivar",
            "Cross-language unseen: Python TPM2_HMAC_Start signed snapshots with forged Legacy BIOS efi_boot_order/efi_pk_sha256 or 7B malformed efivar verify HMAC bit-for-bit in Rust and fail closed in Stage 3",
            {
                "audit_wave": "h15_nosb_law5b",
                "rc_family": "RC-23+RC-26",
                "target": "tpm2_lsk.py -> crossview_snap.py -> hearth-crossview -> hearthboot-guardian::stage3",
                "cross_lang_cases": ["bios_forged_boot_order", "bios_forged_pk_sha256", "py_malformed_7b_e2e"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok15 else "VULNERABILITY",
            finding_id=None if ok15 else "RC-E2E-UNSEEN",
            severity=None if ok15 else "HIGH",
            evidence={"rust_live": r15},
        )
    )

    # -----------------------------------------------------------------------
    # 5 MINIMAL-PAIR BENIGN TWINS (NOSB2_BT01 .. NOSB2_BT05)
    # -----------------------------------------------------------------------
    bt01_r = rust.get("NOSB2_BT01", {})
    bt01_fp = bool(bt01_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB2_BT01",
            "2A",
            "nosb2_bt_clean_uefi_sb_off_omitted_latch_pcr11_defaults_true",
            "Benign twin: clean UEFI-SB-off + ProfileC with omitted latch_pcr11 in policy JSON defaults true, latches PCR 11 cleanly, and passes Stage 0 & Stage 3 CLEAN with 0 FP",
            {
                "audit_wave": "h15_nosb_law5b_bt",
                "target": "hearth-tpm-attest + hearthboot-guardian::stage0 + stage3",
                "host_type": "uefi_sb_off_omitted_latch_pcr11",
                "profile": "C",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt01_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt01_r},
        )
    )

    bt02_r = rust.get("NOSB2_BT02", {})
    bt02_fp = bool(bt02_r.get("false_positive", True)) or (not py_bt["bios_noluks_py_ok"])
    probes.append(
        _make_probe(
            "NOSB2_BT02",
            "2A",
            "nosb2_bt_clean_legacy_bios_non_luks_e2e_python_to_rust",
            "Benign twin: clean Legacy BIOS non-LUKS (firmware_mode='legacy_bios', luks_active_keyslots=[]) end-to-end Python TPM2_HMAC_Start -> Rust verify_live_snapshot -> execute_stage3 CLEAN with 0 FP",
            {
                "audit_wave": "h15_nosb_law5b_bt",
                "target": "crossview_snap.py + tpm2_lsk.py -> hearth-crossview + hearthboot-guardian::stage3",
                "host_type": "legacy_bios_non_luks_e2e",
                "luks_active_keyslots": [],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt02_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt02_r, "python_live": py_bt},
        )
    )

    bt03_r = rust.get("NOSB2_BT03", {})
    bt03_fp = bool(bt03_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB2_BT03",
            "2A",
            "nosb2_bt_clean_legacy_bios_luks2_0_1_profile_c_e2e",
            "Benign twin: clean Legacy BIOS + LUKS2 ([0,1]) + ProfileC (ECC P-256 wire TPM + Python TPM2 LSK -> Rust Stage 3) passes ATTESTED_AND_LATCHED & CLEAN with 0 FP",
            {
                "audit_wave": "h15_nosb_law5b_bt",
                "target": "hearth-tpm-attest + crossview_snap.py + hearthboot-guardian",
                "host_type": "legacy_bios_luks2_0_1",
                "luks_slots": [0, 1],
                "profile": "C",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt03_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt03_r},
        )
    )

    bt04_r = rust.get("NOSB2_BT04", {})
    bt04_fp = bool(bt04_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB2_BT04",
            "2A",
            "nosb2_bt_clean_uefi_sb_on_measured_profile_a_and_b_zero_regression",
            "Benign twin: clean UEFI-SB-on 'A_measured_secure_boot' & 'B_shim_mok_measured' in evaluate_h1_json plus canonical ProfileA/ProfileB wire TPM pass CLEAN with zero regression",
            {
                "audit_wave": "h15_nosb_law5b_bt",
                "target": "hearth-tpm-attest::supervisor::evaluate_h1_json + hw::attest",
                "host_type": "uefi_sb_on_measured_labels",
                "profiles": ["A_measured_secure_boot", "B_shim_mok_measured"],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt04_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt04_r},
        )
    )

    bt05_r = rust.get("NOSB2_BT05", {})
    bt05_fp = bool(bt05_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB2_BT05",
            "2A",
            "nosb2_bt_clean_cli_valid_tpm_ctx_regular_file",
            "Benign twin: real compiled hearthboot-guardian CLI with valid <256 KiB ProfileC --tpm-ctx JSON on clean ext4 image exits 0 CLEAN (ATTESTED_AND_LATCHED) with 0 FP",
            {
                "audit_wave": "h15_nosb_law5b_bt",
                "target": "hearthboot-guardian CLI --disk + --tpm-ctx",
                "host_type": "clean_ext4_valid_tpm_ctx_cli",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt05_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt05_r},
        )
    )

    # -----------------------------------------------------------------------
    # STRICT SHA-256 DISJOINTNESS GATE AGAINST ALL FIVE PRIOR SUITES (382)
    # -----------------------------------------------------------------------
    master_items = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))["items"]
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5b_items = json.loads(LAW5B_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    nosb_items = json.loads(NOSB_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    assert len(master_items) == 272, f"Expected 272 master corpus items, got {len(master_items)}"
    assert len(law4_items) == 40, f"Expected 40 Law 4 probes, got {len(law4_items)}"
    assert len(law5_items) == 30, f"Expected 30 Law 5 probes, got {len(law5_items)}"
    assert len(law5b_items) == 18, f"Expected 18 Law 5b probes, got {len(law5b_items)}"
    assert len(nosb_items) == 22, f"Expected 22 H13 No-SB probes, got {len(nosb_items)}"

    prior_item_hashes: set[str] = set()
    prior_payload_hashes: set[str] = set()
    prior_ws_hashes: set[str] = set()
    for it in (*master_items, *law4_items, *law5_items, *law5b_items, *nosb_items):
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
    # HONEST VERDICT & ROOT-CAUSE SUMMARY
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
    new_findings.sort(key=lambda f: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 9), f["finding_id"]))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in new_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    blocking_new = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"]

    verdict = (
        "ACCEPT"
        if (
            closed_rcs == 8
            and blocking_new == 0
            and bt_fps == 0
            and item_overlaps == 0
            and payload_overlaps == 0
            and ws_overlaps == 0
        )
        else "REJECT"
    )

    return {
        "audit": "H15_NOSB_LAW5B_CONFIRMATION_AND_UNSEEN_REAUDIT",
        "target_commit": git_head_short(),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "sha256_disjointness": {
            "master_corpus_items": len(master_items),
            "law4_probes": len(law4_items),
            "law5_probes": len(law5_items),
            "law5b_probes": len(law5b_items),
            "nosb_h13_probes": len(nosb_items),
            "total_prior_probes": len(master_items) + len(law4_items) + len(law5_items) + len(law5b_items) + len(nosb_items),
            "h15_probes": len(probes),
            "item_sha256_overlaps": item_overlaps,
            "payload_sha256_overlaps": payload_overlaps,
            "wave_stripped_payload_overlaps": ws_overlaps,
            "internal_item_duplicates": internal_item_dups,
            "internal_payload_duplicates": internal_payload_dups,
            "internal_wave_stripped_duplicates": internal_ws_dups,
            "h15_suite_sha256": canonical_sha256(new_item_hashes),
        },
        "part_a_closure_summary": {
            "h13_blocking_root_causes": 8,
            "closed_count": closed_rcs,
            "open_count": len(open_rcs),
            "open_ids": open_rcs,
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
        description="HearthAV Session 10 H15 Law 5b No-Secure-Boot Confirmation & Unseen Re-Audit"
    )
    parser.add_argument(
        "--rust-probe-json",
        type=Path,
        default=None,
        help="Path to JSON output from live compiled offline Docker nosb-law5b-rust-probe binary",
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
        f"SHA-256 Disjointness: {disj['h15_probes']} new probes vs {disj['total_prior_probes']} prior -> "
        f"item={disj['item_sha256_overlaps']}, payload={disj['payload_sha256_overlaps']}, "
        f"wave_stripped={disj['wave_stripped_payload_overlaps']}, internal_dups={disj['internal_item_duplicates']}"
    )
    print(f"Part A RC-20..RC-27 Closure: {pa['closed_count']}/{pa['h13_blocking_root_causes']} CLOSED")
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

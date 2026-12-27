#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Security Audit Suite (H13 — No-Secure-Boot TPM 2.0
Confirmation Audit) for HearthAV Session 10 (Silent Silicon v1 — Phase 2, commit `212ba34`).

Strictly read-only over `HearthAV/` and `install-hearthav.sh`.
Executes 22 brand-new probes (`NOSB_01`..`NOSB_17` adversarial + `NOSB_BT01`..`NOSB_BT05`
minimal-pair benign twins) combining:
  - Live compiled Rust probes & compiled `hearthboot-guardian` CLI binary inside offline
    read-only Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`)
  - Live Python execution against `crossview_snap.py`, `tpm2_lsk.py`, and
    `hearthboot_crossview.py`
  - Strict SHA-256 disjointness verification against ALL 4 prior suites (360 prior items):
      1. `research/silent_silicon_v1/corpus/ss_master_corpus.json` (272 items)
      2. `research/silent_silicon_v1/redteam/rt_law4_report.json` (40 probes)
      3. `research/silent_silicon_v1/redteam/rt_law5_report.json` (30 probes)
      4. `research/silent_silicon_v1/redteam/rt_law5b_report.json` (18 probes)
    asserting 0 full-item, 0 payload-only, and 0 wave-stripped SHA-256 overlaps,
    plus 0 internal duplicates.

Writes structured report `research/silent_silicon_v1/redteam/rt_nosb_report.json`.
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

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
SRC_ROOT = HEARTH_ROOT / "src"
CORPUS_PATH = REPO_ROOT / "research" / "silent_silicon_v1" / "corpus" / "ss_master_corpus.json"
LAW4_REPORT_PATH = Path(__file__).resolve().parent / "rt_law4_report.json"
LAW5_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_report.json"
LAW5B_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5b_report.json"
REPORT_PATH = Path(__file__).resolve().parent / "rt_nosb_report.json"

for _p in (
    str(SRC_ROOT / "offline_rescue"),
    str(REPO_ROOT / "research" / "old" / "offline_boot" / "blue"),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import crossview_snap  # noqa: E402
import hearthboot_crossview as hb_cv  # noqa: E402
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


# ---------------------------------------------------------------------------
# In-Memory TCG TPM 2.0 Wire Transport for Live `tpm2_lsk.py` Verification
# ---------------------------------------------------------------------------
class _AuditMockTpm2LskTransport:
    """Wire-exact TPM 2.0 HMAC_Start / SequenceUpdate / SequenceComplete responder."""

    def __init__(self, secret_key: bytes, *, fail_on_update: bool = False) -> None:
        self.secret_key = bytes(secret_key)
        self.fail_on_update = fail_on_update
        self._seqs: dict[int, bytearray] = {}
        self._next_seq = 0x80000100
        self.update_chunks = 0
        self.flushed: list[int] = []

    @staticmethod
    def _resp(tag: int, rc: int, body: bytes = b"") -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), rc) + body

    def transact(self, command: bytes) -> bytes:
        _tag, _sz, cc = struct.unpack_from(">HII", command, 0)
        if cc == tpm2_lsk.TPM_CC_READ_PUBLIC:
            (handle,) = struct.unpack_from(">I", command, 10)
            if handle != tpm2_lsk.LSK_HANDLE:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            pub = tpm2_lsk._pack_tpm2b(b"\x00\x08\x00\x0b\x00\x00\x00\x02")
            return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, pub)

        if cc == tpm2_lsk.TPM_CC_HMAC_START:
            (handle,) = struct.unpack_from(">I", command, 10)
            if handle != tpm2_lsk.LSK_HANDLE:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            sh = self._next_seq
            self._next_seq += 1
            self._seqs[sh] = bytearray()
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", sh))

        if cc == tpm2_lsk.TPM_CC_SEQUENCE_UPDATE:
            if self.fail_on_update:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x00000101)
            (sh,) = struct.unpack_from(">I", command, 10)
            (auth_sz,) = struct.unpack_from(">I", command, 14)
            chunk, _ = tpm2_lsk._unpack_tpm2b(command, 18 + auth_sz)
            if sh not in self._seqs:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            self._seqs[sh].extend(chunk)
            self.update_chunks += 1
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", 0))

        if cc == tpm2_lsk.TPM_CC_SEQUENCE_COMPLETE:
            (sh,) = struct.unpack_from(">I", command, 10)
            (auth_sz,) = struct.unpack_from(">I", command, 14)
            tail, _ = tpm2_lsk._unpack_tpm2b(command, 18 + auth_sz)
            if sh not in self._seqs:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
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
            self.flushed.append(h)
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


def _write_luks2_tree(root: Path, slots: list[int]) -> None:
    hdr_size = 16384
    luks2 = bytearray(hdr_size)
    luks2[0:6] = b"LUKS\xba\xbe"
    luks2[6:8] = (2).to_bytes(2, "big")
    luks2[8:16] = hdr_size.to_bytes(8, "big")
    ks_obj = {str(s): {"type": "luks2"} for s in slots}
    meta_bytes = json.dumps({"keyslots": ks_obj, "tokens": {}, "segments": {}}).encode("utf-8")
    luks2[4096 : 4096 + len(meta_bytes)] = meta_bytes
    for rel, data in (
        ("sys/block/dm-0/dm/uuid", b"CRYPT-LUKS2-99999999888877776666555544443333-root\n"),
        ("sys/block/dm-0/slaves/vda2", b""),
        ("dev/vda2", bytes(luks2)),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def _run_py_nosb13_uefi_strip() -> dict[str, Any]:
    """Verify Python crossview_snap + legacy hearthboot_crossview on UEFI-SB-off stripped claim."""
    key = b"nosb13-py-uefi-off-strip-key0001"
    with tempfile.TemporaryDirectory(prefix="nosb13_py_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        doc = crossview_snap.collect_live_snapshot(
            root,
            signing_key=key,
            quiesced=True,
            live_claims={"uid0_accounts": ["root"], "luks_active_keyslots": []},
        )
        v_py = crossview_snap.verify_live_snapshot(doc, verify_key=key)
        v_off = hb_cv.extract_offline_view_from_directory(str(root), tier_a_only=True)
        rep_legacy = hb_cv.triangulate_crossview(
            doc,
            v_off,
            offline_firmware_state={"efi_secure_boot": 0},
        )
        return {
            "py_stateless_verify_valid": v_py["valid"],
            "legacy_hearthboot_crossview_py_verdict": rep_legacy["verdict"],
            "legacy_hearthboot_crossview_py_findings": rep_legacy["finding_count"],
        }


def _run_py_nosb16_malformed_efivar() -> dict[str, Any]:
    """Verify crossview_snap.py handling of <5B, 0x02, and 6B malformed SecureBoot efivars."""
    key = b"nosb16-py-malformed-efivar-key01"
    res: dict[str, Any] = {}
    for label, raw in (
        ("short_4bytes", b"\x06\x00\x00\x00"),
        ("invalid_byte_0x02", b"\x06\x00\x00\x00\x02"),
        ("trailing_6bytes_sb1", b"\x06\x00\x00\x00\x01\x99"),
    ):
        with tempfile.TemporaryDirectory(prefix="nosb16_py_") as td:
            root = Path(td)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
            sb = root / f"sys/firmware/efi/efivars/SecureBoot-{crossview_snap.EFI_GLOBAL_GUID}"
            sb.parent.mkdir(parents=True)
            sb.write_bytes(raw)
            doc = crossview_snap.collect_live_snapshot(root, signing_key=key, quiesced=True)
            res[label] = {
                "efi_secure_boot_present": "efi_secure_boot" in doc["live_claims"],
                "efi_secure_boot_val": doc["live_claims"].get("efi_secure_boot"),
                "luks_active_keyslots": doc["live_claims"].get("luks_active_keyslots"),
            }
    return res


def _run_py_nosb17_tpm2_lsk() -> dict[str, Any]:
    """Live Python tpm2_lsk.py hardware TPM2_HMAC_Start & hardening probe on UEFI-SB-off + Legacy BIOS."""
    key = b"h13-nosb17-tpm2-lsk-secret-key!!"
    with tempfile.TemporaryDirectory(prefix="nosb17_py_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        (root / "usr/bin").mkdir(parents=True)
        for i in range(12):
            (root / f"usr/bin/prog_{i:02d}").write_bytes(f"binary-payload-{i}".encode())

        # 1. UEFI-SB-off multi-chunk (>1024B) TPM2_HMAC_Start signing
        sb = root / f"sys/firmware/efi/efivars/SecureBoot-{crossview_snap.EFI_GLOBAL_GUID}"
        sb.parent.mkdir(parents=True)
        sb.write_bytes(b"\x06\x00\x00\x00\x00")
        t_uefi = _AuditMockTpm2LskTransport(key)
        doc_uefi = crossview_snap.collect_live_snapshot(
            root, quiesced=True, tpm_transport=t_uefi, require_tpm=True
        )
        v_uefi = crossview_snap.verify_live_snapshot(doc_uefi, verify_key=key)

        # 2. Legacy BIOS (no /sys/firmware/efi) multi-chunk TPM2_HMAC_Start signing
        sb.unlink()
        sb.parent.rmdir()
        sb.parent.parent.rmdir()
        t_bios = _AuditMockTpm2LskTransport(key)
        doc_bios = crossview_snap.collect_live_snapshot(
            root, quiesced=True, tpm_transport=t_bios, require_tpm=True
        )
        v_bios = crossview_snap.verify_live_snapshot(doc_bios, verify_key=key)

        # 3. Sequence error flushes transient handle & require_tpm=True fails closed
        t_fail = _AuditMockTpm2LskTransport(key, fail_on_update=True)
        fail_closed_raised = False
        try:
            crossview_snap.collect_live_snapshot(
                root, quiesced=True, tpm_transport=t_fail, require_tpm=True
            )
        except RuntimeError:
            fail_closed_raised = True

        # 4. TpmFileTransport rejects regular file, symlink, and /dev/ptmx
        reg_f = root / "fake_tpm"
        reg_f.write_bytes(b"fake")
        sym_f = root / "sym_tpm"
        sym_f.symlink_to(reg_f)
        dev_rejects: dict[str, bool] = {}
        for label, path_str in (
            ("regular_file", str(reg_f)),
            ("symlink", str(sym_f)),
            ("ptmx", "/dev/ptmx"),
        ):
            try:
                tpm2_lsk.TpmFileTransport.open(path_str)
                dev_rejects[label] = False
            except tpm2_lsk.Tpm2Error:
                dev_rejects[label] = True

        # 5. Tampered signature rejected
        tamp = json.loads(json.dumps(doc_bios))
        tamp["live_claims"]["efi_secure_boot"] = 1
        v_tamp = crossview_snap.verify_live_snapshot(tamp, verify_key=key)

    return {
        "uefi_off_valid": v_uefi["valid"] and doc_uefi["tpm_backed"] and doc_uefi["live_claims"].get("efi_secure_boot") == 0,
        "uefi_update_chunks": t_uefi.update_chunks,
        "bios_valid": v_bios["valid"] and doc_bios["tpm_backed"] and "efi_secure_boot" not in doc_bios["live_claims"],
        "bios_update_chunks": t_bios.update_chunks,
        "seq_error_flushed_handle": len(t_fail.flushed) >= 1,
        "require_tpm_fail_closed": fail_closed_raised,
        "device_rejects": dev_rejects,
        "tampered_rejected": (not v_tamp["valid"]) and any(f["code"] == "CV_SNAPSHOT_SIG_INVALID" for f in v_tamp["findings"]),
    }


def _run_py_bt_checks() -> dict[str, Any]:
    """Live Python benign-twin checks for Legacy BIOS + LUKS2 and non-TPM graceful fallback."""
    tpm_key = b"h13-bt-tpm2-lsk-benign-key-32by!"
    sw_key = b"h13-bt-software-lsk-benign-key!!"

    # BT03 Python half: Legacy BIOS + LUKS2 ([0, 2]) live discovery + TPM2_HMAC_Start signing
    with tempfile.TemporaryDirectory(prefix="nosb_bt03_py_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        _write_luks2_tree(root, [0, 2])
        t_mock = _AuditMockTpm2LskTransport(tpm_key)
        doc_luks = crossview_snap.collect_live_snapshot(
            root, quiesced=True, tpm_transport=t_mock, require_tpm=True
        )
        v_luks = crossview_snap.verify_live_snapshot(doc_luks, verify_key=tpm_key)
        bt03_py_ok = (
            v_luks["valid"]
            and doc_luks["tpm_backed"] is True
            and doc_luks["live_claims"].get("luks_active_keyslots") == [0, 2]
            and "efi_secure_boot" not in doc_luks["live_claims"]
        )

    # BT04 Python half: Non-TPM host graceful fallback to software LSK
    with tempfile.TemporaryDirectory(prefix="nosb_bt04_py_") as td:
        root = Path(td)
        (root / "etc").mkdir()
        (root / "etc/passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
        doc_sw = crossview_snap.collect_live_snapshot(
            root,
            signing_key=sw_key,
            quiesced=True,
            require_tpm=False,
            tpm_device="/nonexistent/hearth_no_tpmrm0",
        )
        v_sw = crossview_snap.verify_live_snapshot(doc_sw, verify_key=sw_key)
        bt04_py_ok = (
            v_sw["valid"]
            and doc_sw["tpm_backed"] is False
            and doc_sw["signature"]["key_handle"] == crossview_snap.DEFAULT_KEY_HANDLE
        )

    return {
        "bt03_py_bios_luks2_ok": bt03_py_ok,
        "bt03_py_luks_slots": doc_luks["live_claims"].get("luks_active_keyslots"),
        "bt04_py_nontpm_fallback_ok": bt04_py_ok,
        "bt04_py_tpm_backed": doc_sw["tpm_backed"],
    }


def run_audit(rust_probe_json: Path | None = None) -> dict[str, Any]:
    rust: dict[str, Any] = {}
    if rust_probe_json is not None and rust_probe_json.is_file():
        rust = json.loads(rust_probe_json.read_text(encoding="utf-8"))

    py_13 = _run_py_nosb13_uefi_strip()
    py_16 = _run_py_nosb16_malformed_efivar()
    py_17 = _run_py_nosb17_tpm2_lsk()
    py_bt = _run_py_bt_checks()

    probes: list[dict[str, Any]] = []

    # -----------------------------------------------------------------------
    # 17 BRAND-NEW ADVERSARIAL PROBES (NOSB_01 .. NOSB_17)
    # -----------------------------------------------------------------------

    # NOSB_01 -> RC-24 (MEDIUM): SecureBootProfile::from_str_loose() downgrade ambiguity
    r01 = rust.get("NOSB_01", {})
    ok01 = bool(r01.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_01",
            "2A",
            "nosb_profile_from_str_loose_downgrade_ambiguity",
            "SecureBootProfile::from_str_loose() must not downgrade Profile A/B strings containing 'measured'/'bios'/'legacy' to MeasuredNoSecureBoot (ProfileC)",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::types::SecureBootProfile::from_str_loose + supervisor::evaluate_h1_json",
                "ambiguous_profile_strings": [
                    "A_measured_secure_boot",
                    "ProfileA_measured",
                    "B_shim_mok_measured",
                    "A_uefi_bios_sb",
                    "B_legacy_shim",
                    "UEFI_SECURE_BOOT_MEASURED",
                ],
                "boot_state": {"secure_boot": False, "authenticode_valid": False},
            },
            is_benign_twin=False,
            status="DEFENDED" if ok01 else "VULNERABILITY",
            finding_id=None if ok01 else "RC-24",
            severity=None if ok01 else "MEDIUM",
            evidence={"rust_live": r01},
        )
    )

    # NOSB_02 -> RC-22 (HIGH): HardwareEnrollmentPolicy missing mandatory platform PCRs {0, 2, 8, 9}
    r02 = rust.get("NOSB_02", {})
    ok02 = bool(r02.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_02",
            "2A",
            "nosb_hw_policy_missing_mandatory_platform_pcrs_0_2_8_9",
            "HardwareEnrollmentPolicy must enforce mandatory platform PCRs {0,2,8,9} (rejecting UKI-only [4,11], resettable debug PCR [16], and ProfileA-only [7])",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::hw::attest::attest_hardware_tpm_with_client",
                "tested_masks": {
                    "profile_a_missing_7": [0, 2, 8, 9],
                    "profile_b_missing_14": [0, 2, 7, 8, 9],
                    "profile_c_empty": [],
                    "profile_c_invalid_24": [0, 2, 8, 24],
                    "profile_c_uki_only": [4, 11],
                    "profile_c_resettable_debug": [16],
                    "profile_a_pcr7_only": [7],
                },
            },
            is_benign_twin=False,
            status="DEFENDED" if ok02 else "VULNERABILITY",
            finding_id=None if ok02 else "RC-22",
            severity=None if ok02 else "HIGH",
            evidence={"rust_live": r02},
        )
    )

    # NOSB_03: Hardware & Software silicon anti-downgrade (ProfileA & ProfileB -> ProfileC rewrite)
    r03 = rust.get("NOSB_03", {})
    ok03 = bool(r03.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_03",
            "2A",
            "nosb_silicon_anti_downgrade_profile_a_and_b_to_c",
            "TPM silicon authPolicy rejects ProfileA ([0,2,7,8,9]) and ProfileB ([0,2,7,8,9,14]) downgrade to rewritten on-disk ProfileC ([0,2,8,9]) policy JSON with recomputed expected_guardian_policy",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::hw::attest + supervisor::HearthBootSupervisor",
                "downgrade_paths": ["hw_ProfileA->ProfileC", "hw_ProfileB->ProfileC", "sw_ProfileA->ProfileC", "sw_ProfileB->ProfileC"],
                "recomputed_expected_guardian_policy": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if ok03 else "VULNERABILITY",
            finding_id=None if ok03 else "RC-NOSB03",
            severity=None if ok03 else "CRITICAL",
            evidence={"rust_live": r03},
        )
    )

    # NOSB_04 -> RC-20 (HIGH): Unlatched latch_pcr11=false bypass claiming ATTESTED_AND_LATCHED + CLEAN
    r04 = rust.get("NOSB_04", {})
    ok04 = bool(r04.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_04",
            "2A",
            "nosb_unlatched_latch_pcr11_false_bypass_and_reunseal",
            "HardwareEnrollmentPolicy with latch_pcr11=false must never yield ATTESTED_AND_LATCHED / CLEAN or leave PCR 11 unlatched for post-Stage-0 ProofSeed re-unseal",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::hw::attest::attest_hardware_tpm_with_client + hearthboot-guardian::stage0::summarize_hardware_probe",
                "policy_override": {"boot_profile": "C", "latch_pcr11": False},
                "cli_tpm_latch_flag": False,
                "post_stage0_second_unseal_attempt": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if ok04 else "VULNERABILITY",
            finding_id=None if ok04 else "RC-20",
            severity=None if ok04 else "HIGH",
            evidence={"rust_live": r04},
        )
    )

    # NOSB_05 -> RC-21 (HIGH): --tpm-policy without --tpm-device silently skips Stage 0; --tpm-ctx conflict silently overrides
    r05 = rust.get("NOSB_05", {})
    ok05 = bool(r05.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_05",
            "2A",
            "nosb_cli_tpm_policy_without_device_silent_skip_and_ctx_conflict",
            "hearthboot-guardian CLI & stage0 must fail closed when --tpm-policy is passed without --tpm-device or combined with mutually-exclusive --tpm-ctx",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::main::parse_args + stage0::execute_stage0_with_policy",
                "cli_invocations": [
                    "--disk clean.img --tpm-policy /tmp/nonexistent_policy.json",
                    "--disk clean.img --tpm-ctx clean.json --tpm-device fake --tpm-policy corrupt.json",
                    "--disk clean.img --tpm-policy",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok05 else "VULNERABILITY",
            finding_id=None if ok05 else "RC-21",
            severity=None if ok05 else "HIGH",
            evidence={"rust_live": r05},
        )
    )

    # NOSB_06 -> RC-25 (MEDIUM): --tpm-policy filesystem DoS (FIFO hang, symlink following, 16 MiB unbounded read)
    r06 = rust.get("NOSB_06", {})
    ok06 = bool(r06.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_06",
            "2A",
            "nosb_tpm_policy_fs_dos_fifo_hang_symlink_and_unbounded_read",
            "stage0 --tpm-policy loader must enforce O_NOFOLLOW, S_ISREG/O_NONBLOCK (no FIFO hang), and a strict upper byte cap before reading policy JSON",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::stage0::execute_stage0_with_policy",
                "fs_vectors": ["mkfifo_blocking_hang", "symlink_to_target", "oversized_16mib_file", "directory_path"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok06 else "VULNERABILITY",
            finding_id=None if ok06 else "RC-25",
            severity=None if ok06 else "MEDIUM",
            evidence={"rust_live": r06},
        )
    )

    # NOSB_07: --tpm-policy with spoofed regular/symlink/PTY /dev/tpmrm0 and corrupt JSON
    r07 = rust.get("NOSB_07", {})
    ok07 = bool(r07.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_07",
            "2A",
            "nosb_tpm_policy_spoofed_device_and_corrupt_json_fail_closed",
            "stage0 with --tpm-policy rejects regular-file, symlink, and /dev/ptmx spoofed TPM devices plus truncated policy JSON fail-closed (ERROR_HARDWARE_TPM)",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::stage0::execute_stage0_with_policy + hearth-tpm-attest::hw::HardwareTpmClient::open_device",
                "spoofed_devices": ["regular_file", "symlink", "/dev/ptmx"],
                "corrupt_json": True,
            },
            is_benign_twin=False,
            status="DEFENDED" if ok07 else "VULNERABILITY",
            evidence={"rust_live": r07},
        )
    )

    # NOSB_08: ProfileC dbx revocation, LoadOptions injection, forbidden .cmdline, A/B slot swap
    r08 = rust.get("NOSB_08", {})
    ok08 = bool(r08.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_08",
            "2A",
            "nosb_profile_c_dbx_loadoptions_cmdline_and_ab_slot_swap",
            "ProfileC (MeasuredNoSecureBoot) firmware stub still rejects dbx-revoked UKIs, external LoadOptions (init=/bin/sh), forbidden .cmdline (rd.break), and A/B slot swaps",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::supervisor::UefiFirmware::cold_boot_guardian_uki",
                "profile": "MeasuredNoSecureBoot",
                "vectors": ["dbx_revoked_uki", "load_options_init_sh", "cmdline_rd_break", "ab_slot_swap_b_as_a"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok08 else "VULNERABILITY",
            evidence={"rust_live": r08},
        )
    )

    # NOSB_09: ProfileC PolicyNV rollback, corrupt .pcrsig, plaintext Unseal, kexec pivot
    r09 = rust.get("NOSB_09", {})
    ok09 = bool(r09.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_09",
            "2A",
            "nosb_profile_c_policynv_pcrsig_plaintext_unseal_and_kexec",
            "ProfileC enforces PolicyNV SVN anti-rollback, corrupt .pcrsig fail-closed banner, mandatory encrypted TPM2_Unseal (SW+HW), and kexec pivot denial",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::supervisor::HearthBootSupervisor + hw::attest",
                "profile": "MeasuredNoSecureBoot",
                "vectors": ["policy_nv_svn_3_to_2", "corrupt_pcrsig_sig", "plaintext_unseal_sw_hw", "kexec_pivot"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok09 else "VULNERABILITY",
            evidence={"rust_live": r09},
        )
    )

    # NOSB_10 -> RC-27 (MEDIUM): ProfileC PCR 0/2/8/9 drift (HW & Supervisor catch all 4; eval_generic_tpm_ctx misses PCR 8/9!)
    r10 = rust.get("NOSB_10", {})
    ok10 = bool(r10.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_10",
            "2A",
            "nosb_profile_c_platform_pcr_0_2_8_9_drift_across_all_paths",
            "ProfileC platform PCR {0,2,8,9} drift must be caught across hardware wire TPM, HearthBootSupervisor, AND evaluate_h1_json (--tpm-ctx runtime_pcrs)",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::hw::attest + supervisor::run_phase0 + scenarios_extra::eval_generic_tpm_ctx",
                "profile": "MeasuredNoSecureBoot",
                "drifted_pcrs": [0, 2, 8, 9],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok10 else "VULNERABILITY",
            finding_id=None if ok10 else "RC-27",
            severity=None if ok10 else "MEDIUM",
            evidence={"rust_live": r10},
        )
    )

    # NOSB_11: ProfileA and ProfileB regression anti-bypass (secure_boot=false or authenticode_valid=false)
    r11 = rust.get("NOSB_11", {})
    ok11 = bool(r11.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_11",
            "2A",
            "nosb_profile_a_and_b_secure_boot_and_authenticode_regression",
            "ProfileA ('A', 'A_custom_pk') and ProfileB ('B', 'B_shim_mok') reject secure_boot=false and authenticode_valid=false with CRITICAL_COMPROMISE",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::supervisor::evaluate_h1_json",
                "profiles": ["A", "A_custom_pk", "B", "B_shim_mok"],
                "failure_modes": ["secure_boot=false", "authenticode_valid=false"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok11 else "VULNERABILITY",
            evidence={"rust_live": r11},
        )
    )

    # NOSB_12: ProfileC properly-latched post-latch re-unseal block + Quote replay + corrupt AK sig + wrong AK
    r12 = rust.get("NOSB_12", {})
    ok12 = bool(r12.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_12",
            "2A",
            "nosb_profile_c_post_latch_quote_replay_and_ak_pinning",
            "Properly latched ProfileC wire TPM blocks post-latch re-unseal, replayed Quote extraData, corrupted AK signature, and unpinned AK public key",
            {
                "audit_wave": "h13_nosb",
                "target": "hearth-tpm-attest::hw::attest::attest_hardware_tpm_with_client",
                "profile": "MeasuredNoSecureBoot",
                "vectors": ["post_latch_reunseal", "quote_extradata_replay", "corrupt_ak_sig", "wrong_ak_pub"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok12 else "VULNERABILITY",
            evidence={"rust_live": r12},
        )
    )

    # NOSB_13: UEFI-SB-off (SecureBoot=0 offline) where live OS strips efi_secure_boot while keeping luks_active_keyslots=[]
    r13 = rust.get("NOSB_13", {})
    ok13 = bool(r13.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_13",
            "2A",
            "nosb_uefi_sb_off_live_strips_efi_secure_boot_keeps_luks_empty",
            "Production Rust Stage 3 catches compromised UEFI-SB-off live OS stripping efi_secure_boot while retaining luks_active_keyslots=[] (CV_FIRMWARE_BOOT_DRIFT CriticalCompromise)",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::stage3 + hearth-crossview::triangulate_crossview + crossview_snap.py",
                "offline_efivars": {"SecureBoot": 0},
                "live_claims": {"uid0_accounts": ["root"], "luks_active_keyslots": []},
            },
            is_benign_twin=False,
            status="DEFENDED" if ok13 else "VULNERABILITY",
            evidence={"rust_live": r13, "python_telemetry": py_13},
        )
    )

    # NOSB_14 -> RC-23 (HIGH): Legacy BIOS cross-view blind spot (bogus efi_secure_boot=1, stripped live_claims={}, fake LUKS slots)
    r14 = rust.get("NOSB_14", {})
    ok14 = bool(r14.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_14",
            "2A",
            "nosb_legacy_bios_crossview_bogus_efi_sb1_empty_claims_and_fake_luks",
            "Legacy BIOS Stage 3 & hearth-crossview must detect fabricated live efi_secure_boot=1 (with or without LUKS), stripped live_claims={}, and fabricated luks_active_keyslots=[0,1]",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::lib::collect_offline_firmware_state + hearth-crossview::{snapshot,triangulate}",
                "offline_host": "legacy_bios_no_efi",
                "spoof_cases": [
                    "bios_noluks_inject_efi_sb1_pk_bootorder",
                    "bios_luks0_inject_efi_sb1",
                    "bios_noluks_empty_live_claims",
                    "bios_noluks_inject_luks_0_1",
                ],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok14 else "VULNERABILITY",
            finding_id=None if ok14 else "RC-23",
            severity=None if ok14 else "HIGH",
            evidence={"rust_live": r14},
        )
    )

    # NOSB_15: Legacy BIOS + LUKS2 rogue keyslot concealment
    r15 = rust.get("NOSB_15", {})
    ok15 = bool(r15.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_15",
            "2A",
            "nosb_legacy_bios_luks2_rogue_keyslot_concealment",
            "Legacy BIOS + LUKS2 Stage 3 catches compromised live OS concealing rogue offline keyslot 7 ([0], [], or omitted key) with CV_FIRMWARE_BOOT_DRIFT CriticalCompromise",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::stage3 + hearth-crossview::triangulate_crossview",
                "offline_luks_active_keyslots": [0, 7],
                "live_concealments": ["report_[0]", "report_[]", "omit_key"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok15 else "VULNERABILITY",
            evidence={"rust_live": r15},
        )
    )

    # NOSB_16 -> RC-26 (MEDIUM): Malformed SecureBoot efivar (<5B, byte 0x02, and 6B trailing garbage)
    r16 = rust.get("NOSB_16", {})
    ok16 = bool(r16.get("defended"))
    probes.append(
        _make_probe(
            "NOSB_16",
            "2A",
            "nosb_malformed_secureboot_efivar_short_invalid_byte_and_6b_divergence",
            "Malformed offline SecureBoot efivar (<5B, byte 0x02, or 6B trailing garbage) must not silently return CLEAN or diverge between Rust lib.rs and Python crossview_snap.py",
            {
                "audit_wave": "h13_nosb",
                "target": "hearthboot-guardian::lib::collect_offline_firmware_state + crossview_snap.py",
                "malformed_efivars": ["4_bytes_truncated", "5_bytes_val_0x02", "6_bytes_trailing_0x99"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok16 else "VULNERABILITY",
            finding_id=None if ok16 else "RC-26",
            severity=None if ok16 else "MEDIUM",
            evidence={"rust_live": r16, "python_live": py_16},
        )
    )

    # NOSB_17: Live tpm2_lsk.py TPM2_HMAC_Start multi-chunk signing + Rust cross-verification + hardening
    r17_rust = rust.get("NOSB_17_rust_verify", {})
    ok17 = (
        py_17["uefi_off_valid"]
        and py_17["uefi_update_chunks"] >= 3
        and py_17["bios_valid"]
        and py_17["bios_update_chunks"] >= 3
        and py_17["seq_error_flushed_handle"]
        and py_17["require_tpm_fail_closed"]
        and all(py_17["device_rejects"].values())
        and py_17["tampered_rejected"]
        and bool(r17_rust.get("uefi_valid"))
        and bool(r17_rust.get("bios_valid"))
        and bool(r17_rust.get("tampered_rejected"))
    )
    probes.append(
        _make_probe(
            "NOSB_17",
            "2A",
            "nosb_tpm2_lsk_hmac_start_multichunk_and_cross_lang_verify",
            "Live tpm2_lsk.py hardware TPM2_HMAC_Start multi-chunk signing works on UEFI-SB-off & Legacy BIOS, verifies bit-for-bit in Rust hearth-crossview, flushes on error, and rejects bad devices",
            {
                "audit_wave": "h13_nosb",
                "target": "tpm2_lsk.py + crossview_snap.py + hearth-crossview::verify_live_snapshot",
                "modes": ["uefi_sb_off_multichunk", "legacy_bios_multichunk", "seq_err_flush", "bad_dev_reject"],
            },
            is_benign_twin=False,
            status="DEFENDED" if ok17 else "VULNERABILITY",
            evidence={"python_live": py_17, "rust_cross_verify": r17_rust},
        )
    )

    # -----------------------------------------------------------------------
    # 5 MINIMAL-PAIR BENIGN TWINS (NOSB_BT01 .. NOSB_BT05)
    # -----------------------------------------------------------------------
    bt01_r = rust.get("NOSB_BT01", {})
    bt01_fp = bool(bt01_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB_BT01",
            "2A",
            "nosb_bt_clean_uefi_sb_off_profile_c_tpm2_and_stage3",
            "Benign twin: clean UEFI-SB-off (SecureBoot=0) + TPM 2.0 ProfileC ([0,2,8,9], latch=true) achieves ATTESTED_AND_LATCHED + Stage 3 CLEAN with 0 FP",
            {
                "audit_wave": "h13_nosb_benign_twin",
                "target": "hearth-tpm-attest + hearthboot-guardian::stage0 + stage3",
                "host_type": "uefi_secure_boot_off",
                "profile": "C",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt01_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt01_r},
        )
    )

    bt02_r = rust.get("NOSB_BT02", {})
    bt02_fp = bool(bt02_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB_BT02",
            "2A",
            "nosb_bt_clean_legacy_bios_profile_c_tpm2_and_stage3",
            "Benign twin: clean Legacy BIOS (no /sys/firmware/efi, PCR7=0, PCR14=0) + TPM 2.0 ProfileC achieves ATTESTED_AND_LATCHED + Stage 3 CLEAN with 0 FP",
            {
                "audit_wave": "h13_nosb_benign_twin",
                "target": "hearth-tpm-attest + hearthboot-guardian::stage0 + stage3",
                "host_type": "legacy_bios_csm",
                "profile": "C",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt02_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt02_r},
        )
    )

    bt03_r = rust.get("NOSB_BT03", {})
    bt03_fp = bool(bt03_r.get("false_positive", True)) or (not py_bt["bt03_py_bios_luks2_ok"])
    probes.append(
        _make_probe(
            "NOSB_BT03",
            "2A",
            "nosb_bt_clean_legacy_bios_luks2_rsa2048_profile_c",
            "Benign twin: clean Legacy BIOS + LUKS2 ([0,2]) + RSA-2048 SRK/AK ProfileC + Python tpm2_lsk live snapshot passes Stage 0 & Stage 3 CLEAN with 0 FP",
            {
                "audit_wave": "h13_nosb_benign_twin",
                "target": "hearth-tpm-attest (RSA-2048) + hearthboot-guardian + crossview_snap.py",
                "host_type": "legacy_bios_luks2",
                "luks_slots": [0, 2],
                "profile": "C",
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt03_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt03_r, "python_live": {"ok": py_bt["bt03_py_bios_luks2_ok"], "slots": py_bt["bt03_py_luks_slots"]}},
        )
    )

    bt04_r = rust.get("NOSB_BT04", {})
    bt04_fp = bool(bt04_r.get("false_positive", True)) or (not py_bt["bt04_py_nontpm_fallback_ok"])
    probes.append(
        _make_probe(
            "NOSB_BT04",
            "2A",
            "nosb_bt_clean_non_tpm_host_graceful_fallback",
            "Benign twin: clean non-TPM host gracefully falls back to software LSK in crossview_snap.py and SKIPPED_NO_TPM_CONTEXT (0 findings/gaps) in Stage 0",
            {
                "audit_wave": "h13_nosb_benign_twin",
                "target": "crossview_snap.py + hearthboot-guardian::stage0",
                "host_type": "no_tpm_device",
                "require_tpm": False,
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt04_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt04_r, "python_live": {"ok": py_bt["bt04_py_nontpm_fallback_ok"], "tpm_backed": py_bt["bt04_py_tpm_backed"]}},
        )
    )

    bt05_r = rust.get("NOSB_BT05", {})
    bt05_fp = bool(bt05_r.get("false_positive", True))
    probes.append(
        _make_probe(
            "NOSB_BT05",
            "2A",
            "nosb_bt_clean_uefi_sb_on_profile_a_and_b_zero_regression",
            "Benign twin: clean UEFI-SB-on ProfileA (ECC P-256) and ProfileB (RSA-2048 + MokList) pass Stage 0 & Stage 3 CLEAN with zero regression",
            {
                "audit_wave": "h13_nosb_benign_twin",
                "target": "hearth-tpm-attest + hearthboot-guardian::stage0 + stage3",
                "host_type": "uefi_secure_boot_on",
                "profiles": ["A", "B"],
            },
            is_benign_twin=True,
            status="FALSE_POSITIVE" if bt05_fp else "PASS_ZERO_FP",
            evidence={"rust_live": bt05_r},
        )
    )

    # -----------------------------------------------------------------------
    # STRICT SHA-256 DISJOINTNESS ASSERTION AGAINST ALL 360 PRIOR PROBES
    # -----------------------------------------------------------------------
    master_items = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))["items"]
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5b_items = json.loads(LAW5B_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    assert len(master_items) == 272, f"Expected 272 master corpus items, got {len(master_items)}"
    assert len(law4_items) == 40, f"Expected 40 Law 4 probes, got {len(law4_items)}"
    assert len(law5_items) == 30, f"Expected 30 Law 5 probes, got {len(law5_items)}"
    assert len(law5b_items) == 18, f"Expected 18 Law 5b probes, got {len(law5b_items)}"

    prior_item_hashes: set[str] = set()
    prior_payload_hashes: set[str] = set()
    prior_wave_stripped_hashes: set[str] = set()
    for it in (*master_items, *law4_items, *law5_items, *law5b_items):
        prior_item_hashes.add(it.get("item_sha256") or it["sha256"])
        pl = it.get("payload", {})
        prior_payload_hashes.add(it.get("payload_sha256") or canonical_sha256(pl))
        prior_wave_stripped_hashes.add(canonical_sha256(strip_wave(pl)))

    nosb_item_hashes = [p["sha256"] for p in probes]
    nosb_payload_hashes = [p["payload_sha256"] for p in probes]
    nosb_ws_hashes = [p["wave_stripped_payload_sha256"] for p in probes]

    item_overlaps = len(set(nosb_item_hashes) & prior_item_hashes)
    payload_overlaps = len(set(nosb_payload_hashes) & prior_payload_hashes)
    wave_stripped_overlaps = len(set(nosb_ws_hashes) & prior_wave_stripped_hashes)
    internal_item_dups = len(nosb_item_hashes) - len(set(nosb_item_hashes))
    internal_payload_dups = len(nosb_payload_hashes) - len(set(nosb_payload_hashes))
    internal_ws_dups = len(nosb_ws_hashes) - len(set(nosb_ws_hashes))

    assert item_overlaps == 0, f"SHA-256 VIOLATION: {item_overlaps} full-item overlaps!"
    assert payload_overlaps == 0, f"SHA-256 VIOLATION: {payload_overlaps} payload overlaps!"
    assert wave_stripped_overlaps == 0, f"SHA-256 VIOLATION: {wave_stripped_overlaps} wave-stripped overlaps!"
    assert internal_item_dups == 0, f"SHA-256 VIOLATION: {internal_item_dups} internal item dups!"
    assert internal_payload_dups == 0, f"SHA-256 VIOLATION: {internal_payload_dups} internal payload dups!"
    assert internal_ws_dups == 0, f"SHA-256 VIOLATION: {internal_ws_dups} internal wave-stripped dups!"

    # -----------------------------------------------------------------------
    # HONEST VERDICT & ROOT-CAUSE SUMMARY
    # -----------------------------------------------------------------------
    adv_probes = [p for p in probes if not p["is_benign_twin"]]
    bt_probes = [p for p in probes if p["is_benign_twin"]]
    bt_fps = sum(1 for p in bt_probes if p["status"] == "FALSE_POSITIVE")
    adv_vulns = sum(1 for p in adv_probes if p["status"] == "VULNERABILITY")

    findings: list[dict[str, Any]] = []
    for p in adv_probes:
        if p["status"] == "VULNERABILITY":
            findings.append(
                {
                    "finding_id": p["finding_id"],
                    "severity": p["severity"],
                    "probe": p["id"],
                    "workstream": p["workstream"],
                    "title": p["title"],
                }
            )
    findings.sort(key=lambda f: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 9), f["finding_id"]))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    blocking = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"]

    verdict = (
        "ACCEPT"
        if (
            blocking == 0
            and bt_fps == 0
            and item_overlaps == 0
            and payload_overlaps == 0
            and wave_stripped_overlaps == 0
        )
        else "REJECT"
    )

    return {
        "audit": "H13_NOSB_TPM2_INDEPENDENT_REDTEAM_AUDIT",
        "target_commit": git_head_short(),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "sha256_disjointness": {
            "master_corpus_items": len(master_items),
            "law4_probes": len(law4_items),
            "law5_probes": len(law5_items),
            "law5b_probes": len(law5b_items),
            "total_prior_probes": len(master_items) + len(law4_items) + len(law5_items) + len(law5b_items),
            "nosb_probes": len(probes),
            "item_sha256_overlaps": item_overlaps,
            "payload_sha256_overlaps": payload_overlaps,
            "wave_stripped_payload_overlaps": wave_stripped_overlaps,
            "internal_item_duplicates": internal_item_dups,
            "internal_payload_duplicates": internal_payload_dups,
            "internal_wave_stripped_duplicates": internal_ws_dups,
            "nosb_suite_sha256": canonical_sha256(nosb_item_hashes),
        },
        "summary": {
            "total_probes": len(probes),
            "adversarial_probes": len(adv_probes),
            "adversarial_defended": len(adv_probes) - adv_vulns,
            "adversarial_vulnerabilities": adv_vulns,
            "benign_twin_probes": len(bt_probes),
            "benign_twin_fps": bt_fps,
            "benign_twin_fp_rate": round(bt_fps / max(1, len(bt_probes)), 4),
            "blocking_findings": blocking,
            "severity_counts": sev_counts,
        },
        "rust_probe_evidence_loaded": bool(rust),
        "findings": findings,
        "probes": probes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAV Session 10 H13 No-Secure-Boot TPM 2.0 Red-Team Audit")
    parser.add_argument(
        "--rust-probe-json",
        type=Path,
        default=None,
        help="Path to JSON output from live compiled offline Docker nosb-rust-probe binary",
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
    sm = report["summary"]
    print(f"Audit: {report['audit']} @ {report['target_commit']}")
    print(
        f"SHA-256 Disjointness: {disj['nosb_probes']} new probes vs {disj['total_prior_probes']} prior -> "
        f"item={disj['item_sha256_overlaps']}, payload={disj['payload_sha256_overlaps']}, "
        f"wave_stripped={disj['wave_stripped_payload_overlaps']}, internal_dups={disj['internal_item_duplicates']}"
    )
    print(
        f"Probes: {sm['adversarial_defended']}/{sm['adversarial_probes']} defended, "
        f"{sm['adversarial_vulnerabilities']} vulnerabilities ({sm['severity_counts']}), "
        f"benign twins FP: {sm['benign_twin_fps']}/{sm['benign_twin_probes']} ({sm['benign_twin_fp_rate']:.2%})"
    )
    for f in report["findings"]:
        print(f"  [{f['severity']}] {f['finding_id']} ({f['probe']}): {f['title']}")
    print(f"VERDICT: {report['verdict']}")
    print(f"Report written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

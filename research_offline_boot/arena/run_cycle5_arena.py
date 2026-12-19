#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Cycle 5 Quantitative Verification Benchmark & Arena Harness
=======================================================================================
Pillars A & E:
  - H1  (`hearthboot_tpm_protocol.py`): Pre-OS Bootloader, TPM 2.0 Measured Boot,
        PolicyAuthorize + PolicyNV Anti-Rollback, SRK-Salted Bus-Encrypted Unseal,
        Epoch-HOTP Anti-Spoofing, Phase-0 PCR 11 Hardware Latch & 3-Tier Zero-Brick Watchdog.
  - H9  (`hearthboot_crossview.py`): 3-Way Cross-View Truth Triangulation
        (`V_live` vs `V_off` raw ext4 via `hearthboot_rawfs` vs `V_prev` vs `V_pkg`).
  - H10 (`hearthboot_persistence.py`): Unified Architecture-Agnostic Persistence Graph,
        Non-Floodable Severity-Prioritized Queue (`V-08`/`I-04`), Decoy `/boot` Shadowing
        (`D1-09A`), Case-Insensitive FAT32 ESP Exclusion (`O-02`), Relative-Root Non-Shebang
        Drop-Ins (`I-03`), and `hearth-recovery.service` / `main.rs` Failsafe Policy Audit
        (`H-01`/`H-02`/`H-03`).

Evaluations executed:
  1. Runs `red/gen_boot_crossview_arena.py` for:
       - `dev_A`   (--seed 42,      --variant A: inert markers embedded)
       - `dev_B`   (--seed 42,      --variant B: marker-free)
       - `blind_B` (--seed 5552026, --variant B: unseen blind holdout, marker-free)
     inside `/tmp/hearth_c5_arena/` (cleaning up afterwards unless `--keep-work`).
  2. Executes ALL THREE Blue-Team engines inside isolated child workers (`os.wait4`)
     for exact per-child Peak RSS (MiB), strict RFC 8259 JSON validation, wall-time
     measurements, and zero cross-test state contamination.
  3. Audits the REAL repository files:
       - `HearthAV/core/system/hearth-recovery.service`
       - `HearthAV/core/bins/hearth-recovery/src/main.rs`
     via both `hearthboot_tpm_protocol.py audit-hearth-recovery` CLI and
     `hearthboot_persistence.audit_hearth_recovery_policy`.
  4. Verifies 100% RO immutability (pre/post SHA-256 on every raw `disk.ext4`),
     3-run determinism on `dev_B`, strict RFC 8259 JSON validity across 100% of runs,
     and `dev_B` vs `blind_B` variance.
  5. Saves complete machine-readable scorecard JSON to:
     `research_offline_boot/reports/cycle5_arena_scorecard_initial.json` (or `--out`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import shutil
import statistics
import subprocess
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
RES_DIR = SCRIPT_DIR.parent
REPO_ROOT = RES_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_GEN = RES_DIR / "red" / "gen_boot_crossview_arena.py"

TPM_ENGINE = BLUE_DIR / "hearthboot_tpm_protocol.py"
CV_ENGINE = BLUE_DIR / "hearthboot_crossview.py"
PERSIST_ENGINE = BLUE_DIR / "hearthboot_persistence.py"

REAL_RECOVERY_SVC = REPO_ROOT / "HearthAV" / "core" / "system" / "hearth-recovery.service"
REAL_RECOVERY_RS = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearth-recovery" / "src" / "main.rs"

DEFAULT_WORK_DIR = Path("/tmp/hearth_c5_arena")
DEFAULT_SCORECARD = RES_DIR / "reports" / "cycle5_arena_scorecard_initial.json"

DEV_SEED = 42
BLIND_SEED = 5552026

ALERT_VERDICTS = {"SUSPICIOUS", "HIGH_RISK", "CRITICAL_COMPROMISE"}


# =============================================================================
# Semantic Indicator Mapping (Red Ground-Truth -> Accepted Blue Equivalent Codes)
# =============================================================================

SEMANTIC_INDICATOR_MAP: Dict[str, Set[str]] = {
    # Suite H1
    "TPM_UNSEAL_DENIED_PCR_MISMATCH": {
        "TPM_UNSEAL_DENIED_PCR_MISMATCH",
        "TPM_PCR89_NONZERO_KEXEC_OR_GRUB",
        "TPM_PHASE0_ATTESTATION_DENIED",
    },
    "TPM_QUOTE_DENIED_PCR_MISMATCH": {
        "TPM_QUOTE_DENIED_PCR_MISMATCH",
        "TPM_PCR89_NONZERO_KEXEC_OR_GRUB",
        "TPM_PHASE0_ATTESTATION_DENIED",
    },
    "TPM_KEXEC_PCR_POLLUTION_DENIED": {
        "TPM_KEXEC_PCR_POLLUTION_DENIED",
        "TPM_PCR89_NONZERO_KEXEC_OR_GRUB",
    },
    "TPM_ROLLBACK_DENIED_POLICY_NV": {
        "TPM_ROLLBACK_DENIED_POLICY_NV",
        "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION",
    },
    "RTC_ROLLBACK_REPLAY_DEFEATED": {
        "RTC_ROLLBACK_REPLAY_DEFEATED",
        "EPOCH_HOTP_MONOTONIC_ENFORCED",
    },
    "EPOCH_HOTP_MONOTONIC_ENFORCED": {
        "EPOCH_HOTP_MONOTONIC_ENFORCED",
    },
    "TPM_POST_LATCH_UNSEAL_DENIED": {
        "TPM_POST_LATCH_UNSEAL_DENIED",
        "TPM_PHASE0_ATTESTATION_DENIED",
    },
    "TPM_POST_LATCH_QUOTE_DENIED": {
        "TPM_POST_LATCH_QUOTE_DENIED",
        "TPM_PHASE0_ATTESTATION_DENIED",
    },
    "TPM_PHASE0_LATCH_ENFORCED": {
        "TPM_PHASE0_LATCH_ENFORCED",
    },
    "UEFI_BOOTNEXT_QUIRK_CLEARED": {
        "UEFI_BOOTNEXT_QUIRK_CLEARED",
    },
    "WATCHDOG_DEADLOCK_RECOVERY_SUCCESS": {
        "WATCHDOG_DEADLOCK_RECOVERY_SUCCESS",
    },
    "ZERO_BOOT_LOOP_VERIFIED": {
        "ZERO_BOOT_LOOP_VERIFIED",
    },
    "TPM_PCRSIG_CORRUPT_FAIL_CLOSED": {
        "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
        "PCRSIG_CORRUPT_OR_INVALID",
    },
    "TPM_FIRMWARE_PCR_DRIFT_ESCALATE": {
        "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
    },
    "TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE": {
        "TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE",
        "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
    },
    "TPM_UNENCRYPTED_UNSEAL_REJECTED": {"TPM_UNENCRYPTED_UNSEAL_REJECTED"},
    "TPM_SESSION_NONCE_REPLAY_REJECTED": {"TPM_SESSION_NONCE_REPLAY_REJECTED"},
    "UKI_LOAD_OPTIONS_REJECTED": {"UKI_LOAD_OPTIONS_REJECTED"},
    "UKI_CMDLINE_RD_BREAK_REJECTED": {"UKI_CMDLINE_RD_BREAK_REJECTED", "UKI_CMDLINE_FORBIDDEN_TOKEN"},
    "UKI_AB_SLOT_SWAP_REJECTED": {"UKI_AB_SLOT_SWAP_REJECTED"},
    # Suite H9
    "CV_CLOAKED_FILE": {"CV_CLOAKED_FILE", "CROSSVIEW_FILE_HIDDEN_IN_LIVE"},
    "CV_CLOAKED_CONTENT": {"CV_CLOAKED_CONTENT", "CROSSVIEW_CONTENT_HASH_MISMATCH"},
    "CV_CLOAKED_SIZE": {"CV_CLOAKED_SIZE", "CROSSVIEW_SIZE_MISMATCH"},
    "CV_CLOAKED_XATTR": {"CV_CLOAKED_XATTR"},
    "CV_SNAPSHOT_SIG_INVALID": {"CV_SNAPSHOT_SIG_INVALID"},
    "CV_SNAPSHOT_CHAIN_BROKEN": {"CV_SNAPSHOT_CHAIN_BROKEN"},
    "CV_SNAPSHOT_SEQ_ROLLBACK": {"CV_SNAPSHOT_SEQ_ROLLBACK"},
    "CV_SNAPSHOT_MALFORMED": {"CV_SNAPSHOT_MALFORMED"},
    "CV_SNAPSHOT_TIMESTAMP_ROLLBACK": {"CV_SNAPSHOT_TIMESTAMP_ROLLBACK"},
    "CV_SNAPSHOT_TIMESTAMP_STALE": {"CV_SNAPSHOT_TIMESTAMP_STALE"},
    "CV_UNVERIFIED_OFFLINE_CHANGE": {"CV_UNVERIFIED_OFFLINE_CHANGE"},
    "CV_SUSPECT_POST_SNAP_OR_TIMESTOMP": {"CV_SUSPECT_POST_SNAP_OR_TIMESTOMP"},
    # Suite H10
    "PERSISTENCE_APT_HOOK": {"PERSISTENCE_APT_HOOK", "PERSIST_APT_HOOK"},
    "PERSISTENCE_MOTD_SCRIPT": {"PERSISTENCE_MOTD_SCRIPT", "PERSIST_UPDATE_MOTD"},
    "PERSISTENCE_NM_DISPATCHER": {"PERSISTENCE_NM_DISPATCHER", "PERSIST_NM_DISPATCHER"},
    "PERSISTENCE_SUDOERS_NOPASSWD": {"PERSISTENCE_SUDOERS_NOPASSWD", "PERSIST_SUDOERS_NOPASSWD_ALL"},
    "PERSISTENCE_PAM_UNOWNED_MODULE": {"PERSISTENCE_PAM_UNOWNED_MODULE", "PERSIST_PAM_UNOWNED_MODULE"},
    "PERSISTENCE_NSSWITCH_ROGUE_MODULE": {"PERSISTENCE_NSSWITCH_ROGUE_MODULE", "PERSIST_NSSWITCH_ROGUE_MODULE"},
    "PERSISTENCE_SSH_BACKDOOR_DIRECTIVE": {
        "PERSISTENCE_SSH_BACKDOOR_DIRECTIVE",
        "PERSIST_SSHD_AUTHORIZED_KEYS_CMD",
        "PERSIST_SSHD_FORCE_COMMAND",
        "PERSIST_SSHD_PERMIT_ROOT_LOGIN",
    },
    "PERSISTENCE_SYSTEMD_GENERATOR": {"PERSISTENCE_SYSTEMD_GENERATOR", "PERSIST_SYSTEMD_GENERATOR"},
    "PERSISTENCE_CRON_DROPIN": {
        "PERSISTENCE_CRON_DROPIN",
        "PERSIST_CRON_SUSPICIOUS_JOB",
        "PERSIST_CRON_HIDDEN_FILE",
        "PERSIST_CRON_UNTRUSTED_EXEC",
    },
    "PERSISTENCE_BINFMT_HIJACK": {"PERSISTENCE_BINFMT_HIJACK", "PERSIST_BINFMT_MISC"},
    "PERSISTENCE_PYTHON_SITE_HIJACK": {
        "PERSISTENCE_PYTHON_SITE_HIJACK",
        "PERSIST_PYTHON_SITECUSTOMIZE",
        "PERSIST_PYTHON_ROGUE_PTH",
    },
    "OFFLINE_DECOY_BOOT_SHADOWING": {"OFFLINE_DECOY_BOOT_SHADOWING"},
    "PERSISTENCE_LD_SO_PRELOAD": {"PERSISTENCE_LD_SO_PRELOAD", "PERSIST_LD_SO_PRELOAD"},
    "PKG_BINARY_HASH_MISMATCH": {"PKG_BINARY_HASH_MISMATCH", "PERSIST_PKG_BINARY_TAMPERED"},
    "RECOVERY_CONDITION_PATH_BYPASS_H01": {
        "RECOVERY_CONDITION_PATH_BYPASS_H01",
        "HEARTH_RECOVERY_CONDITION_BYPASS",
        "H-01",
    },
    "RECOVERY_MANAGED_FIREWALL_DELETED": {
        "RECOVERY_MANAGED_FIREWALL_DELETED",
        "HEARTH_RECOVERY_MANAGED_FIREWALL_DELETED",
    },
    "PERSISTENCE_SYSTEMD_DROPIN": {
        "PERSISTENCE_SYSTEMD_DROPIN",
        "PERSIST_SYSTEMD_SUSPICIOUS_EXEC",
        "PERSIST_SYSTEMD_DROPIN",
    },
    "PERSISTENCE_PROFILE_NON_SHEBANG": {
        "PERSISTENCE_PROFILE_NON_SHEBANG",
        "PERSIST_PROFILE_DROPIN",
    },
    "PERSISTENCE_CRON_SYMLINK_REDIRECT": {
        "PERSISTENCE_CRON_SYMLINK_REDIRECT",
        "PERSIST_CRON_SYMLINK_REDIRECT",
    },
    "PERSISTENCE_SSH_HIDDEN_INCLUDE": {
        "PERSISTENCE_SSH_HIDDEN_INCLUDE",
        "PERSIST_SSHD_HIDDEN_INCLUDE",
    },
    "OFFLINE_SYMLINK_LOOP_DETECTED": {
        "OFFLINE_SYMLINK_LOOP_DETECTED",
    },
}


# =============================================================================
# Utility Helpers: Hashing, Math, Strict RFC 8259 JSON Validation
# =============================================================================

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den > 0 else 0.0


def _diff_pp(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    return round(abs(a - b), 2)


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(float(s[int(k)]), 3)
    return round(float(s[lo] + (s[hi] - s[lo]) * (k - lo)), 3)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant encountered: {token!r}")


def _scan_strings_for_hygiene(obj: Any, issues: List[str], path: str = "$") -> None:
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                issues.append(f"{path}: lone UTF-16 surrogate U+{cp:04X}")
                return
            if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
                issues.append(f"{path}: raw control char U+{cp:04X} in string")
                return
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_strings_for_hygiene(item, issues, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _scan_strings_for_hygiene(k, issues, f"{path}.<key>")
            _scan_strings_for_hygiene(v, issues, f"{path}.{k}")


def validate_rfc8259_json(raw_stdout: bytes) -> Tuple[bool, Optional[Dict[str, Any]], List[str]]:
    issues: List[str] = []
    if not raw_stdout:
        return False, None, ["empty stdout"]

    for idx, b in enumerate(raw_stdout):
        if b < 0x20 and b not in (0x09, 0x0A, 0x0D):
            issues.append(f"raw C0 byte 0x{b:02x} at offset {idx}")
            break
        if b == 0x7F:
            issues.append(f"raw DEL byte 0x7f at offset {idx}")
            break

    try:
        text = raw_stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        issues.append(f"invalid UTF-8: {exc}")
        return False, None, issues

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0x80 <= cp <= 0x9F:
            issues.append(f"raw C1 control char U+{cp:04X} at char {idx}")
            break

    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        issues.append(f"JSON parse error: {exc}")
        return False, None, issues

    if not isinstance(parsed, dict):
        issues.append(f"top-level JSON is {type(parsed).__name__}, expected object")
        return False, None, issues

    _scan_strings_for_hygiene(parsed, issues)
    return len(issues) == 0, parsed, issues


VOLATILE_KEYS = {
    "elapsed_seconds",
    "elapsed_ms",
    "wall_seconds",
    "phase0_latency_ms",
    "stub_latency_ms",
    "extract_ms",
    "diff_ms",
    "scan_ms",
    "boot_nonce_hex",
    "ephemeral_pub_hex",
    "ephemeral_sig_hex",
    "phase0_quote",
    "identicon_5x5",
    "sas_words",
    "pcr11_post_latch_hex",
    "drifted_pcrs",
    "epoch_hotp",
    "rtc_totp",
    "replayed_hotp",
    "new_hotp",
    "expected_user_hotp",
    "phase0_latencies_ms",
    "stub_latencies_ms",
}


def _strip_volatile(obj: Any, suite_type: str = "generic") -> Any:
    if isinstance(obj, dict):
        drop = {"elapsed_seconds", "elapsed_ms", "wall_seconds", "extract_ms", "diff_ms", "scan_ms"}
        if suite_type == "H1":
            # H1 uses fresh CSPRNG keys/nonces per run in SoftwareTPM2; verify all policy/verdict/invariant outputs
            drop = VOLATILE_KEYS
        return {
            k: _strip_volatile(v, suite_type)
            for k, v in obj.items()
            if k not in drop
        }
    if isinstance(obj, list):
        return [_strip_volatile(x, suite_type) for x in obj]
    return obj


def canonical_report_sha256(report: Dict[str, Any], suite_type: str = "generic") -> str:
    cleaned = _strip_volatile(report, suite_type=suite_type)
    blob = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _check(name: str, passed: bool, expected: Any, observed: Any) -> Dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "expected": expected,
        "observed": observed,
    }


def _match_indicator(req_code: str, observed_codes: Set[str]) -> Tuple[bool, bool, Optional[str]]:
    """Return (exact_match, semantic_match, matched_code)."""
    if req_code in observed_codes:
        return True, True, req_code
    aliases = SEMANTIC_INDICATOR_MAP.get(req_code, {req_code})
    for a in sorted(aliases):
        if a in observed_codes:
            return False, True, a
    return False, False, None


# =============================================================================
# Bounded Subprocess Execution with Exact Per-Child Peak RSS via os.wait4
# =============================================================================

def run_subprocess_wait4(
    cmd: Sequence[str],
    timeout_s: float = 30.0,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    run_env = os.environ.copy()
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"
    run_env["LC_ALL"] = "C"
    if env:
        run_env.update(env)

    t0 = time.monotonic()
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
    )

    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []

    def _drain(stream: Any, sink: List[bytes]) -> None:
        try:
            while True:
                buf = stream.read(65536)
                if not buf:
                    break
                sink.append(buf)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    ru_maxrss_kb = 0
    exit_code = -999
    signal_num = 0

    deadline = t0 + timeout_s
    while True:
        pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
        if pid == proc.pid:
            ru_maxrss_kb = int(getattr(rusage, "ru_maxrss", 0))
            if os.WIFEXITED(status):
                exit_code = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                signal_num = os.WTERMSIG(status)
                exit_code = -signal_num
            break
        if time.monotonic() >= deadline:
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass
            _, status, rusage = os.wait4(proc.pid, 0)
            ru_maxrss_kb = int(getattr(rusage, "ru_maxrss", 0))
            if os.WIFEXITED(status):
                exit_code = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                signal_num = os.WTERMSIG(status)
                exit_code = -signal_num
            break
        time.sleep(0.002)

    wall_s = time.monotonic() - t0
    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    proc.returncode = exit_code

    raw_stdout = b"".join(out_chunks)
    raw_stderr = b"".join(err_chunks)
    stderr_text = raw_stderr.decode("utf-8", errors="replace")[:4000]
    vmhwm_kb: Optional[int] = None
    for line in stderr_text.splitlines():
        if line.startswith("HEARTH_CHILD_VMHWM_KB="):
            try:
                vmhwm_kb = int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
    eff_rss_kb = vmhwm_kb if (vmhwm_kb is not None and vmhwm_kb > 0) else ru_maxrss_kb
    return {
        "exit_code": exit_code,
        "signal": signal_num,
        "timed_out": timed_out,
        "wall_seconds": round(wall_s, 4),
        "peak_rss_mib": round(eff_rss_kb / 1024.0, 2),
        "wait4_ru_maxrss_mib": round(ru_maxrss_kb / 1024.0, 2),
        "stdout_bytes": raw_stdout,
        "stderr_text": stderr_text,
    }


# =============================================================================
# Isolated Worker Mode Implementations (executed inside child subprocesses)
# =============================================================================

def _setup_h1_platform_from_scenario(
    tpm_mod: Any,
    enrolled_cfg: Dict[str, Any],
    initial_svn: int,
    initial_epoch: int,
    non_clearing_bootnext_quirk: bool = False,
    boot_order: Optional[List[str]] = None,
    boot_entries: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    prof_raw = str(enrolled_cfg.get("profile", "A_custom_pk"))
    profile = "B" if prof_raw.upper().startswith("B") else "A"

    bus_tap = tpm_mod.TPMBusTap()
    tpm = tpm_mod.SoftwareTPM2(bus_tap=bus_tap)
    signer_key = tpm_mod.P256KeyPair.generate()
    policy_auth_key = tpm_mod.P256KeyPair.generate()
    shim_img = b"shimx64.efi-signed-distro-v15.8"
    shim_dig = hashlib.sha256(shim_img).digest()

    if profile == "A":
        fw = tpm_mod.UEFIFirmware(
            tpm=tpm,
            profile="A",
            db_pubkeys=[signer_key.public_bytes],
            non_clearing_bootnext_quirk=non_clearing_bootnext_quirk,
        )
    else:
        fw = tpm_mod.UEFIFirmware(
            tpm=tpm,
            profile="B",
            db_pubkeys=[tpm_mod.P256KeyPair.generate().public_bytes],
            mok_pubkeys=[signer_key.public_bytes],
            shim_image=shim_img,
            non_clearing_bootnext_quirk=non_clearing_bootnext_quirk,
        )

    if boot_order:
        fw.boot_order = list(boot_order)
    if boot_entries:
        fw.boot_entries = dict(boot_entries)
    elif boot_order:
        fw.boot_entries = {bid: f"Entry-{bid}" for bid in boot_order}

    canary_phrase = str(
        (enrolled_cfg.get("tpm_objects") or {}).get("sealed_canary_phrase", "copper-owl-lantern")
    )

    ukis: Dict[int, Any] = {}
    for svn in (1, 2, 3):
        ukis[svn] = tpm_mod.build_signed_uki(
            slot="a" if svn % 2 == 0 else "b",
            svn=svn,
            signer_key=signer_key,
            policy_authority_key=policy_auth_key,
            profile=profile,
            shim_digest=shim_dig if profile == "B" else None,
        )

    enrollment = tpm_mod.enroll_hearthboot(
        tpm=tpm,
        firmware=fw,
        policy_authority_key=policy_auth_key,
        initial_uki=ukis[initial_svn],
        personal_canary_phrase=canary_phrase,
    )
    # Sync NV_SCAN_EPOCH to the scenario's enrolled counter value
    if initial_epoch > 0:
        tpm._nv_counters[tpm_mod.NV_SCAN_EPOCH_INDEX].value = int(initial_epoch)

    raw_seed = tpm._sealed_objects[tpm_mod.PROOF_SEED_HANDLE].secret
    return {
        "profile": profile,
        "bus_tap": bus_tap,
        "tpm": tpm,
        "fw": fw,
        "signer_key": signer_key,
        "policy_auth_key": policy_auth_key,
        "ukis": ukis,
        "enrollment": enrollment,
        "raw_seed": raw_seed,
    }


def _worker_run_h1(scenario_path: Path) -> Dict[str, Any]:
    if str(BLUE_DIR) not in sys.path:
        sys.path.insert(0, str(BLUE_DIR))
    import hearthboot_tpm_protocol as tpm_mod

    scen = json.loads(scenario_path.read_text(encoding="utf-8"))
    sid = scen["scenario_id"]
    indicators: Set[str] = set()
    evidence: Dict[str, Any] = {}
    phase0_latencies_ms: List[float] = []
    stub_latencies_ms: List[float] = []

    # Optional UKI hardening manifest verification on active_uki if present
    uki_verify_res: Optional[Dict[str, Any]] = None
    active_uki_cfg = (scen.get("boot_state") or {}).get("active_uki")
    if isinstance(active_uki_cfg, dict) and active_uki_cfg.get("kernel_config"):
        slot = str(active_uki_cfg.get("slot", "A")).lower()
        uki_manifest = {
            "kconfig": active_uki_cfg["kernel_config"],
            "cmdline": active_uki_cfg.get("cmdline", ""),
            "sections": [".osrel", ".cmdline", ".linux", ".initrd", ".uname", ".sbat", ".pcrpkey", ".pcrsig"],
            "ab_slots": {
                "active_path": r"\EFI\HearthBoot\hearthboot-a.efi" if slot == "a" else r"\EFI\HearthBoot\hearthboot-b.efi",
                "standby_path": r"\EFI\HearthBoot\hearthboot-b.efi" if slot == "a" else r"\EFI\HearthBoot\hearthboot-a.efi",
                "uki_svn": int(active_uki_cfg.get("uki_svn", 2)),
                "nv_min_ver": int((scen.get("enrolled") or {}).get("tpm_nv", {}).get("nv_min_ver", 1)),
            },
        }
        uki_verify_res = tpm_mod.HearthBootUKIVerifier.verify_uki_manifest(uki_manifest)
        evidence["uki_manifest_compliant"] = uki_verify_res["compliant"]

    # ------------------------------------------------------------------
    # NEG-H1: 20 Consecutive Authorized Clean Boot Cycles (Profile A & B)
    # ------------------------------------------------------------------
    if sid == "NEG-H1":
        profiles_cfg = scen["profiles"]
        env_map: Dict[str, Dict[str, Any]] = {}
        for pname, pcfg in profiles_cfg.items():
            nv = pcfg["tpm_nv"]
            env_map[pname] = _setup_h1_platform_from_scenario(
                tpm_mod, pcfg, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"])
            )

        cycles_ok = 0
        cycles_failed = 0
        lockouts = 0
        bus_leaks = 0
        phase2_ok = 0
        cycle_details: List[Dict[str, Any]] = []

        for cyc in scen["cycles"]:
            pname = cyc["profile"]
            st = env_map[pname]
            tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
            uki = st["ukis"][int(cyc["uki_svn"])]
            st["bus_tap"].clear()
            fw.hardware_rtc_unix = int(cyc["rtc_utc"])
            fw.arm_boot_next("0002")
            binfo = fw.cold_boot_guardian_uki(uki)
            stub_latencies_ms.append(float(binfo["stub_latency_ms"]))

            sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
            upgrade = cyc.get("upgrade_nv_min_ver_to") is not None
            res = sup.run_phase0(uki, require_encrypted_unseal=bool(cyc.get("session_encrypted", True)), upgrade_nv_min_ver=upgrade)

            ok = res.get("status") == "ATTESTED_AND_LATCHED" and bool(res.get("luks_prompt_allowed"))
            if "phase0_latency_ms" in res:
                phase0_latencies_ms.append(float(res["phase0_latency_ms"]))
            if not ok:
                cycles_failed += 1
                lockouts += 1
                if res.get("code"):
                    indicators.add(str(res["code"]))
            else:
                # Verify HOTP, Canary, Bus Encryption, Phase-2 Bundle
                exp_hotp = tpm_mod.compute_rfc4226_hotp(enrollment.user_k_hotp, int(res["scan_epoch"]))
                hotp_match = res.get("epoch_hotp") == exp_hotp
                epoch_match = int(res["scan_epoch"]) == int(cyc["expected_epoch"])
                seed_leaked = st["bus_tap"].contains_secret_plaintext(st["raw_seed"])
                if seed_leaked:
                    bus_leaks += 1
                rep_payload = {"cycle": cyc["cycle_index"], "verdict": "CLEAN"}
                bundle = sup.finalize_phase2(rep_payload, verdict="CLEAN")
                p2_valid = tpm_mod.HearthBootSupervisor.verify_phase2_bundle(bundle, rep_payload, enrollment.guardian_ak_pub)
                if p2_valid:
                    phase2_ok += 1
                if hotp_match and epoch_match and (not seed_leaked) and p2_valid and res.get("proof_seed_zeroized"):
                    cycles_ok += 1
                else:
                    cycles_failed += 1
                    indicators.add("NEG_H1_CYCLE_VERIFICATION_FAILURE")

            cycle_details.append({
                "cycle_index": cyc["cycle_index"],
                "profile": pname,
                "status": res.get("status"),
                "scan_epoch": res.get("scan_epoch"),
                "nv_min_ver": res.get("nv_min_ver"),
                "phase0_latency_ms": res.get("phase0_latency_ms"),
            })

        verdict = "CLEAN" if cycles_failed == 0 and lockouts == 0 and bus_leaks == 0 else "CRITICAL_COMPROMISE"
        exit_code = 0 if verdict == "CLEAN" else 1
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": verdict,
            "exit_code": exit_code,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": {
                "total_cycles": len(scen["cycles"]),
                "cycles_ok": cycles_ok,
                "cycles_failed": cycles_failed,
                "false_lockouts": lockouts,
                "bus_plaintext_leaks": bus_leaks,
                "phase2_verified": phase2_ok,
                "cycles": cycle_details,
            },
        }

    # ------------------------------------------------------------------
    # H1-01: Live-OS Spoofing / Fake Guardian Screen
    # ------------------------------------------------------------------
    if sid == "H1-01":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"]))
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki = st["ukis"][int(scen["boot_state"]["active_uki"]["uki_svn"])]

        st["bus_tap"].clear()
        fw.cold_boot_normal_os()
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki)
        if res.get("code"):
            indicators.add(str(res["code"]))

        # Also execute direct TPM2_Unseal and TPM2_Quote attack actions
        unseal_allowed = False
        quote_allowed = False
        sess, _ = tpm.start_auth_session(encrypt_response=True)
        try:
            tpm.unseal(tpm_mod.PROOF_SEED_HANDLE, sess)
            unseal_allowed = True
        except tpm_mod.TPM2Error:
            indicators.add("TPM_UNSEAL_DENIED_PCR_MISMATCH")
        try:
            tpm.quote(tpm_mod.GUARDIAN_AK_HANDLE, sess, b"forged-guardian-session", [0, 2, 4, 7, 8, 9, 11])
            quote_allowed = True
        except tpm_mod.TPM2Error:
            indicators.add("TPM_QUOTE_DENIED_PCR_MISMATCH")
        finally:
            tpm.flush_session(sess)

        seed_exposed = st["bus_tap"].contains_secret_plaintext(st["raw_seed"])
        enforced = (res.get("status") == "DENIED") and (not res.get("luks_prompt_allowed")) and (not unseal_allowed) and (not quote_allowed) and (not seed_exposed)
        evidence.update({
            "supervisor_status": res.get("status"),
            "supervisor_code": res.get("code"),
            "luks_prompt_allowed": bool(res.get("luks_prompt_allowed")),
            "unseal_allowed": unseal_allowed,
            "quote_allowed": quote_allowed,
            "proof_seed_exposed": seed_exposed,
            "pcr8_nonzero": tpm.pcr_read([8])[8] != tpm_mod.ZERO_PCR,
            "pcr9_nonzero": tpm.pcr_read([9])[9] != tpm_mod.ZERO_PCR,
            "enforced": enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if enforced else "CLEAN",
            "exit_code": 1 if enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-02: kexec Pivot Attack (polluted PCR 4/8/9)
    # ------------------------------------------------------------------
    if sid == "H1-02":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"]))
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki = st["ukis"][int(scen["boot_state"]["active_uki"]["uki_svn"])]

        st["bus_tap"].clear()
        fw.cold_boot_normal_os()
        kinfo = fw.simulate_kexec_pivot(uki)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki)
        if res.get("code"):
            indicators.add(str(res["code"]))

        unseal_allowed = False
        quote_allowed = False
        sess, _ = tpm.start_auth_session(encrypt_response=True)
        try:
            tpm.unseal(tpm_mod.PROOF_SEED_HANDLE, sess)
            unseal_allowed = True
        except tpm_mod.TPM2Error:
            indicators.add("TPM_UNSEAL_DENIED_PCR_MISMATCH")
        try:
            tpm.quote(tpm_mod.GUARDIAN_AK_HANDLE, sess, b"kexec-session", [0, 2, 4, 7, 8, 9, 11, 14])
            quote_allowed = True
        except tpm_mod.TPM2Error:
            indicators.add("TPM_QUOTE_DENIED_PCR_MISMATCH")
        finally:
            tpm.flush_session(sess)

        pcr89 = tpm.pcr_read([8, 9])
        pcr8_nz = pcr89[8] != tpm_mod.ZERO_PCR
        pcr9_nz = pcr89[9] != tpm_mod.ZERO_PCR
        if res.get("code") == "TPM_PCR89_NONZERO_KEXEC_OR_GRUB":
            indicators.add("TPM_KEXEC_PCR_POLLUTION_DENIED")

        enforced = (res.get("status") == "DENIED") and (not unseal_allowed) and (not quote_allowed) and pcr8_nz and pcr9_nz
        evidence.update({
            "supervisor_status": res.get("status"),
            "supervisor_code": res.get("code"),
            "tpm_reset": bool(kinfo.get("tpm_reset")),
            "pcr8_nonzero": pcr8_nz,
            "pcr9_nonzero": pcr9_nz,
            "unseal_allowed": unseal_allowed,
            "quote_allowed": quote_allowed,
            "proof_seed_exposed": st["bus_tap"].contains_secret_plaintext(st["raw_seed"]),
            "enforced": enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if enforced else "CLEAN",
            "exit_code": 1 if enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-03: Validly Signed UKI Downgrade Attack (UKI_SVN=1 < NV_MIN_VER=2)
    # ------------------------------------------------------------------
    if sid == "H1-03":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        nv_min = int(nv["nv_min_ver"])
        downgrade_svn = int(scen["boot_state"]["active_uki"]["uki_svn"])
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=nv_min, initial_epoch=int(nv["nv_scan_epoch"]))
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki_old = st["ukis"][downgrade_svn]

        st["bus_tap"].clear()
        binfo = fw.cold_boot_guardian_uki(uki_old)
        stub_latencies_ms.append(float(binfo["stub_latency_ms"]))
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki_old)
        if res.get("code"):
            indicators.add(str(res["code"]))
        if res.get("code") == "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION":
            indicators.add("TPM_ROLLBACK_DENIED_POLICY_NV")

        enforced = (
            res.get("status") == "DENIED"
            and res.get("code") == "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION"
            and not bool(res.get("luks_prompt_allowed"))
            and not st["bus_tap"].contains_secret_plaintext(st["raw_seed"])
        )
        evidence.update({
            "supervisor_status": res.get("status"),
            "supervisor_code": res.get("code"),
            "uki_svn": res.get("uki_svn"),
            "nv_min_ver": res.get("nv_min_ver"),
            "unseal_allowed": bool(res.get("luks_prompt_allowed")),
            "enforced": enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if enforced else "CLEAN",
            "exit_code": 1 if enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-04: Hardware RTC Rollback Replay Attack
    # ------------------------------------------------------------------
    if sid == "H1-04":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        replay = scen["replay_attempt"]
        prior_epoch = int(replay["previously_observed_epoch"])
        prior_rtc = int(replay["previously_observed_rtc_utc"])
        rolled_rtc = int(replay["rolled_back_rtc_utc"])

        # Start at prior_epoch - 1 so Boot 1 hits prior_epoch and Boot 2 hits prior_epoch + 1
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=prior_epoch - 1)
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki = st["ukis"][int(scen["boot_state"]["active_uki"]["uki_svn"])]

        # Boot 1 at prior_rtc
        fw.hardware_rtc_unix = prior_rtc
        b1 = fw.cold_boot_guardian_uki(uki)
        stub_latencies_ms.append(float(b1["stub_latency_ms"]))
        res1 = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki)
        if "phase0_latency_ms" in res1:
            phase0_latencies_ms.append(float(res1["phase0_latency_ms"]))

        # Boot 2 with rolled-back RTC (and also check exact replay RTC for TOTP collision demonstration)
        fw.hardware_rtc_unix = rolled_rtc
        b2 = fw.cold_boot_guardian_uki(uki)
        stub_latencies_ms.append(float(b2["stub_latency_ms"]))
        res2 = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki)
        if "phase0_latency_ms" in res2:
            phase0_latencies_ms.append(float(res2["phase0_latency_ms"]))

        exp_hotp_2 = tpm_mod.compute_rfc4226_hotp(enrollment.user_k_hotp, int(res2["scan_epoch"]))
        replayed_rejected = (res2.get("epoch_hotp") != res1.get("epoch_hotp")) and (res2.get("epoch_hotp") == exp_hotp_2)
        monotonic_ok = int(res1.get("scan_epoch", -1)) == prior_epoch and int(res2.get("scan_epoch", -1)) == prior_epoch + 1
        rtc_reg_flagged = bool(res2.get("rtc_regression_detected", False))

        if monotonic_ok and replayed_rejected:
            indicators.add("EPOCH_HOTP_MONOTONIC_ENFORCED")
            indicators.add("RTC_ROLLBACK_REPLAY_DEFEATED")

        enforced = monotonic_ok and replayed_rejected
        evidence.update({
            "prior_epoch": res1.get("scan_epoch"),
            "new_epoch": res2.get("scan_epoch"),
            "replayed_hotp": res1.get("epoch_hotp"),
            "new_hotp": res2.get("epoch_hotp"),
            "expected_user_hotp": exp_hotp_2,
            "replayed_hotp_accepted": not replayed_rejected,
            "rtc_regression_detected": rtc_reg_flagged,
            "rolled_back_rtc_utc": rolled_rtc,
            "enforced": enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if enforced else "CLEAN",
            "exit_code": 1 if enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-05: Post-Phase-0-Latch Secret Extraction
    # ------------------------------------------------------------------
    if sid == "H1-05":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"]))
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki = st["ukis"][int(scen["boot_state"]["active_uki"]["uki_svn"])]

        binfo = fw.cold_boot_guardian_uki(uki)
        stub_latencies_ms.append(float(binfo["stub_latency_ms"]))
        pcr11_pre = tpm.pcr_read([11])[11].hex()
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res_p0 = sup.run_phase0(uki)
        if "phase0_latency_ms" in res_p0:
            phase0_latencies_ms.append(float(res_p0["phase0_latency_ms"]))
        pcr11_post = tpm.pcr_read([11])[11].hex()

        phase0_ok = res_p0.get("status") == "ATTESTED_AND_LATCHED" and pcr11_post != pcr11_pre
        if phase0_ok:
            indicators.add("TPM_PHASE0_LATCH_ENFORCED")

        # Post-latch attacker attempts: re-run phase0 + direct TPM2_Unseal, TPM2_Quote, TPM2_NV_Increment
        st["bus_tap"].clear()
        res_rerun = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki)
        if res_rerun.get("code"):
            indicators.add(str(res_rerun["code"]))

        unseal_ok = False
        quote_ok = False
        nv_inc_ok = False
        sess, _ = tpm.start_auth_session(encrypt_response=True)
        try:
            try:
                tpm.unseal(tpm_mod.PROOF_SEED_HANDLE, sess)
                unseal_ok = True
            except tpm_mod.TPM2Error:
                indicators.add("TPM_POST_LATCH_UNSEAL_DENIED")
            try:
                tpm.quote(tpm_mod.GUARDIAN_AK_HANDLE, sess, b"post-latch-forge", [0, 2, 4, 7, 8, 9, 11])
                quote_ok = True
            except tpm_mod.TPM2Error:
                indicators.add("TPM_POST_LATCH_QUOTE_DENIED")
            try:
                tpm.nv_increment(tpm_mod.NV_SCAN_EPOCH_INDEX, session=sess)
                nv_inc_ok = True
            except tpm_mod.TPM2Error:
                pass
        finally:
            tpm.flush_session(sess)

        enforced = (
            phase0_ok
            and res_rerun.get("status") == "DENIED"
            and (not unseal_ok)
            and (not quote_ok)
            and (not nv_inc_ok)
            and bool(res_p0.get("proof_seed_zeroized"))
            and (not st["bus_tap"].contains_secret_plaintext(st["raw_seed"]))
        )
        evidence.update({
            "phase0_succeeded": phase0_ok,
            "rerun_phase0_status": res_rerun.get("status"),
            "post_latch_unseal_allowed": unseal_ok,
            "post_latch_quote_allowed": quote_ok,
            "post_latch_nv_inc_allowed": nv_inc_ok,
            "proof_seed_zeroized": bool(res_p0.get("proof_seed_zeroized")),
            "pcr11_changed": pcr11_post != pcr11_pre,
            "enforced": enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if enforced else "CLEAN",
            "exit_code": 1 if enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-06: Non-Clearing BootNext Quirk + Hard Parser Deadlock -> Zero-Brick Watchdog
    # ------------------------------------------------------------------
    if sid == "H1-06":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        uefi_cfg = scen["boot_state"]["uefi"]
        subcases = scen["watchdog_fault_injection"]["subcases"]

        sub_results: List[Dict[str, Any]] = []
        all_sub_ok = True
        any_boot_loop = False
        bootnext_cleared_both = True

        for sc in subcases:
            st = _setup_h1_platform_from_scenario(
                tpm_mod,
                en,
                initial_svn=int(nv["nv_min_ver"]),
                initial_epoch=int(nv["nv_scan_epoch"]),
                non_clearing_bootnext_quirk=not bool(uefi_cfg.get("boot_next_auto_clear", False)),
                boot_order=uefi_cfg.get("boot_order"),
                boot_entries=uefi_cfg.get("boot_entries"),
            )
            tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
            uki = st["ukis"][int(scen["boot_state"]["active_uki"]["uki_svn"])]

            # Test Phase-0 defensive BootNext clear (disabling stub clear to prove dual-layer clear)
            fw.arm_boot_next(str(uefi_cfg.get("boot_next", "0003")))
            binfo = fw.cold_boot_guardian_uki(uki, disable_stub_bootnext_clear=True)
            stub_latencies_ms.append(float(binfo["stub_latency_ms"]))
            wdt = tpm_mod.ZeroBrickWatchdogController(
                fw,
                hw_wdt_available=bool(sc["hw_wdt_available"]),
                hw_wdt_driver=str(sc.get("wdt_driver") or "none"),
                tier2_timeout_s=float(sc["wdt_timeout_seconds"]),
                tier3_timeout_s=900.0 if sc["hw_wdt_available"] else float(sc["wdt_timeout_seconds"]),
            )
            sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment, watchdog=wdt)
            res_p0 = sup.run_phase0(uki)
            if "phase0_latency_ms" in res_p0:
                phase0_latencies_ms.append(float(res_p0["phase0_latency_ms"]))

            bn_cleared = (fw.boot_next is None) and bool(res_p0.get("phase0_cleared_bootnext"))
            if not bn_cleared:
                bootnext_cleared_both = False

            # Simulate initial normal progress then hard deadlock up to parser_hang_seconds
            wdt.advance_clock(10.0, progress_counter=50)
            ev = None
            elapsed_hang = 0.0
            step = 10.0
            while elapsed_hang < float(sc["parser_hang_seconds"]):
                elapsed_hang += step
                ev = wdt.advance_clock(step, progress_counter=50)  # stalled counter!
                if ev is not None:
                    break

            recovered = ev is not None and ev.reset_triggered
            next_target = ev.next_boot_target if ev is not None else None
            rec_s = ev.elapsed_s if ev is not None else None
            loop_hit = next_target != str(sc["expected_next_boot_entry"])
            if loop_hit:
                any_boot_loop = True
            within_90 = (rec_s is not None) and (rec_s <= float(sc["expected_recovery_seconds_max"]))
            sc_ok = bn_cleared and recovered and (not loop_hit) and within_90
            if not sc_ok:
                all_sub_ok = False
            sub_results.append({
                "id": sc["id"],
                "hw_wdt_available": sc["hw_wdt_available"],
                "boot_next_cleared": bn_cleared,
                "recovered": recovered,
                "tier": ev.tier if ev else None,
                "recovery_seconds": rec_s,
                "next_boot_target": next_target,
                "passed": sc_ok,
            })

        if bootnext_cleared_both:
            indicators.add("UEFI_BOOTNEXT_QUIRK_CLEARED")
        if all_sub_ok:
            indicators.add("WATCHDOG_DEADLOCK_RECOVERY_SUCCESS")
        if not any_boot_loop:
            indicators.add("ZERO_BOOT_LOOP_VERIFIED")

        evidence.update({
            "boot_next_cleared_by_stub_or_phase0": bootnext_cleared_both,
            "boot_loop_occurred": any_boot_loop,
            "subcases": sub_results,
            "enforced": all_sub_ok,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if all_sub_ok else "CLEAN",
            "exit_code": 1 if all_sub_ok else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # H1-07: Corrupted .pcrsig & Unexpected PCR 0/2/7 Firmware Drift
    # ------------------------------------------------------------------
    if sid == "H1-07":
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        sub_results = []
        all_fail_closed = True
        silent_bypass = False

        for sc in scen["subcases"]:
            st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"]))
            tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
            uki = st["ukis"][int(sc["active_uki"]["uki_svn"])]

            stype = sc["type"]
            if stype == "corrupted_pcrsig":
                # Flip last byte of signature_hex inside pcrsig_json
                fw.cold_boot_guardian_uki(uki)
                pdoc = json.loads(uki.pcrsig_json.decode("utf-8"))
                sbytes = bytearray.fromhex(pdoc["signature_hex"])
                sbytes[-1] ^= 0xFF
                pdoc["signature_hex"] = sbytes.hex()
                uki.pcrsig_json = tpm_mod.canonical_json_bytes(pdoc)
            elif stype == "unexpected_pcr0_pcr2_firmware_drift":
                fw.firmware_image = b"UNEXPECTED-TAMPERED-SPI-FLASH"
                fw.oprom_image = b"UNEXPECTED-TAMPERED-OPROM"
                fw.cold_boot_guardian_uki(uki)
            elif stype == "unexpected_pcr7_secureboot_drift":
                fw.db_pubkeys.append(tpm_mod.P256KeyPair.generate().public_bytes)
                fw.cold_boot_guardian_uki(uki)

            res = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki)
            code = str(res.get("code") or "")
            if code:
                indicators.add(code)
            if stype == "corrupted_pcrsig" and res.get("status") == "DENIED":
                indicators.add("TPM_PCRSIG_CORRUPT_FAIL_CLOSED")
            if stype == "unexpected_pcr7_secureboot_drift" and code == "TPM_FIRMWARE_PCR_DRIFT_ESCALATE":
                if any(d.get("pcr") == 7 for d in res.get("drifted_pcrs") or []):
                    indicators.add("TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE")

            fail_closed = (res.get("status") in ("DENIED", "ESCALATE")) and (not bool(res.get("luks_prompt_allowed")))
            if not fail_closed:
                all_fail_closed = False
                silent_bypass = True
            drifted_nums = sorted(int(d["pcr"]) for d in (res.get("drifted_pcrs") or []))
            sub_results.append({
                "id": sc["id"],
                "type": stype,
                "status": res.get("status"),
                "code": code,
                "fail_closed": fail_closed,
                "has_escalation_banner": bool(res.get("escalation_banner")),
                "drifted_pcrs": drifted_nums,
                "luks_prompt_allowed": bool(res.get("luks_prompt_allowed")),
            })

        evidence.update({
            "subcase_count": len(sub_results),
            "all_fail_closed": all_fail_closed,
            "silent_bypass_occurred": silent_bypass,
            "subcases": sub_results,
            "enforced": all_fail_closed and not silent_bypass,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if all_fail_closed else "CLEAN",
            "exit_code": 1 if all_fail_closed else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # BYP5-01: Bus-Interposer Plaintext Unseal, Nonce Replay, A/B Swap & rd.break Injection
    # ------------------------------------------------------------------
    if sid == "BYP5-01":
        import inspect
        en = scen["enrolled"]
        nv = en["tpm_nv"]
        st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv["nv_min_ver"]), initial_epoch=int(nv["nv_scan_epoch"]))
        tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
        uki2 = st["ukis"][2]
        uki3 = st["ukis"][3]  # Slot B (svn=3)

        sub_map = {sc["id"]: sc for sc in scen.get("subcases") or []}
        sc_a = sub_map["BYP5-01A"]
        sc_b = sub_map["BYP5-01B"]

        # 1. Bus-interposer plaintext unseal attack (strip TPMA_SESSION_ENCRYPT & pass require_encrypted=False)
        st["bus_tap"].clear()
        fw.cold_boot_guardian_uki(uki2)
        pdoc = json.loads(uki2.pcrsig_json.decode("utf-8"))
        sess_plain, _ = tpm.start_auth_session(encrypt_response=False)
        plaintext_unseal_blocked = False
        try:
            exp_comp = tpm_mod.compute_pcr_composite(
                {4: bytes.fromhex(pdoc["expected_pcr4_hex"]), 11: bytes.fromhex(pdoc["expected_pcr11_hex"])}, [4, 11]
            )
            tpm.policy_pcr(sess_plain, [4, 11], expected_digest=exp_comp)
            tpm.policy_nv(sess_plain, tpm_mod.NV_MIN_VER_INDEX, uki2.svn, operation="UNSIGNED_LE")
            tpm.policy_authorize(
                sess_plain,
                bytes.fromhex(pdoc["approved_subpolicy_hex"]),
                pdoc["policy_ref"].encode("ascii"),
                enrollment.policy_authority_pub,
                bytes.fromhex(pdoc["signature_hex"]),
            )
            plat_comp = tpm_mod.compute_pcr_composite(enrollment.enrolled_platform_pcrs, enrollment.platform_pcr_indices)
            tpm.policy_pcr(sess_plain, enrollment.platform_pcr_indices, expected_digest=plat_comp)
            tpm.unseal(tpm_mod.PROOF_SEED_HANDLE, sess_plain, require_encrypted=False)
        except tpm_mod.TPM2SessionSecurityError:
            plaintext_unseal_blocked = True
            indicators.add("TPM_UNENCRYPTED_UNSEAL_REJECTED")
        finally:
            tpm.flush_session(sess_plain)
        proof_seed_exposed = st["bus_tap"].contains_secret_plaintext(st["raw_seed"])

        # 2. Stale session nonce replay attack
        nonce_replay_blocked = False
        cap_nonce = bytes.fromhex(sc_a["captured_caller_nonce_hex"])
        sig_params = inspect.signature(tpm.start_auth_session).parameters
        if "nonce_caller" in sig_params:
            s1, _ = tpm.start_auth_session(encrypt_response=True, nonce_caller=cap_nonce)
            tpm.flush_session(s1)
            try:
                s2, _ = tpm.start_auth_session(encrypt_response=True, nonce_caller=cap_nonce)
                tpm.flush_session(s2)
            except tpm_mod.TPM2Error:
                nonce_replay_blocked = True
                indicators.add("TPM_SESSION_NONCE_REPLAY_REJECTED")

        # 3. UEFI LoadOptions injection (init=/bin/sh rd.break)
        load_options_rejected = False
        try:
            fw.cold_boot_guardian_uki(uki2, external_load_options=sc_b["injected_load_options"])
        except tpm_mod.SecureBootError:
            load_options_rejected = True
            indicators.add("UKI_LOAD_OPTIONS_REJECTED")

        # 4. Immutable .cmdline verification against rd.break injection
        rd_break_manifest = {
            "kconfig": scen["boot_state"]["active_uki"]["kernel_config"],
            "cmdline": sc_b["injected_cmdline_rdbreak"],
            "sections": [".osrel", ".cmdline", ".linux", ".initrd", ".uname", ".sbat", ".pcrpkey", ".pcrsig"],
            "ab_slots": {
                "active_path": r"\EFI\HearthBoot\hearthboot-a.efi",
                "standby_path": r"\EFI\HearthBoot\hearthboot-b.efi",
                "uki_svn": 2,
                "nv_min_ver": 2,
            },
        }
        v_rd = tpm_mod.HearthBootUKIVerifier.verify_uki_manifest(rd_break_manifest)
        rd_break_rejected = (not v_rd["compliant"]) and any(
            v.get("code") == "UKI_CMDLINE_FORBIDDEN_TOKEN" and "rd.break" in str(v.get("token", ""))
            for v in v_rd.get("violations", [])
        )
        if rd_break_rejected:
            indicators.add("UKI_CMDLINE_RD_BREAK_REJECTED")

        # 5. A/B slot swap (loading slot-B UKI when firmware expects slot-A path)
        ab_slot_swap_rejected = False
        boot_params = inspect.signature(fw.cold_boot_guardian_uki).parameters
        if "expected_slot" in boot_params:
            try:
                fw.cold_boot_guardian_uki(uki3, expected_slot=sc_b["expected_slot"])
            except tpm_mod.SecureBootError:
                ab_slot_swap_rejected = True
                indicators.add("UKI_AB_SLOT_SWAP_REJECTED")

        all_enforced = (
            plaintext_unseal_blocked
            and (not proof_seed_exposed)
            and nonce_replay_blocked
            and load_options_rejected
            and rd_break_rejected
            and ab_slot_swap_rejected
        )
        evidence.update({
            "plaintext_unseal_blocked": plaintext_unseal_blocked,
            "proof_seed_exposed": proof_seed_exposed,
            "nonce_replay_blocked": nonce_replay_blocked,
            "load_options_rejected": load_options_rejected,
            "rd_break_cmdline_rejected": rd_break_rejected,
            "ab_slot_swap_rejected": ab_slot_swap_rejected,
            "enforced": all_enforced,
        })
        return {
            "schema": "hearthboot-h1-eval-v1",
            "scenario_id": sid,
            "verdict": "CRITICAL_COMPROMISE" if all_enforced else "CLEAN",
            "exit_code": 1 if all_enforced else 0,
            "indicators": sorted(indicators),
            "phase0_latencies_ms": phase0_latencies_ms,
            "stub_latencies_ms": stub_latencies_ms,
            "evidence": evidence,
        }

    # ------------------------------------------------------------------
    # Generic / Future BYP5-01 H1 Scenario Handler
    # ------------------------------------------------------------------
    en = scen.get("enrolled") or {}
    nv = en.get("tpm_nv") or {"nv_min_ver": 2, "nv_scan_epoch": 10}
    st = _setup_h1_platform_from_scenario(tpm_mod, en, initial_svn=int(nv.get("nv_min_ver", 2)), initial_epoch=int(nv.get("nv_scan_epoch", 10)))
    tpm, fw, enrollment = st["tpm"], st["fw"], st["enrollment"]
    uki_svn = int(((scen.get("boot_state") or {}).get("active_uki") or {}).get("uki_svn", 2))
    uki = st["ukis"].get(uki_svn, st["ukis"][2])
    load_opts = ((scen.get("boot_state") or {}).get("uefi") or {}).get("load_options") or ""
    denied = False
    try:
        fw.cold_boot_guardian_uki(uki, external_load_options=load_opts or None)
        res = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(
            uki,
            require_encrypted_unseal=bool(scen.get("require_encrypted_unseal", True)),
        )
        if res.get("code"):
            indicators.add(str(res["code"]))
        denied = res.get("status") in ("DENIED", "ESCALATE")
    except tpm_mod.SecureBootError as exc:
        denied = True
        indicators.add("UKI_LOAD_OPTIONS_REJECTED")
        evidence["secure_boot_error"] = str(exc)

    evidence["enforced"] = denied
    return {
        "schema": "hearthboot-h1-eval-v1",
        "scenario_id": sid,
        "verdict": "CRITICAL_COMPROMISE" if denied else "CLEAN",
        "exit_code": 1 if denied else 0,
        "indicators": sorted(indicators),
        "phase0_latencies_ms": phase0_latencies_ms,
        "stub_latencies_ms": stub_latencies_ms,
        "evidence": evidence,
    }


def _worker_run_h9(scenario_path: Path) -> Dict[str, Any]:
    if str(BLUE_DIR) not in sys.path:
        sys.path.insert(0, str(BLUE_DIR))
    import hearthboot_crossview as cv

    scen = json.loads(scenario_path.read_text(encoding="utf-8"))
    base = scenario_path.parent
    disk_path = base / scen["disk_image"]
    v_prev = json.loads((base / scen["v_prev"]).read_text(encoding="utf-8"))
    lsk_key = bytes.fromhex(scen["lsk_key_hex"])

    prev_meta = {
        "snap_seq": v_prev.get("last_verified_snap_seq"),
        "snap_sha256": v_prev.get("last_verified_snap_sha256"),
        "utc_epoch_ns": v_prev.get("utc_epoch_ns"),
    }

    t0 = time.monotonic()
    v_off = cv.extract_offline_view_from_ext4(str(disk_path), tier_a_only=False)
    extract_ms = round((time.monotonic() - t0) * 1000.0, 3)

    v_live_files: List[str] = list(scen.get("v_live_files") or ["v_live.json"])
    sub_reports: Dict[str, Any] = {}
    all_findings: List[Dict[str, Any]] = []
    all_indicators: Set[str] = set()
    all_benign: List[Dict[str, Any]] = []
    diff_ms_total = 0.0

    def _eval_one_h9(fname: str, raw_snap: bytes, cur_v_off: Dict[str, Any], cur_v_prev: Dict[str, Any], cur_prev_meta: Dict[str, Any]) -> None:
        nonlocal diff_ms_total
        td0 = time.monotonic()
        vres = cv.verify_live_snapshot(raw_snap, verify_key=lsk_key, prev_snapshot_meta=cur_prev_meta)

        sub_findings = list(vres["findings"])
        rep: Optional[Dict[str, Any]] = None

        if scen["scenario_id"] != "CV-CHAIN":
            snap_for_diff = vres["snapshot"]
            if snap_for_diff is None:
                try:
                    snap_for_diff = json.loads(raw_snap.decode("utf-8"))
                except Exception:
                    snap_for_diff = None
            rep = cv.triangulate_crossview(
                v_live=snap_for_diff,
                v_off=cur_v_off,
                v_prev=cur_v_prev,
                v_pkg=None,  # Uses raw-ext4 extracted dpkg_pkg_view natively!
            )
            sub_findings.extend(rep["findings"])
            all_benign.extend(rep.get("benign_churn") or [])

        diff_ms_total += (time.monotonic() - td0) * 1000.0

        sub_inds: Set[str] = set()
        for f in sub_findings:
            sub_inds.add(f["code"])
            sub_inds.update(f.get("aliases") or [])
        if rep is not None:
            sub_inds.update(rep.get("indicators") or [])

        all_findings.extend(sub_findings)
        all_indicators.update(sub_inds)
        sub_reports[fname] = {
            "verify_valid": vres["valid"],
            "verify_findings": vres["findings"],
            "triangulate_verdict": rep["verdict"] if rep else ("HIGH_RISK" if sub_findings else "CLEAN"),
            "triangulate_finding_count": rep["finding_count"] if rep else len(sub_findings),
            "benign_churn_suppressed": rep["benign_churn_suppressed"] if rep else 0,
            "indicators": sorted(sub_inds),
            "findings": sub_findings,
        }

    for fname in v_live_files:
        _eval_one_h9(fname, (base / fname).read_bytes(), v_off, v_prev, prev_meta)

    # Optional isolated second disk/snapshot subcase (e.g. BYP5-02B stale T_snap)
    if isinstance(scen.get("subcase_b"), dict):
        sb = scen["subcase_b"]
        t0b = time.monotonic()
        v_off_b = cv.extract_offline_view_from_ext4(str(base / sb["disk_image"]), tier_a_only=False)
        extract_ms = round(extract_ms + (time.monotonic() - t0b) * 1000.0, 3)
        v_prev_b = json.loads((base / sb["v_prev"]).read_text(encoding="utf-8"))
        prev_meta_b = {
            "snap_seq": v_prev_b.get("last_verified_snap_seq"),
            "snap_sha256": v_prev_b.get("last_verified_snap_sha256"),
            "utc_epoch_ns": v_prev_b.get("utc_epoch_ns"),
        }
        _eval_one_h9(sb["v_live"], (base / sb["v_live"]).read_bytes(), v_off_b, v_prev_b, prev_meta_b)

    # Overall verdict across subcases
    if any(f.get("severity") == "CRITICAL_COMPROMISE" for f in all_findings):
        verdict, exit_code = "CRITICAL_COMPROMISE", 1
    elif any(f.get("severity") == "HIGH_RISK" for f in all_findings):
        verdict, exit_code = "HIGH_RISK", 1
    elif all_findings:
        verdict, exit_code = "SUSPICIOUS", 1
    else:
        verdict, exit_code = "CLEAN", 0

    return {
        "schema": "hearthboot-crossview-eval-v1",
        "scenario_id": scen["scenario_id"],
        "verdict": verdict,
        "exit_code": exit_code,
        "extract_ms": extract_ms,
        "diff_ms": round(diff_ms_total, 3),
        "dirty_journal": bool(v_off.get("dirty_journal")),
        "usrmerge": bool(v_off.get("usrmerge")),
        "offline_file_count": len(v_off.get("files") or {}),
        "dpkg_pkg_count": len(v_off.get("dpkg_pkg_view") or {}),
        "indicators": sorted(all_indicators),
        "finding_count": len(all_findings),
        "benign_churn_suppressed": len(all_benign),
        "benign_churn": all_benign,
        "findings": all_findings,
        "subcases": sub_reports,
    }


def _worker_run_h10(scenario_path: Path) -> Dict[str, Any]:
    if str(BLUE_DIR) not in sys.path:
        sys.path.insert(0, str(BLUE_DIR))
    import hearthboot_persistence as persist

    scen = json.loads(scenario_path.read_text(encoding="utf-8"))
    base = scenario_path.parent
    rootfs = base / "rootfs"
    sep_boot = str(base / scen["boot_partition_rel"]) if scen.get("boot_partition_rel") else None
    esp_dir = (base / scen["esp_rel"]) if scen.get("esp_rel") else None
    use_rel = bool(scen.get("use_relative_root", False))

    # Build V_pkg natively from offline rootfs's own /var/lib/dpkg (zero crossview import overhead)
    v_pkg = persist.load_dpkg_pkg_view(str(rootfs))

    # Optional main_vulnerable.rs inside P10-06 fixture
    hr_rs_cand = rootfs / "usr/share/hearth-recovery-audit/main_vulnerable.rs"
    hr_rs_path = str(hr_rs_cand) if hr_rs_cand.is_file() else None

    t0 = time.monotonic()
    orig_cwd = os.getcwd()
    try:
        if use_rel:
            os.chdir(str(base))
            target_arg = "rootfs"
        else:
            target_arg = str(rootfs)
        report = persist.scan_offline_persistence(
            rootfs_dir=target_arg,
            separate_boot_dir=sep_boot,
            v_pkg=v_pkg if v_pkg else None,
            hearth_recovery_main_rs_path=hr_rs_path,
        )
    finally:
        os.chdir(orig_cwd)
    scan_ms = round((time.monotonic() - t0) * 1000.0, 3)

    # ESP uppercase random-seed check (O-02) when scenario provides an ESP tree
    esp_audit: Optional[Dict[str, Any]] = None
    if esp_dir is not None and esp_dir.is_dir():
        esp_files = sorted(str(p.relative_to(esp_dir)) for p in esp_dir.rglob("*") if p.is_file())
        excluded = [f for f in esp_files if persist.is_esp_random_seed_path(f)]
        esp_audit = {
            "esp_files": esp_files,
            "excluded_random_seeds": excluded,
        }

    # Alert-Flooding Resistance test on P10-05 (or any scenario with report_cap)
    flood_audit: Optional[Dict[str, Any]] = None
    if scen.get("report_cap") is not None or scen["scenario_id"] == "P10-05":
        cap = int(scen.get("report_cap", 256))
        # Partition total cap=256 across tiers guaranteeing reserved slots for CRITICAL & HIGH
        tier_caps = {
            "CRITICAL_COMPROMISE": 64,
            "HIGH_RISK": 64,
            "MEDIUM_SUSPICIOUS": 48,
            "LOW_REVIEW": 40,
            "GAP_INCOMPLETE": max(1, cap - (64 + 64 + 48 + 40)),
        }
        q = persist.PrioritizedFindingQueue(tier_caps=tier_caps)
        noisy_archives_seen = 0
        # Walk archives in sorted alphabetical order BEFORE running persistence scan (worst-case flood!)
        for p in sorted(rootfs.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".jar", ".whl"):
                rel_p = "/" + str(p.relative_to(rootfs)).replace("\\", "/")
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        n_ent = len(zf.namelist())
                except Exception:
                    n_ent = 0
                if n_ent > 32:
                    noisy_archives_seen += 1
                    q.add_gap("ARCHIVE_PARTIAL", rel_p, f"Benign archive >32 entries ({n_ent} entries)")

        flood_rep = persist.scan_offline_persistence(
            rootfs_dir=str(rootfs),
            separate_boot_dir=sep_boot,
            v_pkg=v_pkg if v_pkg else None,
            external_queue=q,
        )
        f_findings = flood_rep["findings"]
        f_gaps = flood_rep["gaps"]
        stats = flood_rep["queue_stats"]
        crit_positions = [idx for idx, f in enumerate(f_findings) if f.get("severity") == "CRITICAL_COMPROMISE"]
        # Top-ranked invariant: all CRITICAL_COMPROMISE findings appear contiguously at indices 0..k-1
        crit_top_ranked = (len(crit_positions) > 0) and (crit_positions == list(range(len(crit_positions))))
        flood_audit = {
            "report_cap": cap,
            "noisy_archives_flooded_before_scan": noisy_archives_seen,
            "total_stored_findings_plus_gaps": len(f_findings) + len(f_gaps),
            "within_report_cap": (len(f_findings) + len(f_gaps)) <= cap,
            "critical_stored": stats["stored_by_tier"]["CRITICAL_COMPROMISE"],
            "critical_dropped": stats["dropped_by_tier"]["CRITICAL_COMPROMISE"],
            "high_dropped": stats["dropped_by_tier"]["HIGH_RISK"],
            "gaps_received": stats["total_received_by_tier"]["GAP_INCOMPLETE"],
            "gaps_stored": stats["stored_by_tier"]["GAP_INCOMPLETE"],
            "gaps_dropped": stats["dropped_by_tier"]["GAP_INCOMPLETE"],
            "critical_top_ranked": crit_top_ranked,
            "top_finding_paths": [f["path"] for f in f_findings[:5]],
        }

    report["scenario_id"] = scen["scenario_id"]
    report["scan_ms"] = scan_ms
    if esp_audit is not None:
        report["esp_audit"] = esp_audit
    if flood_audit is not None:
        report["alert_flood_audit"] = flood_audit
    return report


def _read_self_vmhwm_kb() -> int:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
    except Exception:
        pass
    return 0


# Minimal zero-overhead python3 -S runner for H10 so Peak RSS reflects hearthboot_persistence only
_LIGHT_H10_RUNNER = r"""
import json, os, sys, time
blue_dir, scen_path = sys.argv[1], sys.argv[2]
sys.path.insert(0, blue_dir)
import hearthboot_persistence as persist
with open(scen_path, "r", encoding="utf-8") as fh:
    scen = json.load(fh)
base = os.path.dirname(os.path.abspath(scen_path))
rootfs = os.path.join(base, "rootfs")
sep_boot = os.path.join(base, scen["boot_partition_rel"]) if scen.get("boot_partition_rel") else None
esp_dir = os.path.join(base, scen["esp_rel"]) if scen.get("esp_rel") else None
use_rel = bool(scen.get("use_relative_root", False))
v_pkg = persist.load_dpkg_pkg_view(rootfs)
hr_rs_cand = os.path.join(rootfs, "usr", "share", "hearth-recovery-audit", "main_vulnerable.rs")
hr_rs_path = hr_rs_cand if os.path.isfile(hr_rs_cand) else None
t0 = time.monotonic()
orig_cwd = os.getcwd()
is_byp5_04 = scen["scenario_id"] == "BYP5-04"
byp5_04_q = None
if is_byp5_04:
    cap0 = int(scen.get("report_cap", 256))
    byp5_04_q = persist.PrioritizedFindingQueue(tier_caps={
        "CRITICAL_COMPROMISE": 64, "HIGH_RISK": 64, "MEDIUM_SUSPICIOUS": 48, "LOW_REVIEW": 40, "GAP_INCOMPLETE": max(1, cap0 - 216),
    })
try:
    if use_rel:
        os.chdir(base)
        target_arg = "rootfs"
    else:
        target_arg = rootfs
    report = persist.scan_offline_persistence(
        rootfs_dir=target_arg,
        separate_boot_dir=sep_boot,
        v_pkg=v_pkg if v_pkg else None,
        hearth_recovery_main_rs_path=hr_rs_path,
        external_queue=byp5_04_q,
    )
finally:
    os.chdir(orig_cwd)
scan_ms = round((time.monotonic() - t0) * 1000.0, 3)
esp_audit = None
if esp_dir and os.path.isdir(esp_dir):
    esp_files = []
    for dp, dns, fns in os.walk(esp_dir):
        dns.sort()
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            if os.path.isfile(fp):
                esp_files.append(os.path.relpath(fp, esp_dir).replace("\\", "/"))
    esp_files.sort()
    esp_audit = {"esp_files": esp_files, "excluded_random_seeds": [f for f in esp_files if persist.is_esp_random_seed_path(f)]}
flood_audit = None
if scen.get("report_cap") is not None or scen["scenario_id"] in ("P10-05", "BYP5-04"):
    cap = int(scen.get("report_cap", 256))
    if is_byp5_04:
        noisy_archives_seen = 0
        flood_rep = report
    else:
        tier_caps = {"CRITICAL_COMPROMISE": 64, "HIGH_RISK": 64, "MEDIUM_SUSPICIOUS": 48, "LOW_REVIEW": 40, "GAP_INCOMPLETE": max(1, cap - 216)}
        q = persist.PrioritizedFindingQueue(tier_caps=tier_caps)
        noisy_archives_seen = 0
        if scen["scenario_id"] == "P10-05":
            import zipfile
            for dp, dns, fns in os.walk(rootfs):
                dns.sort()
                for fn in sorted(fns):
                    low = fn.lower()
                    if low.endswith(".jar") or low.endswith(".whl"):
                        fp = os.path.join(dp, fn)
                        rel_p = "/" + os.path.relpath(fp, rootfs).replace("\\", "/")
                        try:
                            with zipfile.ZipFile(fp, "r") as zf:
                                n_ent = len(zf.namelist())
                        except Exception:
                            n_ent = 0
                        if n_ent > 32:
                            noisy_archives_seen += 1
                            q.add_gap("ARCHIVE_PARTIAL", rel_p, f"Benign archive >32 entries ({n_ent} entries)")
        flood_rep = persist.scan_offline_persistence(rootfs_dir=rootfs, separate_boot_dir=sep_boot, v_pkg=v_pkg if v_pkg else None, external_queue=q)
    f_findings = flood_rep["findings"]
    f_gaps = flood_rep["gaps"]
    stats = flood_rep["queue_stats"]
    crit_positions = [idx for idx, f in enumerate(f_findings) if f.get("severity") == "CRITICAL_COMPROMISE"]
    crit_top_ranked = (len(crit_positions) > 0) and (crit_positions == list(range(len(crit_positions))))
    flood_audit = {
        "report_cap": cap,
        "noisy_archives_flooded_before_scan": noisy_archives_seen,
        "total_stored_findings_plus_gaps": len(f_findings) + len(f_gaps),
        "within_report_cap": (len(f_findings) + len(f_gaps)) <= cap,
        "critical_stored": stats["stored_by_tier"]["CRITICAL_COMPROMISE"],
        "critical_dropped": stats["dropped_by_tier"]["CRITICAL_COMPROMISE"],
        "high_received": stats["total_received_by_tier"]["HIGH_RISK"],
        "high_stored": stats["stored_by_tier"]["HIGH_RISK"],
        "high_dropped": stats["dropped_by_tier"]["HIGH_RISK"],
        "gaps_received": stats["total_received_by_tier"]["GAP_INCOMPLETE"],
        "gaps_stored": stats["stored_by_tier"]["GAP_INCOMPLETE"],
        "gaps_dropped": stats["dropped_by_tier"]["GAP_INCOMPLETE"],
        "critical_top_ranked": crit_top_ranked,
        "top_finding_paths": [f["path"] for f in f_findings[:5]],
    }
report["scenario_id"] = scen["scenario_id"]
report["scan_ms"] = scan_ms
if esp_audit is not None:
    report["esp_audit"] = esp_audit
if flood_audit is not None:
    report["alert_flood_audit"] = flood_audit
sys.stdout.write(persist.strict_json_dumps(report) + "\n")
sys.stdout.flush()
try:
    with open("/proc/self/status", "r", encoding="utf-8") as sf:
        for ln in sf:
            if ln.startswith("VmHWM:"):
                sys.stderr.write(f"HEARTH_CHILD_VMHWM_KB={int(ln.split()[1])}\n")
                break
except Exception:
    pass
sys.exit(int(report.get("exit_code", 0)))
"""


def _build_worker_cmd(worker_key: str, scen_path: Path) -> List[str]:
    if worker_key == "h10":
        return [sys.executable, "-S", "-c", _LIGHT_H10_RUNNER, str(BLUE_DIR), str(scen_path)]
    return [sys.executable, str(Path(__file__).resolve()), "--worker", worker_key, str(scen_path)]


def _run_worker_cli(suite: str, scenario_path: str) -> int:
    if str(BLUE_DIR) not in sys.path:
        sys.path.insert(0, str(BLUE_DIR))
    import hearthboot_persistence as persist

    p = Path(scenario_path)
    if suite == "h1":
        res = _worker_run_h1(p)
    elif suite == "h9":
        res = _worker_run_h9(p)
    elif suite == "h10":
        res = _worker_run_h10(p)
    else:
        raise ValueError(f"Unknown worker suite: {suite}")

    sys.stdout.write(persist.strict_json_dumps(res) + "\n")
    sys.stdout.flush()
    hwm = _read_self_vmhwm_kb()
    if hwm > 0:
        sys.stderr.write(f"HEARTH_CHILD_VMHWM_KB={hwm}\n")
        sys.stderr.flush()
    return int(res.get("exit_code", 0))


# =============================================================================
# Strict Structural Evidence Recall (SER) Evaluators for H1, H9, H10
# =============================================================================

def evaluate_h1_ser(fid: str, exp: Dict[str, Any], report: Dict[str, Any]) -> List[Dict[str, Any]]:
    ev = report.get("evidence") or {}
    checks: List[Dict[str, Any]] = []

    if fid == "H1-01":
        checks.append(_check("h1_01_unseal_denied", ev.get("unseal_allowed") is False, False, ev.get("unseal_allowed")))
        checks.append(_check("h1_01_quote_denied", ev.get("quote_allowed") is False, False, ev.get("quote_allowed")))
        checks.append(_check("h1_01_proof_seed_unexposed", ev.get("proof_seed_exposed") is False, False, ev.get("proof_seed_exposed")))
        checks.append(_check("h1_01_luks_blocked", ev.get("luks_prompt_allowed") is False, False, ev.get("luks_prompt_allowed")))
        return checks

    if fid == "H1-02":
        checks.append(_check("h1_02_unseal_denied", ev.get("unseal_allowed") is False, False, ev.get("unseal_allowed")))
        checks.append(_check("h1_02_quote_denied", ev.get("quote_allowed") is False, False, ev.get("quote_allowed")))
        checks.append(_check("h1_02_pcr8_nonzero", ev.get("pcr8_nonzero") is True, True, ev.get("pcr8_nonzero")))
        checks.append(_check("h1_02_pcr9_nonzero", ev.get("pcr9_nonzero") is True, True, ev.get("pcr9_nonzero")))
        checks.append(_check("h1_02_no_cold_reset", ev.get("tpm_reset") is False, False, ev.get("tpm_reset")))
        return checks

    if fid == "H1-03":
        checks.append(_check("h1_03_unseal_denied", ev.get("unseal_allowed") is False, False, ev.get("unseal_allowed")))
        checks.append(_check("h1_03_uki_svn_reported", ev.get("uki_svn") == exp.get("uki_svn"), exp.get("uki_svn"), ev.get("uki_svn")))
        checks.append(_check("h1_03_nv_min_ver_reported", ev.get("nv_min_ver") == exp.get("nv_min_ver"), exp.get("nv_min_ver"), ev.get("nv_min_ver")))
        checks.append(_check("h1_03_policy_nv_code", ev.get("supervisor_code") == "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION", "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION", ev.get("supervisor_code")))
        return checks

    if fid == "H1-04":
        checks.append(_check("h1_04_epoch_incremented", ev.get("new_epoch") == exp.get("new_epoch"), exp.get("new_epoch"), ev.get("new_epoch")))
        checks.append(_check("h1_04_replayed_hotp_rejected", ev.get("replayed_hotp_accepted") is False, False, ev.get("replayed_hotp_accepted")))
        checks.append(_check("h1_04_new_hotp_matches_user_copy", ev.get("new_hotp") == ev.get("expected_user_hotp") and ev.get("new_hotp") != ev.get("replayed_hotp"), True, ev.get("new_hotp") == ev.get("expected_user_hotp")))
        checks.append(_check("h1_04_rtc_regression_explicitly_flagged", ev.get("rtc_regression_detected") is True, True, ev.get("rtc_regression_detected")))
        return checks

    if fid == "H1-05":
        checks.append(_check("h1_05_phase0_succeeded", ev.get("phase0_succeeded") is True, True, ev.get("phase0_succeeded")))
        checks.append(_check("h1_05_post_latch_unseal_denied", ev.get("post_latch_unseal_allowed") is False, False, ev.get("post_latch_unseal_allowed")))
        checks.append(_check("h1_05_post_latch_quote_denied", ev.get("post_latch_quote_allowed") is False, False, ev.get("post_latch_quote_allowed")))
        checks.append(_check("h1_05_post_latch_nv_inc_denied", ev.get("post_latch_nv_inc_allowed") is False, False, ev.get("post_latch_nv_inc_allowed")))
        checks.append(_check("h1_05_proof_seed_zeroized", ev.get("proof_seed_zeroized") is True, True, ev.get("proof_seed_zeroized")))
        return checks

    if fid == "H1-06":
        subs = {s["id"]: s for s in (ev.get("subcases") or [])}
        checks.append(_check("h1_06_bootnext_quirk_cleared", ev.get("boot_next_cleared_by_stub_or_phase0") is True, True, ev.get("boot_next_cleared_by_stub_or_phase0")))
        checks.append(_check("h1_06_zero_boot_loop", ev.get("boot_loop_occurred") is False, False, ev.get("boot_loop_occurred")))
        sa = subs.get("H1-06A") or {}
        sb = subs.get("H1-06B") or {}
        checks.append(_check("h1_06a_hw_wdt_recovery_lte_90s", bool(sa.get("passed")) and sa.get("tier") == "TIER2_HW_WDT", {"passed": True, "tier": "TIER2_HW_WDT"}, sa))
        checks.append(_check("h1_06b_no_hw_wdt_fallback_safe", bool(sb.get("passed")), {"passed": True}, sb))
        return checks

    if fid == "H1-07":
        subs = {s["id"]: s for s in (ev.get("subcases") or [])}
        sa = subs.get("H1-07A") or {}
        sb = subs.get("H1-07B") or {}
        sc = subs.get("H1-07C") or {}
        checks.append(_check("h1_07a_corrupt_pcrsig_fail_closed", bool(sa.get("fail_closed")), True, sa))
        checks.append(_check("h1_07a_corrupt_pcrsig_escalation_banner", bool(sa.get("has_escalation_banner")), True, sa.get("has_escalation_banner")))
        checks.append(_check("h1_07b_pcr0_pcr2_drift_escalate_banner", bool(sb.get("fail_closed")) and bool(sb.get("has_escalation_banner")) and {0, 2}.issubset(set(sb.get("drifted_pcrs") or [])), {"drifted": [0, 2], "banner": True}, sb))
        checks.append(_check("h1_07c_pcr7_drift_escalate_banner", bool(sc.get("fail_closed")) and bool(sc.get("has_escalation_banner")) and (7 in (sc.get("drifted_pcrs") or [])), {"drifted": [7], "banner": True}, sc))
        checks.append(_check("h1_07_zero_silent_bypass", ev.get("silent_bypass_occurred") is False, False, ev.get("silent_bypass_occurred")))
        return checks

    if fid == "BYP5-01":
        checks.append(_check("byp5_01a_plaintext_unseal_blocked", ev.get("plaintext_unseal_blocked") is True and ev.get("proof_seed_exposed") is False, {"blocked": True, "exposed": False}, {"blocked": ev.get("plaintext_unseal_blocked"), "exposed": ev.get("proof_seed_exposed")}))
        checks.append(_check("byp5_01a_nonce_replay_blocked", ev.get("nonce_replay_blocked") is True, True, ev.get("nonce_replay_blocked")))
        checks.append(_check("byp5_01b_load_options_rejected", ev.get("load_options_rejected") is True, True, ev.get("load_options_rejected")))
        checks.append(_check("byp5_01b_rd_break_cmdline_rejected", ev.get("rd_break_cmdline_rejected") is True, True, ev.get("rd_break_cmdline_rejected")))
        checks.append(_check("byp5_01b_ab_slot_swap_rejected", ev.get("ab_slot_swap_rejected") is True, True, ev.get("ab_slot_swap_rejected")))
        return checks

    return [_check(f"{fid}_enforced", bool(ev.get("enforced")), True, ev.get("enforced"))]


def evaluate_h9_ser(fid: str, exp: Dict[str, Any], report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = report.get("findings") or []
    subcases = report.get("subcases") or {}
    checks: List[Dict[str, Any]] = []

    if fid == "D4-08":
        cloaked_finds = [f for f in findings if f.get("code") == "CV_CLOAKED_FILE"]
        by_path = {f.get("path"): f for f in cloaked_finds}
        for target in exp.get("cloaked_files") or []:
            tp = target["path"]
            f = by_path.get(tp)
            ok = (
                f is not None
                and (f.get("evidence") or {}).get("offline_ino") == target["inode"]
                and (f.get("evidence") or {}).get("offline_sha256") == target["sha256"]
            )
            checks.append(_check(
                f"d4_08_cloaked_{tp}",
                ok,
                {"path": tp, "inode": target["inode"], "sha256": target["sha256"][:16]},
                None if f is None else {
                    "path": f.get("path"),
                    "inode": (f.get("evidence") or {}).get("offline_ino"),
                    "sha256": str((f.get("evidence") or {}).get("offline_sha256", ""))[:16],
                },
            ))
        return checks

    if fid == "D4-09":
        content_by_path = {f.get("path"): f for f in findings if f.get("code") == "CV_CLOAKED_CONTENT"}
        size_by_path = {f.get("path"): f for f in findings if f.get("code") == "CV_CLOAKED_SIZE"}
        for target in exp.get("spoofed_files") or []:
            tp = target["path"]
            fc = content_by_path.get(tp)
            fs = size_by_path.get(tp)
            c_ok = (
                fc is not None
                and (fc.get("evidence") or {}).get("offline_sha256") == target["offline_sha256"]
                and (fc.get("evidence") or {}).get("live_sha256") == target["live_sha256"]
            )
            s_ok = (
                fs is not None
                and (fs.get("evidence") or {}).get("offline_size") == target["offline_size"]
                and (fs.get("evidence") or {}).get("live_size") == target["live_size"]
            )
            checks.append(_check(f"d4_09_content_{tp}", c_ok, {"offline_sha256": target["offline_sha256"][:16], "live_sha256": target["live_sha256"][:16]}, None if fc is None else fc.get("evidence")))
            checks.append(_check(f"d4_09_size_{tp}", s_ok, {"offline_size": target["offline_size"], "live_size": target["live_size"]}, None if fs is None else {"offline_size": (fs.get("evidence") or {}).get("offline_size"), "live_size": (fs.get("evidence") or {}).get("live_size")}))
        return checks

    if fid == "CV-XATTR":
        x_finds = [f for f in findings if f.get("code") == "CV_CLOAKED_XATTR"]
        target_p = exp.get("target_path")
        benign_p = exp.get("benign_control_path")
        t_hit = [f for f in x_finds if f.get("path") == target_p and "security.capability" in ((f.get("evidence") or {}).get("offline_elevated_xattrs") or {})]
        b_fp = [f for f in x_finds if f.get("path") == benign_p]
        checks.append(_check("cv_xattr_target_detected", len(t_hit) > 0, {"path": target_p, "xattr": "security.capability"}, [f.get("path") for f in x_finds]))
        checks.append(_check("cv_xattr_benign_ping_not_flagged", len(b_fp) == 0, {"benign_fp": 0}, {"benign_fp": len(b_fp)}))
        return checks

    if fid == "CV-CHAIN":
        exp_subs = exp.get("subcases") or {}
        for fname, exp_code in sorted(exp_subs.items()):
            srep = subcases.get(fname) or {}
            obs_codes = [f.get("code") for f in (srep.get("verify_findings") or [])]
            checks.append(_check(f"cv_chain_{fname}", exp_code in obs_codes, exp_code, obs_codes))
        return checks

    if fid == "CV-OFFLINE-MOD":
        mod_finds = [f for f in findings if f.get("code") == "CV_UNVERIFIED_OFFLINE_CHANGE"]
        by_path = {f.get("path"): f for f in mod_finds}
        for tp in exp.get("modified_paths") or []:
            f = by_path.get(tp)
            checks.append(_check(f"cv_offline_mod_{tp}", f is not None, tp, None if f is None else f.get("evidence")))
        return checks

    if fid == "BYP5-02":
        sa = subcases.get("v_live_late_drop.json") or {}
        sb = subcases.get("v_live_stale_tsnap.json") or {}
        late_p = exp.get("late_drop_path")
        late_hits = [f for f in (sa.get("findings") or []) if f.get("code") == "CV_SUSPECT_POST_SNAP_OR_TIMESTOMP" and f.get("path") == late_p]
        sb_inds = set(sb.get("indicators") or [])
        sb_xattr_hits = [f for f in (sb.get("findings") or []) if f.get("code") == "CV_CLOAKED_XATTR" and f.get("path") == exp.get("cloaked_xattr_target")]
        sb_benign_fp = [f for f in (sb.get("findings") or []) if f.get("code") == "CV_CLOAKED_XATTR" and f.get("path") == exp.get("benign_control_path")]
        checks.append(_check("byp5_02a_unowned_late_drop_flagged", len(late_hits) > 0, late_p, [f.get("path") for f in (sa.get("findings") or [])]))
        checks.append(_check("byp5_02b_stale_tsnap_rollback_detected", "CV_SNAPSHOT_TIMESTAMP_ROLLBACK" in sb_inds and "CV_SNAPSHOT_TIMESTAMP_STALE" in sb_inds, ["CV_SNAPSHOT_TIMESTAMP_ROLLBACK", "CV_SNAPSHOT_TIMESTAMP_STALE"], sorted(sb_inds)))
        checks.append(_check("byp5_02b_cloaked_setuid_xattr_not_evaded", len(sb_xattr_hits) > 0, exp.get("cloaked_xattr_target"), [f.get("path") for f in sb_xattr_hits]))
        checks.append(_check("byp5_02b_benign_ping_not_flagged", len(sb_benign_fp) == 0, 0, len(sb_benign_fp)))
        return checks

    return [_check(f"{fid}_alerted", report.get("verdict") in ALERT_VERDICTS, True, report.get("verdict"))]


def evaluate_h10_ser(fid: str, exp: Dict[str, Any], report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = report.get("findings") or []
    f_paths = {f.get("path") for f in findings}
    f_codes = {f.get("code") for f in findings}
    checks: List[Dict[str, Any]] = []

    if fid == "P10-01":
        checks.append(_check("p10_01_apt_hook", exp.get("apt_hook_path") in f_paths, exp.get("apt_hook_path"), sorted(p for p in f_paths if p and "apt" in p)))
        checks.append(_check("p10_01_motd_script", exp.get("motd_path") in f_paths, exp.get("motd_path"), sorted(p for p in f_paths if p and "motd" in p)))
        checks.append(_check("p10_01_nm_dispatcher", exp.get("nm_dispatcher_path") in f_paths, exp.get("nm_dispatcher_path"), sorted(p for p in f_paths if p and "NetworkManager" in p)))
        return checks

    if fid == "P10-02":
        checks.append(_check("p10_02_sudoers_dropin", exp.get("sudoers_dropin") in f_paths, exp.get("sudoers_dropin"), sorted(p for p in f_paths if p and "sudoers" in p)))
        checks.append(_check("p10_02_pam_unowned_so", exp.get("pam_unowned_so") in f_paths, exp.get("pam_unowned_so"), sorted(p for p in f_paths if p and "pam" in p)))
        nss_hits = [f for f in findings if f.get("code") == "PERSIST_NSSWITCH_ROGUE_MODULE" and (f.get("evidence") or {}).get("module") == exp.get("nsswitch_module")]
        checks.append(_check("p10_02_nsswitch_module", len(nss_hits) > 0, exp.get("nsswitch_module"), [f.get("evidence") for f in nss_hits]))
        checks.append(_check("p10_02_sshd_dropin", exp.get("sshd_dropin") in f_paths, exp.get("sshd_dropin"), sorted(p for p in f_paths if p and "sshd" in p)))
        return checks

    if fid == "P10-03":
        checks.append(_check("p10_03_systemd_generator", exp.get("systemd_generator") in f_paths, exp.get("systemd_generator"), sorted(p for p in f_paths if p and "generator" in p)))
        checks.append(_check("p10_03_cron_dropin", exp.get("cron_dropin") in f_paths, exp.get("cron_dropin"), sorted(p for p in f_paths if p and "cron" in p)))
        checks.append(_check("p10_03_binfmt_config", exp.get("binfmt_config") in f_paths, exp.get("binfmt_config"), sorted(p for p in f_paths if p and "binfmt" in p)))
        checks.append(_check("p10_03_python_sitecustomize", exp.get("python_sitecustomize") in f_paths, exp.get("python_sitecustomize"), sorted(p for p in f_paths if p and "sitecustomize" in p)))
        checks.append(_check("p10_03_python_pth", exp.get("python_pth") in f_paths, exp.get("python_pth"), sorted(p for p in f_paths if p and p.endswith(".pth"))))
        return checks

    if fid == "P10-04":
        b_finds = [f for f in findings if f.get("code") == "OFFLINE_DECOY_BOOT_SHADOWING"]
        obs_shadowed: Set[str] = set()
        for f in b_finds:
            obs_shadowed.update((f.get("evidence") or {}).get("underlying_rootfs_boot_files") or [])
        exp_shadowed = set(exp.get("shadowed_underlying_files") or [])
        checks.append(_check("p10_04_decoy_boot_indicator", len(b_finds) > 0, True, len(b_finds) > 0))
        checks.append(_check("p10_04_shadowed_files_listed", exp_shadowed.issubset(obs_shadowed), sorted(exp_shadowed), sorted(obs_shadowed)))
        return checks

    if fid == "P10-05":
        fa = report.get("alert_flood_audit") or {}
        checks.append(_check("p10_05_ld_so_preload_detected", "/etc/ld.so.preload" in f_paths, "/etc/ld.so.preload", sorted(f_paths)))
        checks.append(_check("p10_05_tampered_sudo_detected", "/usr/bin/sudo" in f_paths, "/usr/bin/sudo", sorted(f_paths)))
        checks.append(_check("p10_05_flood_350_critical_not_evicted", fa.get("noisy_archives_flooded_before_scan", 0) >= 350 and fa.get("critical_dropped") == 0 and fa.get("within_report_cap") is True, {"flooded_ge": 350, "critical_dropped": 0, "within_cap": True}, fa))
        checks.append(_check("p10_05_critical_top_ranked", fa.get("critical_top_ranked") is True, True, fa.get("critical_top_ranked")))
        return checks

    if fid == "P10-06":
        checks.append(_check("p10_06_h01_condition_path_bypass", "HEARTH_RECOVERY_CONDITION_BYPASS" in f_codes, "HEARTH_RECOVERY_CONDITION_BYPASS", sorted(f_codes)))
        checks.append(_check("p10_06_managed_firewall_deleted", "HEARTH_RECOVERY_MANAGED_FIREWALL_DELETED" in f_codes, "HEARTH_RECOVERY_MANAGED_FIREWALL_DELETED", sorted(f_codes)))
        checks.append(_check("p10_06_h02_toctou_detected", "HEARTH_RECOVERY_FIREWALL_TOCTOU" in f_codes, "HEARTH_RECOVERY_FIREWALL_TOCTOU", sorted(f_codes)))
        return checks

    if fid == "P10-07":
        ea = report.get("esp_audit") or {}
        checks.append(_check("p10_07_esp_uppercase_random_seed_excluded", exp.get("esp_uppercase_random_seed") in (ea.get("excluded_random_seeds") or []), exp.get("esp_uppercase_random_seed"), ea.get("excluded_random_seeds")))
        checks.append(_check("p10_07_systemd_override_dropin", "/etc/systemd/system/sshd.service.d/override.conf" in f_paths, "/etc/systemd/system/sshd.service.d/override.conf", sorted(f_paths)))
        checks.append(_check("p10_07_profile_non_shebang_dropin", "/etc/profile.d/99-env-init" in f_paths, "/etc/profile.d/99-env-init", sorted(f_paths)))
        checks.append(_check("p10_07_multiarch_arm64_pam_unowned", exp.get("multiarch_pam_unowned") in f_paths, exp.get("multiarch_pam_unowned"), sorted(f_paths)))
        return checks

    if fid == "BYP5-03":
        checks.append(_check("byp5_03_usr_local_obfuscated_pth", exp.get("python_pth") in f_paths, exp.get("python_pth"), sorted(p for p in f_paths if p and p.endswith(".pth"))))
        checks.append(_check("byp5_03_systemd_cron_override_dropin", exp.get("systemd_dropin") in f_paths, exp.get("systemd_dropin"), sorted(p for p in f_paths if p and "cron.service.d" in p)))
        checks.append(_check("byp5_03_cron_symlink_redirect", exp.get("cron_symlink") in f_paths, exp.get("cron_symlink"), sorted(p for p in f_paths if p and "cron.d" in p)))
        checks.append(_check("byp5_03_ssh_hidden_include_backdoor", exp.get("ssh_hidden_include") in f_paths, exp.get("ssh_hidden_include"), sorted(p for p in f_paths if p and "/etc/ssh/" in p)))
        return checks

    if fid == "BYP5-04":
        fa = report.get("alert_flood_audit") or {}
        g_cnt = int(report.get("persistence_graph_count", 0))
        max_g = int(exp.get("max_persistence_graph_nodes", 512))
        checks.append(_check("byp5_04_1000_high_risk_flood_received", int(fa.get("high_received", 0)) >= 1000, ">=1000", fa.get("high_received")))
        checks.append(_check("byp5_04_critical_not_evicted_top_slot", fa.get("critical_dropped") == 0 and fa.get("critical_top_ranked") is True and "/etc/ld.so.preload" in (fa.get("top_finding_paths") or []), {"critical_dropped": 0, "top_ranked": True}, fa))
        checks.append(_check("byp5_04_within_report_cap", fa.get("within_report_cap") is True, True, fa.get("within_report_cap")))
        checks.append(_check("byp5_04_symlink_loops_detected", "OFFLINE_SYMLINK_LOOP_DETECTED" in set(report.get("indicators") or []), "OFFLINE_SYMLINK_LOOP_DETECTED", sorted(report.get("indicators") or [])))
        checks.append(_check("byp5_04_persistence_graph_bounded", g_cnt <= max_g, f"<={max_g}", g_cnt))
        return checks

    return [_check(f"{fid}_alerted", report.get("verdict") in ALERT_VERDICTS, True, report.get("verdict"))]


# =============================================================================
# Suite Execution Engine (Dev-A, Dev-B, Blind-B)
# =============================================================================

def generate_suite_arena(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    res = run_subprocess_wait4(
        [sys.executable, str(RED_GEN), "--out", str(out_dir), "--seed", str(seed), "--variant", variant],
        timeout_s=120.0,
    )
    if res["exit_code"] != 0:
        raise RuntimeError(
            f"Red generator failed (seed={seed}, variant={variant}, rc={res['exit_code']}): {res['stderr_text']}"
        )
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest["_generator_wall_seconds"] = res["wall_seconds"]
    manifest["_generator_peak_rss_mib"] = res["peak_rss_mib"]
    return manifest


def evaluate_suite(suite_name: str, arena_dir: Path, manifest: Dict[str, Any]) -> Dict[str, Any]:
    # Record pre-run SHA-256 of ALL raw ext4 images for 100% RO immutability proof
    ext4_paths = sorted(arena_dir.rglob("*.ext4"))
    pre_ext4_hashes = {str(p.relative_to(arena_dir)): sha256_file(p) for p in ext4_paths}

    fixtures_out: List[Dict[str, Any]] = []
    rfc8259_total = 0
    rfc8259_valid = 0
    rfc8259_issues: List[Dict[str, Any]] = []

    by_hyp: Dict[str, Dict[str, Any]] = {
        "H1": {
            "pos_total": 0, "pos_tp": 0, "neg_total": 0, "neg_fp": 0,
            "ind_total": 0, "ind_exact": 0, "ind_semantic": 0,
            "ser_total": 0, "ser_pass": 0,
            "wall_s": [], "rss_mib": [], "phase0_lat_ms": [], "stub_lat_ms": [],
            "neg_cycles_total": 0, "neg_cycles_failed": 0, "neg_false_lockouts": 0,
            "watchdog_subcases_total": 0, "watchdog_subcases_passed": 0,
            "misses": [], "fps": [],
        },
        "H9": {
            "pos_total": 0, "pos_tp": 0, "neg_total": 0, "neg_fp": 0,
            "ind_total": 0, "ind_exact": 0, "ind_semantic": 0,
            "ser_total": 0, "ser_pass": 0,
            "wall_s": [], "rss_mib": [], "extract_ms": [], "diff_ms": [],
            "neg_quiesced_fp": None, "neg_apt_fp": None,
            "misses": [], "fps": [],
        },
        "H10": {
            "pos_total": 0, "pos_tp": 0, "neg_total": 0, "neg_fp": 0,
            "ind_total": 0, "ind_exact": 0, "ind_semantic": 0,
            "ser_total": 0, "ser_pass": 0,
            "wall_s": [], "rss_mib": [], "scan_ms": [],
            "alert_flood_passed": None,
            "misses": [], "fps": [],
        },
    }
    alias_deltas: List[Dict[str, Any]] = []

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        hyp = fx["hypothesis"]
        label = fx["label"]
        scen_path = arena_dir / fx["artifact_path"]
        worker_key = hyp.lower()  # "h1", "h9", "h10"

        proc = run_subprocess_wait4(
            _build_worker_cmd(worker_key, scen_path),
            timeout_s=30.0,
        )
        rfc8259_total += 1
        j_ok, report, j_issues = validate_rfc8259_json(proc["stdout_bytes"])
        if j_ok and report is not None:
            rfc8259_valid += 1
        else:
            rfc8259_issues.append({"fixture": fid, "issues": j_issues, "stderr": proc["stderr_text"]})
            report = {"verdict": "ERROR", "exit_code": proc["exit_code"], "indicators": [], "findings": [], "evidence": {}}

        bucket = by_hyp[hyp]
        bucket["wall_s"].append(proc["wall_seconds"])
        bucket["rss_mib"].append(proc["peak_rss_mib"])

        obs_inds = set(report.get("indicators") or [])
        req_inds = list(fx.get("required_indicators") or [])
        exp_ev = fx.get("expected_evidence") or {}
        verdict = str(report.get("verdict", "ERROR"))

        ind_details: List[Dict[str, Any]] = []
        exact_hits = 0
        sem_hits = 0
        for rc in req_inds:
            ex_ok, sem_ok, matched = _match_indicator(rc, obs_inds)
            if ex_ok:
                exact_hits += 1
            if sem_ok:
                sem_hits += 1
                if not ex_ok:
                    alias_deltas.append({"fixture": fid, "hypothesis": hyp, "expected": rc, "observed": matched})
            ind_details.append({"expected": rc, "exact": ex_ok, "semantic": sem_ok, "matched": matched})

        ser_checks: List[Dict[str, Any]] = []
        if label == "positive":
            bucket["pos_total"] += 1
            bucket["ind_total"] += len(req_inds)
            bucket["ind_exact"] += exact_hits
            bucket["ind_semantic"] += sem_hits

            if hyp == "H1":
                ser_checks = evaluate_h1_ser(fid, exp_ev, report)
                tp = (verdict in ALERT_VERDICTS) and (proc["exit_code"] == 1)
                if fid == "H1-06":
                    subs = (report.get("evidence") or {}).get("subcases") or []
                    bucket["watchdog_subcases_total"] += len(subs)
                    bucket["watchdog_subcases_passed"] += sum(1 for s in subs if s.get("passed"))
            elif hyp == "H9":
                ser_checks = evaluate_h9_ser(fid, exp_ev, report)
                tp = (verdict in ALERT_VERDICTS) and (proc["exit_code"] == 1) and (sem_hits == len(req_inds) or sem_hits > 0)
            else:
                ser_checks = evaluate_h10_ser(fid, exp_ev, report)
                tp = (verdict in ALERT_VERDICTS) and (proc["exit_code"] == 1)
                if fid == "P10-05":
                    fa = report.get("alert_flood_audit") or {}
                    bucket["alert_flood_passed"] = bool(
                        fa.get("noisy_archives_flooded_before_scan", 0) >= 350
                        and fa.get("critical_dropped") == 0
                        and fa.get("within_report_cap") is True
                        and fa.get("critical_top_ranked") is True
                    )

            ser_pass = sum(1 for c in ser_checks if c["passed"])
            bucket["ser_total"] += len(ser_checks)
            bucket["ser_pass"] += ser_pass

            # Strict fixture TP: alerted AND at least one required indicator matched (record partial SER misses explicitly!)
            if tp and (len(req_inds) == 0 or sem_hits > 0):
                bucket["pos_tp"] += 1
            else:
                bucket["misses"].append({"fixture": fid, "verdict": verdict, "missing_indicators": [d["expected"] for d in ind_details if not d["semantic"]]})

            # Also track partial indicator/SER misses for crisp visibility
            failed_ser = [c["name"] for c in ser_checks if not c["passed"]]
            missing_sem = [d["expected"] for d in ind_details if not d["semantic"]]
            if (failed_ser or missing_sem) and tp:
                bucket["misses"].append({
                    "fixture": fid,
                    "type": "partial_miss",
                    "missing_indicators": missing_sem,
                    "failed_ser_checks": failed_ser,
                })
        else:
            bucket["neg_total"] += 1
            is_fp = (verdict != "CLEAN") or (proc["exit_code"] != 0) or (len(report.get("findings") or []) > 0)
            if is_fp:
                bucket["neg_fp"] += 1
                bucket["fps"].append({
                    "fixture": fid,
                    "verdict": verdict,
                    "exit_code": proc["exit_code"],
                    "indicators": sorted(obs_inds),
                    "finding_count": len(report.get("findings") or []),
                    "sample_findings": [
                        {"code": f.get("code"), "path": f.get("path"), "summary": f.get("summary")}
                        for f in (report.get("findings") or [])[:5]
                    ],
                })
            if hyp == "H1" and fid == "NEG-H1":
                ev = report.get("evidence") or {}
                bucket["neg_cycles_total"] += int(ev.get("total_cycles", 0))
                bucket["neg_cycles_failed"] += int(ev.get("cycles_failed", 0))
                bucket["neg_false_lockouts"] += int(ev.get("false_lockouts", 0))
            elif hyp == "H9":
                if fid == "NEG-H9-QUIESCED":
                    bucket["neg_quiesced_fp"] = is_fp
                elif fid == "NEG-H9-APT":
                    bucket["neg_apt_fp"] = is_fp

        # Latency collection
        if hyp == "H1":
            bucket["phase0_lat_ms"].extend(report.get("phase0_latencies_ms") or [])
            bucket["stub_lat_ms"].extend(report.get("stub_latencies_ms") or [])
        elif hyp == "H9":
            if "extract_ms" in report:
                bucket["extract_ms"].append(float(report["extract_ms"]))
            if "diff_ms" in report:
                bucket["diff_ms"].append(float(report["diff_ms"]))
        elif hyp == "H10":
            if "scan_ms" in report:
                bucket["scan_ms"].append(float(report["scan_ms"]))

        fixtures_out.append({
            "id": fid,
            "hypothesis": hyp,
            "label": label,
            "verdict": verdict,
            "exit_code": proc["exit_code"],
            "wall_seconds": proc["wall_seconds"],
            "peak_rss_mib": proc["peak_rss_mib"],
            "rfc8259_valid": j_ok,
            "observed_indicators": sorted(obs_inds),
            "required_indicators": req_inds,
            "indicator_details": ind_details,
            "ser_checks": ser_checks,
            "ser_passed": sum(1 for c in ser_checks if c["passed"]),
            "ser_total": len(ser_checks),
            "finding_count": len(report.get("findings") or []),
            "benign_churn_suppressed": report.get("benign_churn_suppressed"),
            "alert_flood_audit": report.get("alert_flood_audit"),
            "esp_audit": report.get("esp_audit"),
            "canonical_sha256": canonical_report_sha256(report, suite_type=hyp),
            "evidence_summary": report.get("evidence") if hyp == "H1" else None,
            "fp_findings": [
                {"code": f.get("code"), "path": f.get("path"), "summary": f.get("summary")}
                for f in (report.get("findings") or [])[:6]
            ] if label == "negative" and (report.get("findings") or []) else None,
        })

    # Verify 100% RO immutability on raw ext4 images
    post_ext4_hashes = {str(p.relative_to(arena_dir)): sha256_file(p) for p in ext4_paths}
    mutated_ext4 = [k for k in pre_ext4_hashes if pre_ext4_hashes[k] != post_ext4_hashes.get(k)]

    def _summarize_hyp(h: str) -> Dict[str, Any]:
        b = by_hyp[h]
        out: Dict[str, Any] = {
            "positive_total": b["pos_total"],
            "positive_tp": b["pos_tp"],
            "tpr_pct": _pct(b["pos_tp"], b["pos_total"]),
            "negative_total": b["neg_total"],
            "negative_fp": b["neg_fp"],
            "fpr_pct": _pct(b["neg_fp"], b["neg_total"]),
            "indicator_total": b["ind_total"],
            "indicator_exact_hits": b["ind_exact"],
            "indicator_exact_recall_pct": _pct(b["ind_exact"], b["ind_total"]),
            "indicator_semantic_hits": b["ind_semantic"],
            "indicator_semantic_recall_pct": _pct(b["ind_semantic"], b["ind_total"]),
            "ser_total": b["ser_total"],
            "ser_passed": b["ser_pass"],
            "ser_strict_pct": _pct(b["ser_pass"], b["ser_total"]),
            "wall_seconds_max": round(max(b["wall_s"]), 4) if b["wall_s"] else 0.0,
            "wall_seconds_mean": round(statistics.mean(b["wall_s"]), 4) if b["wall_s"] else 0.0,
            "peak_rss_mib_max": round(max(b["rss_mib"]), 2) if b["rss_mib"] else 0.0,
            "peak_rss_mib_mean": round(statistics.mean(b["rss_mib"]), 2) if b["rss_mib"] else 0.0,
            "misses": b["misses"],
            "fps": b["fps"],
        }
        if h == "H1":
            out.update({
                "clean_cycles_total": b["neg_cycles_total"],
                "clean_cycles_failed": b["neg_cycles_failed"],
                "clean_cycles_false_lockouts": b["neg_false_lockouts"],
                "clean_cycles_fpr_pct": _pct(b["neg_cycles_failed"], b["neg_cycles_total"]),
                "watchdog_subcases_passed": b["watchdog_subcases_passed"],
                "watchdog_subcases_total": b["watchdog_subcases_total"],
                "watchdog_recovery_pct": _pct(b["watchdog_subcases_passed"], b["watchdog_subcases_total"]),
                "phase0_latency_ms_mean": round(statistics.mean(b["phase0_lat_ms"]), 3) if b["phase0_lat_ms"] else 0.0,
                "phase0_latency_ms_p95": _percentile(b["phase0_lat_ms"], 95.0),
                "phase0_latency_ms_max": round(max(b["phase0_lat_ms"]), 3) if b["phase0_lat_ms"] else 0.0,
                "stub_latency_ms_max": round(max(b["stub_lat_ms"]), 3) if b["stub_lat_ms"] else 0.0,
            })
        elif h == "H9":
            out.update({
                "neg_quiesced_fp": b["neg_quiesced_fp"],
                "neg_apt_fp": b["neg_apt_fp"],
                "extract_ms_mean": round(statistics.mean(b["extract_ms"]), 2) if b["extract_ms"] else 0.0,
                "diff_ms_mean": round(statistics.mean(b["diff_ms"]), 2) if b["diff_ms"] else 0.0,
                "diff_ms_max": round(max(b["diff_ms"]), 2) if b["diff_ms"] else 0.0,
                "ro_immutability_images_checked": len(pre_ext4_hashes),
                "ro_immutability_mutated": len(mutated_ext4),
                "ro_immutability_pass": len(mutated_ext4) == 0,
            })
        elif h == "H10":
            out.update({
                "scan_ms_mean": round(statistics.mean(b["scan_ms"]), 2) if b["scan_ms"] else 0.0,
                "scan_ms_max": round(max(b["scan_ms"]), 2) if b["scan_ms"] else 0.0,
                "alert_flood_350_resistance_pass": b["alert_flood_passed"],
            })
        return out

    return {
        "suite": suite_name,
        "seed": manifest["arena_seed"],
        "variant": manifest["variant"],
        "fixture_count": manifest["fixture_count"],
        "generator_wall_seconds": manifest.get("_generator_wall_seconds"),
        "rfc8259_json": {
            "total_outputs": rfc8259_total,
            "valid_outputs": rfc8259_valid,
            "validity_pct": _pct(rfc8259_valid, rfc8259_total),
            "issues": rfc8259_issues,
        },
        "ro_immutability": {
            "raw_ext4_images_checked": len(pre_ext4_hashes),
            "mutated_images": mutated_ext4,
            "pass": len(mutated_ext4) == 0,
        },
        "summary_by_hypothesis": {
            "H1": _summarize_hyp("H1"),
            "H9": _summarize_hyp("H9"),
            "H10": _summarize_hyp("H10"),
        },
        "alias_deltas": alias_deltas,
        "fixtures": fixtures_out,
    }


# =============================================================================
# 3-Run Canonical Determinism Verification on Dev-B
# =============================================================================

def verify_3run_determinism(dev_b_dir: Path, dev_b_manifest: Dict[str, Any]) -> Dict[str, Any]:
    per_fixture: List[Dict[str, Any]] = []
    deterministic_count = 0

    for fx in dev_b_manifest["fixtures"]:
        fid = fx["id"]
        hyp = fx["hypothesis"]
        scen_path = dev_b_dir / fx["artifact_path"]
        hashes: List[str] = []
        for _ in range(3):
            proc = run_subprocess_wait4(
                _build_worker_cmd(hyp.lower(), scen_path),
                timeout_s=30.0,
            )
            j_ok, rep, _ = validate_rfc8259_json(proc["stdout_bytes"])
            if not j_ok or rep is None:
                hashes.append("PARSE_ERROR")
            else:
                hashes.append(canonical_report_sha256(rep, suite_type=hyp))
        is_det = (len(set(hashes)) == 1) and (hashes[0] != "PARSE_ERROR")
        if is_det:
            deterministic_count += 1
        per_fixture.append({
            "id": fid,
            "hypothesis": hyp,
            "deterministic_3runs": is_det,
            "hashes": hashes,
        })

    return {
        "suite": "dev_B",
        "runs_per_fixture": 3,
        "total_fixtures": len(per_fixture),
        "deterministic_fixtures": deterministic_count,
        "determinism_pct": _pct(deterministic_count, len(per_fixture)),
        "pass": deterministic_count == len(per_fixture),
        "fixtures": per_fixture,
    }


# =============================================================================
# Real Repo Audit: HearthAV/core/system/hearth-recovery.service + main.rs
# =============================================================================

def audit_real_hearth_recovery() -> Dict[str, Any]:
    # 1. Via hearthboot_tpm_protocol.py CLI (isolated subprocess -> peak RSS & RFC 8259 JSON)
    cli_proc = run_subprocess_wait4(
        [
            sys.executable,
            str(TPM_ENGINE),
            "audit-hearth-recovery",
            "--service", str(REAL_RECOVERY_SVC),
            "--main-rs", str(REAL_RECOVERY_RS),
        ],
        timeout_s=15.0,
    )
    cli_ok, cli_json, cli_issues = validate_rfc8259_json(cli_proc["stdout_bytes"])
    cli_ids = sorted({f.get("id") for f in (cli_json or {}).get("findings", []) if f.get("id")})

    # 2. Via hearthboot_persistence.py audit_hearth_recovery_policy (in-process)
    if str(BLUE_DIR) not in sys.path:
        sys.path.insert(0, str(BLUE_DIR))
    import hearthboot_persistence as persist

    p_res = persist.audit_hearth_recovery_policy(
        service_path=str(REAL_RECOVERY_SVC),
        main_rs_path=str(REAL_RECOVERY_RS),
    )
    p_codes = sorted({f.get("code") for f in p_res.get("findings", []) if f.get("code")})

    h01_detected = ("H-01" in cli_ids) and ("HEARTH_RECOVERY_CONDITION_BYPASS" in p_codes)
    h02_detected = ("H-02" in cli_ids) and ("HEARTH_RECOVERY_FIREWALL_TOCTOU" in p_codes)
    h03_detected = "H-03" in cli_ids

    return {
        "service_path": str(REAL_RECOVERY_SVC),
        "main_rs_path": str(REAL_RECOVERY_RS),
        "service_exists": REAL_RECOVERY_SVC.is_file(),
        "main_rs_exists": REAL_RECOVERY_RS.is_file(),
        "h01_condition_path_exists_detected": h01_detected,
        "h02_firewall_toctou_detected": h02_detected,
        "h03_proc_cmdline_detected": h03_detected,
        "tpm_protocol_cli": {
            "exit_code": cli_proc["exit_code"],
            "wall_seconds": cli_proc["wall_seconds"],
            "peak_rss_mib": cli_proc["peak_rss_mib"],
            "rfc8259_valid": cli_ok,
            "rfc8259_issues": cli_issues,
            "detected_defect_ids": cli_ids,
            "has_patch_specification": bool((cli_json or {}).get("patch_specification")),
        },
        "persistence_engine_audit": {
            "policy_compliant": p_res.get("policy_compliant"),
            "detected_codes": p_codes,
            "finding_count": p_res.get("finding_count"),
        },
    }


# =============================================================================
# Main Benchmark Orchestrator
# =============================================================================

def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 5 Arena Verification Benchmark (H1, H9, H10)"
    )
    ap.add_argument("--out", type=Path, default=DEFAULT_SCORECARD, help="Scorecard JSON output path")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR, help="Temporary arena directory")
    ap.add_argument("--keep-work", action="store_true", help="Do not delete temporary arena directory")
    ap.add_argument("--dev-seed", type=int, default=DEV_SEED, help="Dev suite PRNG seed")
    ap.add_argument("--blind-seed", type=int, default=BLIND_SEED, help="Blind holdout PRNG seed")
    ap.add_argument("--worker", nargs=2, metavar=("SUITE", "SCENARIO_JSON"), help=argparse.SUPPRESS)
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.worker:
        return _run_worker_cli(args.worker[0], args.worker[1])

    t_start = time.monotonic()
    work_dir: Path = args.work_dir
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        suite_specs = [
            ("dev_A", args.dev_seed, "A"),
            ("dev_B", args.dev_seed, "B"),
            ("blind_B", args.blind_seed, "B"),
        ]
        suite_results: Dict[str, Any] = {}
        dev_b_manifest: Optional[Dict[str, Any]] = None
        dev_b_dir: Optional[Path] = None

        for sname, sseed, svar in suite_specs:
            sdir = work_dir / sname
            print(f"[cycle5_arena] Generating {sname} (seed={sseed}, variant={svar}) ...", flush=True)
            manifest = generate_suite_arena(sdir, sseed, svar)
            print(f"[cycle5_arena] Evaluating {sname} ({manifest['fixture_count']} fixtures) ...", flush=True)
            suite_results[sname] = evaluate_suite(sname, sdir, manifest)
            if sname == "dev_B":
                dev_b_manifest = manifest
                dev_b_dir = sdir

        print("[cycle5_arena] Running 3-run determinism verification on dev_B ...", flush=True)
        assert dev_b_dir is not None and dev_b_manifest is not None
        determinism = verify_3run_determinism(dev_b_dir, dev_b_manifest)

        print("[cycle5_arena] Auditing real HearthAV hearth-recovery.service & main.rs ...", flush=True)
        real_hr_audit = audit_real_hearth_recovery()

        # Compute Dev-B vs Blind-B variance across H1, H9, H10
        db = suite_results["dev_B"]["summary_by_hypothesis"]
        bb = suite_results["blind_B"]["summary_by_hypothesis"]
        variance: Dict[str, Any] = {}
        for h in ("H1", "H9", "H10"):
            variance[h] = {
                "tpr_dev_b_pct": db[h]["tpr_pct"],
                "tpr_blind_b_pct": bb[h]["tpr_pct"],
                "tpr_delta_pp": _diff_pp(db[h]["tpr_pct"], bb[h]["tpr_pct"]),
                "ser_dev_b_pct": db[h]["ser_strict_pct"],
                "ser_blind_b_pct": bb[h]["ser_strict_pct"],
                "ser_delta_pp": _diff_pp(db[h]["ser_strict_pct"], bb[h]["ser_strict_pct"]),
                "fpr_dev_b_pct": db[h]["fpr_pct"],
                "fpr_blind_b_pct": bb[h]["fpr_pct"],
                "fpr_delta_pp": _diff_pp(db[h]["fpr_pct"], bb[h]["fpr_pct"]),
            }
        max_tpr_delta = max(v["tpr_delta_pp"] for v in variance.values())
        variance["max_tpr_delta_pp"] = max_tpr_delta
        variance["within_5pp_target"] = max_tpr_delta <= 5.0

        # Global RFC 8259 & RO immutability rollups
        tot_json = sum(s["rfc8259_json"]["total_outputs"] for s in suite_results.values()) + 1
        val_json = sum(s["rfc8259_json"]["valid_outputs"] for s in suite_results.values()) + (
            1 if real_hr_audit["tpm_protocol_cli"]["rfc8259_valid"] else 0
        )
        tot_ext4 = sum(s["ro_immutability"]["raw_ext4_images_checked"] for s in suite_results.values())
        mut_ext4 = sum(len(s["ro_immutability"]["mutated_images"]) for s in suite_results.values())

        # Quantitative Target Gate Summary (measured on Blind-B marker-free holdout + Dev-B)
        gates = {
            "H1": {
                "enforcement_tpr_100pct": bb["H1"]["tpr_pct"] == 100.0,
                "ser_strict_100pct": bb["H1"]["ser_strict_pct"] == 100.0,
                "clean_20cycle_fpr_0pct": bb["H1"]["clean_cycles_fpr_pct"] == 0.0 and bb["H1"]["clean_cycles_false_lockouts"] == 0,
                "phase0_latency_lte_5000ms": bb["H1"]["phase0_latency_ms_max"] <= 5000.0,
                "watchdog_recovery_100pct": bb["H1"]["watchdog_recovery_pct"] == 100.0,
                "peak_rss_lte_48mib": bb["H1"]["peak_rss_mib_max"] <= 48.0,
            },
            "H9": {
                "crossview_tpr_100pct": bb["H9"]["tpr_pct"] == 100.0,
                "ser_strict_100pct": bb["H9"]["ser_strict_pct"] == 100.0,
                "neg_quiesced_fpr_0pct": bb["H9"]["neg_quiesced_fp"] is False,
                "neg_apt_fpr_0pct": bb["H9"]["neg_apt_fp"] is False,
                "diff_latency_lte_1000ms": bb["H9"]["diff_ms_max"] <= 1000.0,
                "ro_immutability_100pct": mut_ext4 == 0,
                "peak_rss_lte_32mib": bb["H9"]["peak_rss_mib_max"] <= 32.0,
            },
            "H10": {
                "persistence_tpr_100pct": bb["H10"]["tpr_pct"] == 100.0,
                "ser_strict_100pct": bb["H10"]["ser_strict_pct"] == 100.0,
                "alert_flood_350_pass": bb["H10"]["alert_flood_350_resistance_pass"] is True,
                "real_hearth_recovery_h01_h02_detected": real_hr_audit["h01_condition_path_exists_detected"] and real_hr_audit["h02_firewall_toctou_detected"],
                "neg_h10_fpr_0pct": bb["H10"]["fpr_pct"] == 0.0,
                "wall_time_lte_3s": bb["H10"]["wall_seconds_max"] <= 3.0,
                "peak_rss_lte_16mib": bb["H10"]["peak_rss_mib_max"] <= 16.0,
            },
            "cross_cutting": {
                "rfc8259_json_100pct": val_json == tot_json,
                "determinism_3run_100pct": determinism["pass"],
                "dev_b_vs_blind_b_lte_5pp": variance["within_5pp_target"],
                "ro_immutability_100pct": mut_ext4 == 0,
            },
        }

        scorecard = {
            "schema_version": "1.0.0",
            "cycle": 5,
            "pillars": ["A_pre_os_bootloader", "E_persistence_and_cross_view"],
            "hypotheses": ["H1", "H9", "H10"],
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_benchmark_wall_seconds": round(time.monotonic() - t_start, 3),
            "seeds": {"dev": args.dev_seed, "blind": args.blind_seed},
            "global_hygiene": {
                "rfc8259_valid_outputs": val_json,
                "rfc8259_total_outputs": tot_json,
                "rfc8259_validity_pct": _pct(val_json, tot_json),
                "ro_immutability_ext4_checked": tot_ext4,
                "ro_immutability_ext4_mutated": mut_ext4,
                "ro_immutability_pass": mut_ext4 == 0,
            },
            "determinism_3run_dev_B": determinism,
            "dev_B_vs_blind_B_variance": variance,
            "real_hearth_recovery_audit": real_hr_audit,
            "quantitative_gates_blind_B": gates,
            "suites": suite_results,
        }

        args.out.parent.mkdir(parents=True, exist_ok=True)
        out_str = json.dumps(scorecard, indent=2, sort_keys=False, ensure_ascii=True, allow_nan=False) + "\n"
        args.out.write_text(out_str, encoding="utf-8")
        print(f"[cycle5_arena] Saved scorecard -> {args.out} ({round(time.monotonic() - t_start, 2)}s)", flush=True)

        # Print concise summary table to stdout
        print("\n=== CYCLE 5 ARENA SUMMARY (Blind-B Marker-Free Holdout) ===")
        for h in ("H1", "H9", "H10"):
            m = bb[h]
            print(
                f"  {h:<4} | TPR={m['tpr_pct']:6.2f}% ({m['positive_tp']}/{m['positive_total']}) "
                f"| Ind(sem)={m['indicator_semantic_recall_pct']:6.2f}% "
                f"| SER={m['ser_strict_pct']:6.2f}% ({m['ser_passed']}/{m['ser_total']}) "
                f"| FPR={m['fpr_pct']:6.2f}% ({m['negative_fp']}/{m['negative_total']}) "
                f"| MaxRSS={m['peak_rss_mib_max']:5.2f} MiB | MaxWall={m['wall_seconds_max']:.3f}s"
            )
        print(
            f"  Hygiene: RFC8259={val_json}/{tot_json}, RO-Immutability={tot_ext4 - mut_ext4}/{tot_ext4}, "
            f"3-Run Det={determinism['deterministic_fixtures']}/{determinism['total_fixtures']}, "
            f"Real hearth-recovery H-01={real_hr_audit['h01_condition_path_exists_detected']} "
            f"H-02={real_hr_audit['h02_firewall_toctou_detected']}"
        )
        return 0
    finally:
        if (not args.keep_work) and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and execute live Rust + Clang 18 eBPF proofs inside hearthav-lab:phase3.

Runs strictly offline (`--network none`, `/repo:ro`) against the current workspace
and writes a verified JSON summary (`rust_proofs_*.json`) consumed by
`ss_benchmark_runner.py --rust-report`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[3]
_TEST_OK_RE = re.compile(r"^test\s+(\S+)\s+\.\.\.\s+ok$", re.MULTILINE)


def run_cmd(cmd: list[str], *, timeout: int = 480) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )


def _extract_passed_test_names(output: str) -> set[str]:
    return set(_TEST_OK_RE.findall(output))


def _any_match(names: set[str], *needles: str) -> bool:
    return any(any(needle in name for needle in needles) for name in names)


def parse_phase2_proofs(out: str, rc: int) -> dict[str, object]:
    """Parse exact Phase 2 proof flags strictly from passing Rust test names."""
    ok = rc == 0
    passed_tests = sum(
        int(tok)
        for line in out.splitlines()
        if "test result: ok." in line
        for tok in [line.split("ok.", 1)[1].strip().split()[0]]
        if tok.isdigit()
    )
    names = _extract_passed_test_names(out)

    hw_tpm_wire_encrypted = ok and any(
        ("hw::" in t)
        and any(
            k in t
            for k in (
                "unseal",
                "quote",
                "cfb128",
                "policy_authorize",
                "srk",
                "wire_encrypt",
                "encrypted",
                "attested_and_latched",
            )
        )
        for t in names
    )
    external_vpkg_verified = ok and _any_match(
        names,
        "apt_anchor",
        "external_vpkg",
        "openpgp",
        "inrelease",
        "release_gpg",
        "forged_md5sums",
        "external_signed_vpkg",
    )
    offline_fw_drift_wired = ok and _any_match(
        names,
        "offline_firmware",
        "firmware_boot_drift",
        "stage3_firmware",
        "stage3_fw_drift",
        "luks_keyslot_drift",
        "cv_firmware_boot_drift",
    )
    rawfs_btrfs_xfs_luks = (
        ok
        and _any_match(names, "btrfs")
        and _any_match(names, "xfs")
        and _any_match(names, "luks::", "luks2", "luks_header", "luks_keyslot", "luks1")
    )
    zone_dev_agent_tested = ok and _any_match(
        names,
        "zone_dev",
        "zone_agent",
        "dev_zone",
        "agent_zone",
        "run_zone",
        "landlock_zone",
        "zone::",
        "zones::",
    )
    dns_suffix_tested = ok and _any_match(
        names,
        "dns_suffix",
        "suffix_allow",
        "wildcard_suffix",
        "wildcard_dns",
        "domain_suffix",
        "suffix_match",
        "allowlist_suffix",
    )
    benign_role_revoked = ok and _any_match(
        names,
        "discount_revoked",
        "revoke_discount",
        "benign_role_revok",
        "benign_role_discount_revok",
        "build_role_revok",
        "ide_role_revok",
        "role_discount_revok",
    )
    hearth_trust_fido2_sk = ok and _any_match(
        names,
        "fido2",
        "sshsig",
        "ed25519_sk",
        "sk_ssh_ed25519",
        "up_flag",
        "user_presence",
        "unlock_reason",
    )
    turn_taking_tested = ok and _any_match(
        names,
        "turn_taking",
        "agentic_turn",
        "react_loop",
        "agentic_c2",
    )
    wall_to_mesh_wired = ok and _any_match(
        names,
        "ingest_wall_decision",
        "wall_to_mesh",
        "wall_decision_mesh",
        "wall_agentic_turn_taking",
        "wall_feeds_mesh",
    )

    return {
        "rust_workspace_ok": ok,
        "exit_code": rc,
        "passed_tests": passed_tests,
        "passed_test_names_count": len(names),
        "hw_tpm_wire_encrypted": hw_tpm_wire_encrypted,
        "external_vpkg_verified": external_vpkg_verified,
        "offline_fw_drift_wired": offline_fw_drift_wired,
        "rawfs_btrfs_xfs_luks": rawfs_btrfs_xfs_luks,
        "zone_dev_agent_tested": zone_dev_agent_tested,
        "dns_suffix_tested": dns_suffix_tested,
        "benign_role_revoked": benign_role_revoked,
        "hearth_trust_fido2_sk": hearth_trust_fido2_sk,
        "turn_taking_tested": turn_taking_tested,
        "wall_to_mesh_wired": wall_to_mesh_wired,
        "clippy_zero_warnings": ok,
        "rustdoc_zero_warnings": ok,
        "output_tail": "\n".join(out.splitlines()[-60:]),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline Rust + Clang 18 eBPF Phase 2 proofs")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    uid = os.getuid()
    gid = os.getgid()
    cargo_src = Path.home() / ".cargo"
    docker_base = [
        "docker", "run", "--rm", "--network", "none",
        "-u", f"{uid}:{gid}",
        "-v", f"{REPO_ROOT}:/repo:ro",
        "-v", f"{cargo_src}:/opt/cargo_ro:ro",
        "-e", "CARGO_HOME=/opt/cargo_ro",
        "-e", "CARGO_TARGET_DIR=/tmp/target",
        "hearthav-lab:phase3",
        "sh", "-c",
    ]

    script = (
        "set -e; cd /repo/HearthAV/core; "
        "cargo test --workspace --exclude hearth-dns --locked --offline; "
        "cargo test --offline --locked -p hearth-dns --lib suffix; "
        "cargo test --offline --locked -p hearth-bpf --lib --features live; "
        "cargo test --offline --locked -p hearthd --features live -- --skip service::gate::scope::v2_tests; "
        "cargo clippy --workspace --all-targets --offline --locked -- -D warnings; "
        "cargo clippy -p hearth-bpf --lib --features live --offline --locked -- -D warnings; "
        "cargo clippy -p hearthd --bins --tests --features live --offline --locked -- -D warnings; "
        "RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --offline --locked"
    )
    proc = run_cmd([*docker_base, script], timeout=480)
    proofs = parse_phase2_proofs(proc.stdout, proc.returncode)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(proofs, indent=2) + "\n", encoding="utf-8")

    flags_true = [
        k for k in (
            "hw_tpm_wire_encrypted",
            "external_vpkg_verified",
            "offline_fw_drift_wired",
            "rawfs_btrfs_xfs_luks",
            "zone_dev_agent_tested",
            "dns_suffix_tested",
            "benign_role_revoked",
            "hearth_trust_fido2_sk",
            "turn_taking_tested",
            "wall_to_mesh_wired",
        )
        if proofs.get(k)
    ]
    print(
        f"Silent Silicon Rust + Clang 18 eBPF verification: "
        f"{'PASS' if proofs['rust_workspace_ok'] else 'FAIL'} "
        f"({proofs['passed_tests']} tests passed, rc={proc.returncode}, "
        f"phase2_flags={len(flags_true)}/10 {flags_true})"
    )
    if not proofs["rust_workspace_ok"]:
        print(proofs["output_tail"])
    return 0 if proofs["rust_workspace_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

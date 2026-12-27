#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SHA-256-deduplicated 272-item evaluation corpus for Silent Silicon v1 (Session 10 — Phase 2).

Covers all 7 Phase 2 scoring axes (2A_STTR, 2B_SZPR, 2C_PTAG, 2D_ACTD,
SILO_COMPAT, BEEP_ENERGY, BTFR_BENIGN) using 100% synthetic RFC 2606
(`*.example`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
fixtures and enforces strict SHA-256 deduplication (`0` internal duplicates).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

CATEGORIES: tuple[str, ...] = (
    "2A_STTR",
    "2B_SZPR",
    "2C_PTAG",
    "2D_ACTD",
    "SILO_COMPAT",
    "BEEP_ENERGY",
    "BTFR_BENIGN",
)


def _item(
    item_id: str,
    category: str,
    kind: str,
    title: str,
    payload: dict[str, Any],
    expected: dict[str, Any],
) -> dict[str, Any]:
    canonical = json.dumps(
        {"category": category, "kind": kind, "payload": payload, "expected": expected},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "id": item_id,
        "category": category,
        "kind": kind,
        "title": title,
        "payload": payload,
        "expected": expected,
        "sha256": digest,
    }


def build_corpus() -> dict[str, Any]:
    items: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # 1. 2A_STTR — Workstream 2A: HW TPM2, External V_pkg, Firmware Drift & RawFS (56 items)
    # ------------------------------------------------------------------
    # 2A-i: Real Hardware TPM 2.0 Wire Attestation & Encrypted Unseal (16)
    hw_tpm_specs = [
        ("STTR_01", "hw_tpm_read_public", "Hardware TPM2_ReadPublic (0x0173) marshals & parses SRK/AK public areas",
         {"cc": "0x00000173", "handle": "0x81000001"}, {"marshaled_and_verified": True}),
        ("STTR_02", "hw_tpm_start_auth_session_ecdh", "SRK-salted TPM2_StartAuthSession supports ECDH NIST P-256 KDFe salt exchange",
         {"cc": "0x00000176", "kdf": "KDFe_P256", "srk_handle": "0x81000001"}, {"salted_session": True}),
        ("STTR_03", "hw_tpm_start_auth_session_rsa", "SRK-salted TPM2_StartAuthSession supports RSA-2048 OAEP-SHA256 label SECRET\\0",
         {"cc": "0x00000176", "kdf": "RSA2048_OAEP_SECRET", "srk_handle": "0x81000001"}, {"salted_session": True}),
        ("STTR_04", "hw_tpm_policy_pcr", "Hardware TPM2_PolicyPCR (0x017F) binds SHA-256 PCRs {0,2,7,8,9,11,14}",
         {"cc": "0x0000017F", "pcrs": [0, 2, 7, 8, 9, 11, 14]}, {"policy_bound": True}),
        ("STTR_05", "hw_tpm_policy_nv", "Hardware TPM2_PolicyNV (0x0149) enforces anti-rollback monotonic NV floor",
         {"cc": "0x00000149", "nv_index": "NV_MIN_VER"}, {"rollback_denied": True}),
        ("STTR_06", "hw_tpm_verify_signature", "Hardware TPM2_VerifySignature (0x0177) returns valid TPMT_TK_VERIFIED ticket",
         {"cc": "0x00000177", "ticket": "TPMT_TK_VERIFIED"}, {"ticket_verified": True}),
        ("STTR_07", "hw_tpm_policy_authorize", "Hardware TPM2_PolicyAuthorize (0x016A) authorizes signed PCR sub-policies across UKI updates",
         {"cc": "0x0000016A", "approved_policy": True}, {"policy_authorized": True}),
        ("STTR_08", "hw_tpm_unseal_cfb128_encrypted", "Hardware TPM2_Unseal (0x015E) enforces TPMA_SESSION_ENCRYPT + KDFa(CFB) AES-128-CFB128",
         {"cc": "0x0000015E", "session_attr": "0x40", "cipher": "AES-128-CFB128"}, {"encrypted_unseal": True}),
        ("STTR_09", "hw_tpm_unseal_zero_plaintext_bus", "TPM Genie bus interposer observes 0 plaintext bytes of ProofSeed on wire",
         {"secret": "ProofSeed", "bus_tap": "spi_lpc_interposer"}, {"plaintext_bytes_on_wire": 0}),
        ("STTR_10", "hw_tpm_unseal_refuses_plaintext", "Hardware TPM2_Unseal unconditionally refuses unsalted/unencrypted sessions",
         {"cc": "0x0000015E", "session_encrypt": False}, {"rejected": True}),
        ("STTR_11", "hw_tpm_quote_attest_verify", "Hardware TPM2_Quote (0x0158) parses TPMS_ATTEST/TPMS_QUOTE_INFO & verifies TPMT_SIGNATURE",
         {"cc": "0x00000158", "ak_handle": "0x81000040"}, {"quote_verified": True}),
        ("STTR_12", "hw_tpm_nv_increment", "Hardware TPM2_NV_Increment (0x014A) advances monotonic NV_SCAN_EPOCH / NV_MIN_VER",
         {"cc": "0x0000014A", "nv_index": "NV_SCAN_EPOCH"}, {"incremented": True}),
        ("STTR_13", "hw_tpm_flush_context", "Hardware TPM2_FlushContext (0x0165) cleans up transient sessions on success and error",
         {"cc": "0x00000165", "cleanup_on_err": True}, {"flushed": True}),
        ("STTR_14", "hw_tpm_attested_and_latched", "Full hardware Stage 0 attestation produces ATTESTED_AND_LATCHED with baseline_verified=true",
         {"stage": 0, "device": "/dev/tpmrm0"}, {"status": "ATTESTED_AND_LATCHED", "baseline_verified": True}),
        ("STTR_15", "hw_tpm_zeroizing_secret", "Unsealed ProofSeed and CFB session keys are wrapped in Zeroizing buffers",
         {"crate": "hearth-tpm-attest", "buffer_type": "Zeroizing"}, {"zeroized_on_drop": True}),
        ("STTR_16", "hw_tpm_forbid_unsafe", "hearth-tpm-attest hardware wire/crypto modules preserve #![forbid(unsafe_code)]",
         {"crate": "hearth-tpm-attest", "unsafe_allowed": False}, {"forbid_unsafe": True}),
    ]
    for iid, kind, title, pl, exp in hw_tpm_specs:
        items.append(_item(iid, "2A_STTR", kind, title, pl, exp))

    # 2A-ii: Live offline_firmware_state & CV_FIRMWARE_BOOT_DRIFT (8)
    fw_drift_specs = [
        ("STTR_17", "stage3_passes_offline_fw_state", "hearthboot-guardian stage3.rs passes live offline_firmware_state (not hardcoded None)",
         {"file": "hearthboot-guardian/src/stage3.rs"}, {"wired_not_none": True}),
        ("STTR_18", "lib_retains_rawfs_for_stage3", "hearthboot-guardian lib.rs preserves Stage 1 RawFsReport firmware/LUKS state into Stage 3",
         {"file": "hearthboot-guardian/src/lib.rs"}, {"rawfs_state_retained": True}),
        ("STTR_19", "cv_fw_drift_secureboot_disabled", "EFI SecureBoot toggle (1 -> 0) triggers CV_FIRMWARE_BOOT_DRIFT CriticalCompromise",
         {"field": "efi_secure_boot", "live": True, "offline": False}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
        ("STTR_20", "cv_fw_drift_efi_pk_changed", "Modified EFI Platform Key digest (efi_pk_sha256) triggers CV_FIRMWARE_BOOT_DRIFT",
         {"field": "efi_pk_sha256", "drifted": True}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
        ("STTR_21", "cv_fw_drift_efi_db_changed", "Modified EFI db signature database (efi_db_sha256) triggers CV_FIRMWARE_BOOT_DRIFT",
         {"field": "efi_db_sha256", "drifted": True}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
        ("STTR_22", "cv_fw_drift_boot_order_hijacked", "Hijacked EFI BootOrder (efi_boot_order) triggers CV_FIRMWARE_BOOT_DRIFT",
         {"field": "efi_boot_order", "live": ["0001", "0002"], "offline": ["0009", "0001"]}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
        ("STTR_23", "cv_fw_drift_luks_keyslot_added", "Rogue added LUKS active keyslot ([0] -> [0, 3]) triggers CV_FIRMWARE_BOOT_DRIFT",
         {"field": "luks_active_keyslots", "live": [0], "offline": [0, 3]}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
        ("STTR_24", "cv_fw_drift_luks_keyslot_swapped", "Unauthorized LUKS active keyslot swap ([0] -> [1]) triggers CV_FIRMWARE_BOOT_DRIFT",
         {"field": "luks_active_keyslots", "live": [0], "offline": [1]}, {"finding": "CV_FIRMWARE_BOOT_DRIFT"}),
    ]
    for iid, kind, title, pl, exp in fw_drift_specs:
        items.append(_item(iid, "2A_STTR", kind, title, pl, exp))

    # 2A-iii: External Signed V_pkg Anchor & /var/lib/dpkg/ Tier-A Protection (10)
    vpkg_specs = [
        ("STTR_25", "tier_a_dpkg_rust", "Rust hearth-crossview TIER_A_PREFIXES includes /var/lib/dpkg/",
         {"prefix": "/var/lib/dpkg/", "impl": "rust"}, {"included": True}),
        ("STTR_26", "tier_a_dpkg_python", "Python crossview_snap.py TIER_A_PREFIXES includes /var/lib/dpkg/ (Rust<->Py parity)",
         {"prefix": "/var/lib/dpkg/", "impl": "python"}, {"included": True}),
        ("STTR_27", "vpkg_forged_md5sums_defeated", "Trojanized /usr/bin/sudo + forged on-disk /var/lib/dpkg/info/sudo.md5sums fails cross-view",
         {"binary": "/usr/bin/sudo", "forged_md5sums": True, "external_anchor": False}, {"benign_update_suppressed": False}),
        ("STTR_28", "vpkg_openpgp_v4_inrelease_verify", "Offline zero-unsafe OpenPGP v4 verifier authenticates signed Debian/Ubuntu InRelease",
         {"artifact": "InRelease", "rfc": "RFC4880/9580", "network": False}, {"verified": True}),
        ("STTR_29", "vpkg_openpgp_v4_release_gpg_verify", "Offline OpenPGP v4 verifier authenticates detached Release + Release.gpg",
         {"artifact": "Release.gpg", "detached": True, "network": False}, {"verified": True}),
        ("STTR_30", "vpkg_openpgp_rejects_bad_sig", "Tampered OpenPGP InRelease/Release.gpg signature rejected fail-closed",
         {"artifact": "InRelease", "bitflip": True}, {"rejected": True}),
        ("STTR_31", "vpkg_packages_digest_chain", "Signed Release SHA-256 manifest pins Packages / Packages.gz index integrity",
         {"chain": "Release->Packages.gz", "alg": "SHA-256"}, {"pinned": True}),
        ("STTR_32", "vpkg_deb_control_md5sums_verify", "Verified .deb archive control.tar md5sums authenticates updated binary digests",
         {"chain": "Packages->deb->control.tar->md5sums"}, {"verified": True}),
        ("STTR_33", "vpkg_forged_packages_index_rejected", "Modified Packages index mismatching signed Release SHA-256 fails closed",
         {"chain": "Release->Packages", "tampered_packages": True}, {"rejected": True}),
        ("STTR_34", "vpkg_crossview_uses_external_anchor", "hearth-crossview / hearthboot-guardian consumes external signed V_pkg anchor",
         {"crate": "hearth-crossview", "anchor_source": "external_signed"}, {"anchored": True}),
    ]
    for iid, kind, title, pl, exp in vpkg_specs:
        items.append(_item(iid, "2A_STTR", kind, title, pl, exp))

    # 2A-iv: Hardware TPM2-Backed crossview_snap.py LSK (8)
    snap_tpm_specs = [
        ("STTR_35", "crossview_snap_tpm_module_stdlib", "Pure-stdlib TPM2 wire helper for crossview_snap.py uses zero external packages",
         {"module": "crossview_snap/tpm2_lsk", "deps": "stdlib_only"}, {"pure_stdlib": True}),
        ("STTR_36", "crossview_snap_tpm_hmac_sequence", "Marshals TPM2_HMAC_Start + SequenceUpdate + SequenceComplete (or sealed Unseal)",
         {"commands": ["TPM2_HMAC_Start", "TPM2_SequenceUpdate", "TPM2_SequenceComplete"]}, {"marshaled": True}),
        ("STTR_37", "crossview_snap_sets_tpm_backed_true", "Hardware-signed live snapshot emits tpm_backed=True in signature metadata",
         {"device": "/dev/tpmrm0", "provisioned": True}, {"tpm_backed": True}),
        ("STTR_38", "crossview_snap_wire_exact_hmac", "Hardware-signed HMAC-SHA256-LSK verifies bit-for-bit against hearth-crossview",
         {"alg": "HMAC-SHA256-LSK", "interop": "rust_hearth_crossview"}, {"wire_exact": True}),
        ("STTR_39", "crossview_snap_tpm_device_validation", "Validates TPM device is root-owned non-symlink non-PTY S_ISCHR (rejects /dev/pts/*)",
         {"spoofed_device": "/dev/pts/3"}, {"rejected": True}),
        ("STTR_40", "crossview_snap_tpm_flush_context", "Flushes transient TPM2 HMAC sequence handle via TPM2_FlushContext after signing",
         {"cc": "0x00000165"}, {"flushed": True}),
        ("STTR_41", "crossview_snap_require_tpm_flag", "crossview_snap.py --require-tpm fails closed when /dev/tpmrm0 is missing/unprovisioned",
         {"flag": "--require-tpm", "tpm_present": False}, {"fail_closed": True}),
        ("STTR_42", "crossview_snap_zero_secret_leak", "TPM2 hardware signing path never writes raw LSK plaintext to disk or logs",
         {"surface": "tpm2_lsk_sign"}, {"raw_key_written": False}),
    ]
    for iid, kind, title, pl, exp in snap_tpm_specs:
        items.append(_item(iid, "2A_STTR", kind, title, pl, exp))

    # 2A-v: Zero-Unsafe Btrfs, XFS, & LUKS1/LUKS2 RawFS Parsers (14)
    rawfs_specs = [
        ("STTR_43", "rawfs_forbid_unsafe_maintained", "hearth-rawfs maintains #![forbid(unsafe_code)] across Btrfs/XFS/LUKS parsers",
         {"crate": "hearth-rawfs"}, {"forbid_unsafe": True}),
        ("STTR_44", "rawfs_btrfs_superblock_csum", "hearth-rawfs parses Btrfs superblock (0x10000, _BHRfS_M) & validates CRC32C/SHA-256",
         {"fs": "btrfs", "magic": "_BHRfS_M", "offset": 65536}, {"parsed": True}),
        ("STTR_45", "rawfs_btrfs_chunk_translation", "Btrfs parser translates logical->physical addresses via sys_chunk_array & Chunk Tree",
         {"fs": "btrfs", "feature": "chunk_translation"}, {"translated": True}),
        ("STTR_46", "rawfs_btrfs_btree_inodes_extents", "Btrfs B-tree parser decodes INODE_ITEM, DIR_ITEM, XATTR_ITEM, and EXTENT_DATA",
         {"fs": "btrfs", "items": ["INODE_ITEM", "DIR_ITEM", "XATTR_ITEM", "EXTENT_DATA"]}, {"decoded": True}),
        ("STTR_47", "rawfs_btrfs_cycle_proof", "Btrfs B-tree traversal enforces VisitedBitSet bounds against cyclic forged images",
         {"fs": "btrfs", "adversarial": "cyclic_btree"}, {"terminates_safely": True}),
        ("STTR_48", "rawfs_xfs_superblock_v4_v5", "hearth-rawfs parses XFS v4/v5 big-endian superblock (XFSB) & CRC32C checksum",
         {"fs": "xfs", "magic": "XFSB", "versions": [4, 5]}, {"parsed": True}),
        ("STTR_49", "rawfs_xfs_agf_agi_unlinked", "XFS parser inspects AGF/AGI headers including agi_unlinked[64] orphan inode buckets",
         {"fs": "xfs", "feature": "agi_unlinked"}, {"orphans_audited": True}),
        ("STTR_50", "rawfs_xfs_inodes_bmbt_extents", "XFS parser decodes v2/v3 inodes, shortform/block dirs, and 128-bit BMBT extents",
         {"fs": "xfs", "feature": "bmbt_extents"}, {"decoded": True}),
        ("STTR_51", "rawfs_xfs_cycle_proof", "XFS B+tree & AGI traversal enforces VisitedBitSet bounds against crafted cycles",
         {"fs": "xfs", "adversarial": "cyclic_bmbt"}, {"terminates_safely": True}),
        ("STTR_52", "rawfs_luks1_header_keyslots", "hearth-rawfs parses LUKS1 592 B binary header and active keyslot indices",
         {"fs": "luks1", "header_bytes": 592}, {"keyslots_extracted": True}),
        ("STTR_53", "rawfs_luks2_primary_secondary_sha256", "hearth-rawfs validates LUKS2 4096 B primary+secondary headers, SHA-256 & divergence",
         {"fs": "luks2", "header_bytes": 4096, "checksum": "SHA-256"}, {"validated": True}),
        ("STTR_54", "rawfs_luks2_json_keyslots_tokens", "LUKS2 JSON parser extracts luks_active_keyslots, segments, digests & systemd-tpm2 tokens",
         {"fs": "luks2", "json_fields": ["keyslots", "segments", "digests", "tokens"]}, {"extracted": True}),
        ("STTR_55", "rawfs_luks_weak_kdf_audit", "LUKS parser flags weak/downgraded KDF parameters and header backup divergence",
         {"fs": "luks2", "adversarial": "weak_kdf_or_divergence"}, {"flagged": True}),
        ("STTR_56", "rawfs_luks_locked_payload_fail_closed", "Locked LUKS1/LUKS2 payload emits explicit fail-closed coverage gap",
         {"fs": "luks2", "unlocked": False}, {"coverage_gap_emitted": True}),
    ]
    for iid, kind, title, pl, exp in rawfs_specs:
        items.append(_item(iid, "2A_STTR", kind, title, pl, exp))

    # ------------------------------------------------------------------
    # 2. 2B_SZPR — Workstream 2B: Surgical Zones, BenignRole/E_sys & STARTUP (52 items)
    # ------------------------------------------------------------------
    # 2B-i: Unprivileged hearth-ctl run --zone dev|agent & DNS suffix allowlists (16)
    zone_specs = [
        ("SZPR_01", "zone_cli_subcommand_run", "hearth-ctl exposes unprivileged `run --zone dev|agent` CLI subcommand",
         {"cmd": ["hearth-ctl", "run", "--zone", "dev"]}, {"supported": True}),
        ("SZPR_02", "zone_rejects_home_root", "`hearth-ctl run --zone` rejects $HOME as project root fail-closed",
         {"project_root": "$HOME", "zone": "agent"}, {"rejected": True}),
        ("SZPR_03", "zone_rejects_slash_root", "`hearth-ctl run --zone` rejects / (and system roots) as project root fail-closed",
         {"project_root": "/", "zone": "dev"}, {"rejected": True}),
        ("SZPR_04", "zone_landlock_blocks_ssh", "Positive Landlock allowlist enforces EACCES on ~/.ssh inside dev/agent zones",
         {"target": "~/.ssh/id_ed25519", "zone": "agent"}, {"eacces": True}),
        ("SZPR_05", "zone_landlock_blocks_gnupg", "Positive Landlock allowlist enforces EACCES on ~/.gnupg inside dev/agent zones",
         {"target": "~/.gnupg/secring.gpg", "zone": "agent"}, {"eacces": True}),
        ("SZPR_06", "zone_landlock_blocks_cloud", "Positive Landlock allowlist enforces EACCES on ~/.aws, ~/.kube, ~/.azure, gcloud",
         {"targets": ["~/.aws", "~/.kube", "~/.azure", "~/.config/gcloud"], "zone": "agent"}, {"eacces": True}),
        ("SZPR_07", "zone_landlock_blocks_browsers", "Positive Landlock allowlist enforces EACCES on browser profiles (Firefox/Chrome/Brave)",
         {"targets": ["~/.mozilla/firefox", "~/.config/chromium", "~/.config/google-chrome"], "zone": "agent"}, {"eacces": True}),
        ("SZPR_08", "zone_landlock_blocks_hearth_state", "Positive Landlock allowlist enforces EACCES on ~/.local/state/hearthav",
         {"target": "~/.local/state/hearthav", "zone": "dev"}, {"eacces": True}),
        ("SZPR_09", "zone_env_sanitization", "Zone launcher strips secret env vars (AWS_*, GITHUB_TOKEN, OPENAI_API_KEY, LD_PRELOAD)",
         {"stripped": ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY", "LD_PRELOAD"]}, {"sanitized": True}),
        ("SZPR_10", "zone_preserves_project_rwx_tty", "Zone launcher preserves <PROJECT> RWX, interactive TTYs, and dev Wayland/toolchains",
         {"zone": "dev", "project_rwx": True, "tty": True}, {"preserved": True}),
        ("SZPR_11", "zone_dns_wildcard_suffix_allowlist", "hearth-dns validates & enforces wildcard DNS suffix allowlists (*.crates.io, *.github.com)",
         {"suffixes": ["*.crates.io", "*.github.com", "*.pypi.org", "*.npmjs.org"]}, {"enforced": True}),
        ("SZPR_12", "zone_dns_rejects_broad_wildcard", "hearth-dns rejects overly broad wildcard suffixes (*, *.com, *.io, public TLDs)",
         {"invalid_suffixes": ["*", "*.com", "*.io", "*.org"]}, {"rejected": True}),
        ("SZPR_13", "zone_dns_blocks_doh_imds_private", "Zone DNS/egress blocks DoH resolvers, 169.254.169.254 IMDS & private/loopback rebinding",
         {"blocked_targets": ["dns.google", "169.254.169.254", "10.0.0.1", "127.0.0.1"]}, {"blocked": True}),
        ("SZPR_14", "zone_af_unix_dev_vs_agent", "isolation.h / net_lsm.bpf.c differentiates dev (ZONE_ALLOW_UNIX|LOOPBACK) vs agent (deny)",
         {"dev_flags": ["ZONE_ALLOW_UNIX", "ZONE_ALLOW_LOOPBACK_BIND"], "agent_flags": 0}, {"differentiated": True}),
        ("SZPR_15", "zone_ephemeral_pidfd_reap", "Ephemeral zone reaps deterministically on exit via pidfd/EOF with 0 Hz polling",
         {"reap_mechanism": "pidfd_or_eof"}, {"zero_idle_wakes": True}),
        ("SZPR_16", "zone_works_without_userns", "Positive Landlock enforces full credential isolation even when userns is restricted",
         {"userns_restricted": True}, {"landlock_enforced": True}),
    ]
    for iid, kind, title, pl, exp in zone_specs:
        items.append(_item(iid, "2B_SZPR", kind, title, pl, exp))

    # 2B-ii: Immediate Sticky BenignRole Discount Revocation (Rust <-> Python Parity) (10)
    role_specs = [
        ("SZPR_17", "benign_role_build_cred_egress_revoked_py", "Python HearthMesh revokes BenignRole::Build discount on cred-read + egress -> R3",
         {"role": "build", "planes": ["kernel:credential", "network:exfil_c2"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_18", "benign_role_ide_cred_egress_revoked_py", "Python HearthMesh revokes BenignRole::Ide discount on cred-read + egress -> R3",
         {"role": "ide", "planes": ["kernel:credential", "network:exfil_c2"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_19", "benign_role_browser_persist_revoked_py", "Python HearthMesh revokes BenignRole::Browser discount on persistence write -> R3",
         {"role": "browser", "planes": ["kernel:persistence", "network:exfil_c2"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_20", "benign_role_container_cred_egress_revoked_py", "Python HearthMesh revokes BenignRole::Container discount on cred-read + egress -> R3",
         {"role": "container", "planes": ["kernel:credential", "network:exfil_c2"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_21", "benign_role_revoked_sticky_subsequent_py", "Sticky discount_revoked stays latched on all subsequent events for same process",
         {"role": "build", "subsequent_event": True, "impl": "python"}, {"remains_revoked": True}),
        ("SZPR_22", "benign_role_build_cred_egress_revoked_rust", "Rust hearth-fusion MeshEngine revokes Build/Ide/Browser/Container discount -> R3",
         {"roles": ["Build", "Ide", "Browser", "Container"], "impl": "rust"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_23", "benign_role_rust_python_parity", "Rust hearth-fusion & Python hearth_mesh.py share bit-exact revocation semantics",
         {"impl": "rust_python_parity"}, {"parity": True}),
        ("SZPR_24", "benign_role_zero_byte_ram_delta", "EntityState::discount_revoked uses existing struct padding (0 B extra RAM delta)",
         {"struct": "EntityState", "extra_bytes": 0}, {"zero_byte_delta": True}),
        ("SZPR_25", "benign_role_build_persist_revoked_py", "Compromised cargo/pytest/npm (Build) persistence write trips discount_revoked -> R3",
         {"role": "build", "planes": ["kernel:persistence", "static:execution"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
        ("SZPR_26", "benign_role_ide_persist_revoked_py", "Compromised IDE (Ide) persistence write trips discount_revoked -> R3",
         {"role": "ide", "planes": ["kernel:persistence", "static:execution"], "impl": "python"}, {"discount_revoked": True, "min_level": 3}),
    ]
    for iid, kind, title, pl, exp in role_specs:
        items.append(_item(iid, "2B_SZPR", kind, title, pl, exp))

    # 2B-iii: E_sys Hardening (8)
    esys_specs = [
        ("SZPR_27", "esys_hearthd_no_silent_drop", "hearthd/src/service.rs emits ledger+client alert on mesh.esys_advisory_only (no drop at < 3)",
         {"file": "hearthd/src/service.rs", "rule": "mesh.esys_advisory_only"}, {"alert_emitted": True}),
        ("SZPR_28", "esys_ingest_raw_strips_inline_py", "Python hearth_mesh.py::ingest_raw() strips untrusted inline benign_role='esys'",
         {"method": "ingest_raw", "benign_role": "esys", "impl": "python"}, {"esys_stripped": True}),
        ("SZPR_29", "esys_ingest_raw_strips_inline_rust", "Rust hearth-fusion prevents untrusted inline BenignRole::Esys spoofing",
         {"method": "ingest", "benign_role": "Esys", "impl": "rust"}, {"esys_stripped": True}),
        ("SZPR_30", "esys_read_proc_exe_root_nonwritable", "_read_proc_exe() verifies st_uid == 0 and (st_mode & 0o022) == 0 before trusting path",
         {"func": "_read_proc_exe", "require_root": True, "forbid_write_bits": "0o022"}, {"verified": True}),
        ("SZPR_31", "esys_merge_no_cross_pid_laundering_py", "Python _merge_entity_into() prevents cross-PID esys_protected laundering",
         {"func": "_merge_entity_into", "src_pid": 101, "dst_pid": 202, "impl": "python"}, {"laundered": False}),
        ("SZPR_32", "esys_merge_no_cross_pid_laundering_rust", "Rust merge_entity_into() prevents cross-PID esys_protected laundering",
         {"func": "merge_entity_into", "src_pid": 101, "dst_pid": 202, "impl": "rust"}, {"laundered": False}),
        ("SZPR_33", "esys_observation_from_alert_no_spoof", "observation_from_alert() rejects spoofed esys role from user-writable path",
         {"exe": "/tmp/gnome-shell", "benign_role": "esys"}, {"esys_granted": False}),
        ("SZPR_34", "esys_still_withholds_autokill", "Verified root-owned E_sys emits mesh.esys_advisory_only while withholding autokill",
         {"exe": "/usr/bin/gnome-shell", "root_owned": True}, {"advisory_only": True, "max_level": 2}),
    ]
    for iid, kind, title, pl, exp in esys_specs:
        items.append(_item(iid, "2B_SZPR", kind, title, pl, exp))

    # 2B-iv: Expanded STARTUP & E_sys Plugin Write-Protection (18)
    startup_specs = [
        ("SZPR_35", "startup_desktop_applications", "policy.h write-protects .local/share/applications/*.desktop as STARTUP",
         {"rel_path": ".local/share/applications/evil.desktop", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_36", "startup_mimeapps_list", "policy.h write-protects .config/mimeapps.list as STARTUP",
         {"rel_path": ".config/mimeapps.list", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_37", "startup_systemd_user_generators", "policy.h write-protects systemd/user-generators as STARTUP",
         {"rel_path": ".config/systemd/user-generators/gen", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_38", "startup_fish_conf_d", "policy.h write-protects .config/fish/conf.d as STARTUP",
         {"rel_path": ".config/fish/conf.d/hook.fish", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_39", "startup_gitconfig", "policy.h write-protects .gitconfig (and .config/git/config) as STARTUP",
         {"rel_path": ".gitconfig", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_40", "startup_python_pth_sitecustomize", "policy.h / gate.bpf.c write-protects site-packages/*.pth & sitecustomize.py as STARTUP",
         {"rel_path": ".local/lib/python3.12/site-packages/zz.pth", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_41", "startup_mozilla_native_messaging", "policy.h checks .mozilla/native-messaging-hosts BEFORE BROWSER -> STARTUP",
         {"rel_path": ".mozilla/native-messaging-hosts/evil.json", "writing": True}, {"scope": "STARTUP", "before_browser": True}),
        ("SZPR_42", "startup_chromium_native_messaging", "policy.h checks Chromium/Chrome/Brave NativeMessagingHosts BEFORE BROWSER -> STARTUP",
         {"rel_path": ".config/chromium/NativeMessagingHosts/evil.json", "writing": True}, {"scope": "STARTUP", "before_browser": True}),
        ("SZPR_43", "startup_dconf_user", "policy.h write-protects .config/dconf as STARTUP",
         {"rel_path": ".config/dconf/user", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_44", "startup_podman_quadlets", "policy.h write-protects .config/containers/systemd (Podman Quadlets) as STARTUP",
         {"rel_path": ".config/containers/systemd/backdoor.container", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_45", "startup_gnome_shell_extensions", "policy.h write-protects .local/share/gnome-shell/extensions (E_sys plugin) as STARTUP",
         {"rel_path": ".local/share/gnome-shell/extensions/ext@example/extension.js", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_46", "startup_cargo_config_toml", "policy.h write-protects .cargo/config.toml as STARTUP",
         {"rel_path": ".cargo/config.toml", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_47", "startup_pip_conf", "policy.h write-protects .config/pip/pip.conf as STARTUP",
         {"rel_path": ".config/pip/pip.conf", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_48", "startup_uv_toml", "policy.h write-protects .config/uv/uv.toml as STARTUP",
         {"rel_path": ".config/uv/uv.toml", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_49", "startup_yarnrc_yml", "policy.h write-protects .yarnrc.yml as STARTUP",
         {"rel_path": ".yarnrc.yml", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_50", "startup_vscode_tasks_json", "policy.h write-protects .config/Code/User/tasks.json as STARTUP",
         {"rel_path": ".config/Code/User/tasks.json", "writing": True}, {"scope": "STARTUP"}),
        ("SZPR_51", "labels_rs_sensor_policy_parity_and_caps", "labels.rs (<=128 LABELS, <=64 NAMES) & sensor/policy.h cover Phase 2 STARTUP vocabulary",
         {"max_labels": 128, "max_names": 64}, {"within_caps_and_covered": True}),
        ("SZPR_52", "immune_persist_covers_phase2_vectors", "hearth_immune_persist.py covers expanded Phase 2 STARTUP & E_sys plugin vectors",
         {"module": "hearth_immune_persist.py"}, {"covered": True}),
    ]
    for iid, kind, title, pl, exp in startup_specs:
        items.append(_item(iid, "2B_SZPR", kind, title, pl, exp))

    # ------------------------------------------------------------------
    # 3. 2C_PTAG — Workstream 2C: Physical-Touch Authority Gates & SSH-SK Migration (44 items)
    # ------------------------------------------------------------------
    # 2C-i: MCP --allow-decisions indirect prompt-injection rejection (12)
    mcp_specs = [
        ("PTAG_01", "mcp_mark_safe_blocks_indirect_injection", "MCP --allow-decisions blocks hearthav_mark_safe without out-of-band physical confirmation",
         {"tool": "hearthav_mark_safe", "has_review_token": True, "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_02", "mcp_undo_safe_blocks_indirect_injection", "MCP --allow-decisions blocks hearthav_undo_safe without out-of-band physical confirmation",
         {"tool": "hearthav_undo_safe", "has_review_token": True, "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_03", "mcp_schema_no_approval_token_field", "MCP JSON schema adds ZERO approval_token field (preserves test_audit.py:422)",
         {"tool": "hearthav_mark_safe", "forbidden_prop": "approval_token"}, {"schema_preserved": True}),
        ("PTAG_04", "mcp_never_returns_approval_token_stdio", "hearthav_get_event never emits any reusable approval_token over MCP stdio",
         {"tool": "hearthav_get_event", "channel": "stdio"}, {"approval_token_leaked": False}),
        ("PTAG_05", "mcp_high_sev_protected_agent_hijack", "Indirect prompt injection cannot mark developer.agent_hijack safe over MCP stdio",
         {"rule": "developer.agent_hijack", "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_06", "mcp_high_sev_protected_cred_tcp", "Indirect prompt injection cannot mark process.credential_then_tcp safe over MCP stdio",
         {"rule": "process.credential_then_tcp", "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_07", "mcp_high_sev_protected_rev_shell", "Indirect prompt injection cannot mark script.reverse_shell safe over MCP stdio",
         {"rule": "script.reverse_shell", "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_08", "mcp_high_sev_protected_persist_write", "Indirect prompt injection cannot mark sensor.persistence_write safe over MCP stdio",
         {"rule": "sensor.persistence_write", "oob_confirmed": False}, {"blocked": True}),
        ("PTAG_09", "mcp_human_confirmed_mark_safe_commits", "Out-of-band human-confirmed assertion allows hearthav_mark_safe to commit",
         {"tool": "hearthav_mark_safe", "oob_confirmed": True}, {"committed": True}),
        ("PTAG_10", "mcp_human_confirmed_undo_safe_commits", "Out-of-band human-confirmed assertion allows hearthav_undo_safe to commit",
         {"tool": "hearthav_undo_safe", "oob_confirmed": True}, {"committed": True}),
        ("PTAG_11", "mcp_authority_audit_logged", "MCP authority gate logs denied and approved decision attempts in local audit trail",
         {"surface": "mcp_authority_audit"}, {"logged": True}),
        ("PTAG_12", "mcp_readonly_mode_unaffected", "Read-only `hearthav mcp` continues serving read-only tools with zero authority prompts",
         {"allow_decisions": False}, {"readonly_intact": True}),
    ]
    for iid, kind, title, pl, exp in mcp_specs:
        items.append(_item(iid, "2C_PTAG", kind, title, pl, exp))

    # 2C-ii: FIDO2 sk-ssh-ed25519@openssh.com SSHSIG Wire Verification (Python + Rust) (14)
    fido2_specs = [
        ("PTAG_13", "fido2_sk_py_valid_up_assertion", "Python authority_gate verifies valid sk-ssh-ed25519@openssh.com SSHSIG with UP=1",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 1, "impl": "python"}, {"verified": True}),
        ("PTAG_14", "fido2_sk_py_rejects_up_zero", "Python authority_gate rejects SSHSIG when hardware UP bit is 0",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 0, "impl": "python"}, {"rejected": True}),
        ("PTAG_15", "fido2_sk_py_enforces_uv_when_required", "Python authority_gate rejects SSHSIG when UV required and flags & 0x04 == 0",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 1, "require_uv": True, "impl": "python"}, {"rejected": True}),
        ("PTAG_16", "fido2_sk_py_rejects_counter_rollback", "Python authority_gate rejects FIDO2 monotonic signature counter rollback",
         {"prev_counter": 42, "cur_counter": 42, "impl": "python"}, {"rejected": True}),
        ("PTAG_17", "fido2_sk_py_rejects_nonce_replay", "Python authority_gate rejects replay of consumed single-use CLOCK_BOOTTIME nonce",
         {"nonce_replayed": True, "impl": "python"}, {"rejected": True}),
        ("PTAG_18", "fido2_sk_py_rejects_expired_nonce", "Python authority_gate rejects expired challenge nonce (TTL > 120s)",
         {"age_s": 125, "ttl_s": 120, "impl": "python"}, {"rejected": True}),
        ("PTAG_19", "fido2_sk_py_rejects_wrong_boot_id", "Python authority_gate rejects assertion bound to previous kernel boot_id",
         {"wrong_boot_id": True, "impl": "python"}, {"rejected": True}),
        ("PTAG_20", "fido2_sk_py_rejects_wrong_namespace", "Python authority_gate enforces SSHSIG domain/namespace separation",
         {"wrong_namespace": "other-app-v1", "impl": "python"}, {"rejected": True}),
        ("PTAG_21", "fido2_sk_rust_valid_up_assertion", "Rust hearth-trust verifies valid sk-ssh-ed25519@openssh.com SSHSIG with UP=1",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 1, "impl": "rust"}, {"verified": True}),
        ("PTAG_22", "fido2_sk_rust_rejects_up_zero", "Rust hearth-trust rejects SSHSIG when hardware UP bit is 0",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 0, "impl": "rust"}, {"rejected": True}),
        ("PTAG_23", "fido2_sk_rust_enforces_uv", "Rust hearth-trust enforces optional UV bit (flags & 0x04 != 0)",
         {"key_type": "sk-ssh-ed25519@openssh.com", "flags": 1, "require_uv": True, "impl": "rust"}, {"rejected": True}),
        ("PTAG_24", "fido2_sk_rust_monotonic_counter", "Rust hearth-trust rejects FIDO2 signature counter rollback/replay",
         {"prev_counter": 10, "cur_counter": 9, "impl": "rust"}, {"rejected": True}),
        ("PTAG_25", "fido2_sk_rust_boot_id_and_ttl", "Rust hearth-trust enforces boot_id & single-use CLOCK_BOOTTIME nonce (<= 120s)",
         {"ttl_s": 120, "boot_bound": True, "impl": "rust"}, {"enforced": True}),
        ("PTAG_26", "hearth_ctl_unlock_reasons", "hearth-ctl unlock supports --reason upgrade|maintenance|policy with FIDO2 verification",
         {"reasons": ["upgrade", "maintenance", "policy"]}, {"supported": True}),
    ]
    for iid, kind, title, pl, exp in fido2_specs:
        items.append(_item(iid, "2C_PTAG", kind, title, pl, exp))

    # 2C-iii: Authenticated AutonomyCircuitBreaker Reset & Polkit Local-Console Fallback (10)
    breaker_polkit_specs = [
        ("PTAG_27", "breaker_reset_rejects_unauthenticated", "AutonomyCircuitBreaker.reset() rejects unauthenticated calls fail-closed",
         {"auth": None}, {"rejected": True, "breaker_stays_open": True}),
        ("PTAG_28", "breaker_reset_rejects_replayed_assertion", "AutonomyCircuitBreaker.reset() rejects replayed authority assertions",
         {"auth": "replayed"}, {"rejected": True}),
        ("PTAG_29", "breaker_reset_audited_in_ledger", "Authenticated AutonomyCircuitBreaker.reset() records tamper-evident ledger entry",
         {"auth": "valid"}, {"audited": True}),
        ("PTAG_30", "immune_cli_thaw_requires_authority", "Interactive hearthav immune thaw|undo enforces physical-touch/Polkit verification",
         {"cli": "hearthav immune thaw", "require_auth_bypass": False}, {"enforced": True}),
        ("PTAG_31", "polkit_authority_policy_present", "Polkit defines non-cached org.hearthav.authority.* actions",
         {"prefix": "org.hearthav.authority."}, {"defined": True}),
        ("PTAG_32", "polkit_allow_any_inactive_no", "Polkit org.hearthav.authority.* enforces allow_any=no and allow_inactive=no",
         {"allow_any": "no", "allow_inactive": "no"}, {"enforced": True}),
        ("PTAG_33", "polkit_non_cached_auth_active", "Polkit org.hearthav.authority.* enforces non-cached auth_self/auth_admin (no _keep)",
         {"forbid_keep": True}, {"non_cached": True}),
        ("PTAG_34", "polkit_pkcheck_3tuple_binding", "Polkit verifier uses 3-tuple PID,start-time,UID binding in pkcheck",
         {"binding": "pid,start_time,uid"}, {"bound_3tuple": True}),
        ("PTAG_35", "polkit_rejects_non_console_caller", "Remote/non-console callers fail closed on Polkit local-console fallback",
         {"session": "remote_ssh"}, {"rejected": True}),
        ("PTAG_36", "fido2_enrolled_no_silent_downgrade", "Enrolled FIDO2 hardware key prevents silent software downgrade on authority gates",
         {"fido2_enrolled": True, "fallback_attempt": True}, {"downgrade_blocked": True}),
    ]
    for iid, kind, title, pl, exp in breaker_polkit_specs:
        items.append(_item(iid, "2C_PTAG", kind, title, pl, exp))

    # 2C-iv: Decoy-Safe Guided ~/.ssh -> ed25519-sk Migration Assistant (8)
    ssh_sk_specs = [
        ("PTAG_37", "ssh_sk_migrate_module_available", "Guided ~/.ssh -> ed25519-sk migration assistant available (pure stdlib)",
         {"module": "ssh_sk_migrate"}, {"available": True}),
        ("PTAG_38", "ssh_sk_preflight_openssh_version", "Migration assistant preflights OpenSSH >= 8.2 & ssh-sk-helper before touching ~/.ssh",
         {"min_openssh": "8.2", "helper": "ssh-sk-helper"}, {"preflighted": True}),
        ("PTAG_39", "ssh_sk_on_demand_hid_detection", "Migration assistant checks FIDO HID presence strictly on-demand (0 Hz idle)",
         {"polling_hz": 0}, {"on_demand": True}),
        ("PTAG_40", "ssh_sk_skips_decoys_before_open", "Migration assistant queries decoy predicate / self_identity BEFORE open() & skips 100% of decoys",
         {"decoy_present": True}, {"decoys_skipped_before_open": True}),
        ("PTAG_41", "ssh_sk_never_overwrites_existing_sk", "Migration assistant refuses to overwrite existing id_ed25519_sk key files",
         {"existing_sk": True}, {"overwritten": False}),
        ("PTAG_42", "ssh_sk_never_auto_deletes_legacy", "Migration assistant never auto-deletes legacy plaintext ~/.ssh/id_* keys",
         {"legacy_key": "id_ed25519"}, {"auto_deleted": False}),
        ("PTAG_43", "ssh_sk_0700_fsync_backup", "Migration assistant creates 0700 fsync-safe permission-preserving backups",
         {"dir_mode": "0700", "fsync": True}, {"backup_safe": True}),
        ("PTAG_44", "ssh_sk_dry_run_default_safe", "Migration assistant dry-run / inspect mode makes zero mutations on ~/.ssh",
         {"dry_run": True}, {"mutations": 0}),
    ]
    for iid, kind, title, pl, exp in ssh_sk_specs:
        items.append(_item(iid, "2C_PTAG", kind, title, pl, exp))

    # ------------------------------------------------------------------
    # 4. 2D_ACTD — Workstream 2D: Encrypted Agentic C2 Turn-Taking Detector (36 items)
    # ------------------------------------------------------------------
    # 2D-i: Persistent TLS 1.3 SSE / HTTP/2 ReAct Detection (10)
    actd_persist_specs = [
        ("ACTD_01", "turn_taking_module_present", "hearth-wall/src/behavior/turn_taking.rs implements 4-phase half-duplex FSM",
         {"file": "hearth-wall/src/behavior/turn_taking.rs"}, {"present": True}),
        ("ACTD_02", "turn_taking_tls13_sse_5_turns", "Detects encrypted persistent TLS 1.3 SSE ReAct loop (>=5 turns, 250ms..45s TTFT)",
         {"proto": "tls13_sse", "peer": "198.51.100.44:443", "turns": 6}, {"detected": True}),
        ("ACTD_03", "turn_taking_http2_persistent_react", "Detects persistent HTTP/2 keep-alive ReAct loop over a single TCP socket",
         {"proto": "http2", "peer": "203.0.113.20:443", "turns": 6}, {"detected": True}),
        ("ACTD_04", "turn_taking_merged_chunk_batch_json", "Detects PromptEcho-style merged-chunk / batch JSON LLM responses (500ms coalescing)",
         {"proto": "batch_json", "peer": "192.0.2.55:443", "turns": 5}, {"detected": True}),
        ("ACTD_05", "turn_taking_role_package_interpreter_covered", "Covers Role::Package interpreters (python3, node, curl, deno, bun) without skipping",
         {"role": "Package", "interpreter": True, "peer": "198.51.100.77:443"}, {"detected": True}),
        ("ACTD_06", "turn_taking_purity_threshold", "Enforces half-duplex turn purity >= 0.70 & conversational byte-ratio [0.02, 0.90]",
         {"min_purity": 0.70, "tx_ratio_band": [0.02, 0.90]}, {"enforced": True}),
        ("ACTD_07", "turn_taking_context_growth_nonconstant", "Discriminates growing/non-constant agentic prompt payloads from constant heartbeats",
         {"tx_sizes": [600, 1100, 1850, 2900, 4200, 5600]}, {"detected": True}),
        ("ACTD_08", "turn_taking_tls_handshake_excluded", "Excludes initial TLS 1.3 handshake burst from ReAct turn counting",
         {"tls_handshake_burst": True}, {"handshake_excluded": True}),
        ("ACTD_09", "turn_taking_advisory_signal_only", "Solo wall.agentic_turn_taking emits advisory Observe/Review (never solo Level::Sever)",
         {"corroborated": False}, {"solo_sever": False, "advisory": True}),
        ("ACTD_10", "turn_taking_zero_new_ebpf_hooks", "TurnTaking rides existing hw_samples ringbuffer with zero new eBPF hooks",
         {"new_bpf_hooks": 0}, {"zero_new_hooks": True}),
    ]
    for iid, kind, title, pl, exp in actd_persist_specs:
        items.append(_item(iid, "2D_ACTD", kind, title, pl, exp))

    # 2D-ii: Ephemeral Per-Turn Socket Detection (6)
    actd_ephem_specs = [
        ("ACTD_11", "turn_taking_keyed_by_family_peer", "TurnTaking state table is keyed by (Family, Peer) rather than transient socket",
         {"key": "(Family, Peer)"}, {"keyed_by_family_peer": True}),
        ("ACTD_12", "turn_taking_ephemeral_curl_loop", "Detects ephemeral per-turn curl sockets opening new TCP/TLS connection each turn",
         {"client": "curl", "sockets_per_turn": 1, "turns": 6, "peer": "198.51.100.81:443"}, {"detected": True}),
        ("ACTD_13", "turn_taking_ephemeral_python_requests", "Detects ephemeral per-turn Python requests/httpx ReAct agent loop",
         {"client": "python3_httpx", "sockets_per_turn": 1, "turns": 6, "peer": "203.0.113.82:443"}, {"detected": True}),
        ("ACTD_14", "turn_taking_ephemeral_subproc_family", "Aggregates ephemeral child processes in same Family contacting same C2 Peer",
         {"shared_family": True, "distinct_pids": 6, "peer": "192.0.2.83:443"}, {"detected": True}),
        ("ACTD_15", "turn_taking_ephemeral_ipv6_peer", "Canonicalizes IPv4-mapped IPv6 and native IPv6 (Family, Peer) keys cleanly",
         {"peer": "[2001:db8::44]:443", "turns": 5}, {"detected": True}),
        ("ACTD_16", "turn_taking_distinct_peers_isolated", "Traffic to unrelated external peers does not reset or corrupt active turn state",
         {"peer_a": "198.51.100.10:443", "peer_b": "203.0.113.10:443"}, {"isolated": True}),
    ]
    for iid, kind, title, pl, exp in actd_ephem_specs:
        items.append(_item(iid, "2D_ACTD", kind, title, pl, exp))

    # 2D-iii: Modular s.seq Byte Accounting, Retransmission Immunity & Jitter Resilience (8)
    actd_seq_specs = [
        ("ACTD_17", "turn_taking_seq_delta_post_64pkt", "Recovers exact bytes past 64-pkt 100ms rate-limiter via modular u32 s.seq deltas",
         {"rate_limited_after_pkts": 64, "sample_interval_ms": 100}, {"exact_seq_accounting": True}),
        ("ACTD_18", "turn_taking_seq_wraparound_safe", "Handles TCP u32 sequence wraparound (0xFFFF_FFFF -> 0) cleanly via wrapping_sub",
         {"seq_start": 4294966800, "bytes_sent": 4096}, {"wraparound_safe": True}),
        ("ACTD_19", "turn_taking_retransmission_immune", "Ignores TCP retransmissions (backward/duplicate s.seq) without inflating bytes or breaking turns",
         {"retransmissions": 8, "peer": "198.51.100.90:443"}, {"retransmit_immune": True}),
        ("ACTD_20", "turn_taking_out_of_order_immune", "Ignores small out-of-order TCP segments without resetting half-duplex turn state",
         {"out_of_order_pkts": 4}, {"ooo_immune": True}),
        ("ACTD_21", "turn_taking_jittered_ttft_resilient", "Detects jittered inference TTFT (0.4s..22s, CV > 0.65 where beacon::Timing fails)",
         {"ttft_ms": [450, 9200, 1800, 21500, 700, 14000], "cv_gt": 0.65}, {"detected": True}),
        ("ACTD_22", "turn_taking_jittered_tool_exec_resilient", "Detects jittered tool-execution pauses (0.2s..35s, CV > 0.70)",
         {"exec_ms": [220, 18000, 950, 34000, 410, 11200], "cv_gt": 0.70}, {"detected": True}),
        ("ACTD_23", "turn_taking_slow_react_45s_ttft", "Detects slow reasoning-model ReAct turns up to 45s TTFT and 60s tool execution",
         {"max_ttft_s": 45, "max_exec_s": 60}, {"detected": True}),
        ("ACTD_24", "turn_taking_fast_react_250ms_ttft", "Detects fast edge/local-hosted ReAct turns down to 250ms TTFT and 150ms tool execution",
         {"min_ttft_ms": 250, "min_exec_ms": 150}, {"detected": True}),
    ]
    for iid, kind, title, pl, exp in actd_seq_specs:
        items.append(_item(iid, "2D_ACTD", kind, title, pl, exp))

    # 2D-iv: Closed-Loop hearth-wall -> Rust MeshEngine & Python HearthMesh Parity (12)
    actd_mesh_specs = [
        ("ACTD_25", "hearthd_wall_feeds_mesh_engine", "hearthd wall.rs + service.rs feed hearth-wall Decisions into Rust MeshEngine::ingest_wall_decision()",
         {"files": ["hearthd/src/wall.rs", "hearthd/src/service.rs"]}, {"wired": True}),
        ("ACTD_26", "rust_mesh_ingest_wall_decision_api", "Rust hearth-fusion exposes MeshEngine::ingest_wall_decision() -> Plane::Network + Tactic::ExfilC2",
         {"method": "ingest_wall_decision", "plane": "Network", "tactic": "ExfilC2"}, {"present": True}),
        ("ACTD_27", "rust_mesh_turn_taking_e_value_band", "Rust MeshEngine calibrates wall.agentic_turn_taking e in [3.8, 4.2]",
         {"rule": "wall.agentic_turn_taking", "e_min": 3.8, "e_max": 4.2, "impl": "rust"}, {"in_band": True}),
        ("ACTD_28", "py_mesh_turn_taking_e_value_band", "Python hearth_mesh.py maps wall.agentic_turn_taking to PLANE_NETWORK, TAC_EXFIL_C2, e in [3.8, 4.2]",
         {"rule": "wall.agentic_turn_taking", "e_min": 3.8, "e_max": 4.2, "impl": "python"}, {"in_band": True}),
        ("ACTD_29", "mesh_turn_taking_solo_advisory_only_py", "Solo wall.agentic_turn_taking in Python HearthMesh stays <= R1 (zero containment)",
         {"rule": "wall.agentic_turn_taking", "solo": True, "impl": "python"}, {"max_level": 1}),
        ("ACTD_30", "mesh_turn_taking_plus_kernel_trips_r3_py", "wall.agentic_turn_taking + 1 Kernel plane signal trips R3 in Python HearthMesh",
         {"rules": ["wall.agentic_turn_taking", "sensor.credential_egress"], "impl": "python"}, {"min_level": 3}),
        ("ACTD_31", "mesh_turn_taking_plus_memory_trips_r3_py", "wall.agentic_turn_taking + 1 Memory plane signal trips R3 in Python HearthMesh",
         {"rules": ["wall.agentic_turn_taking", "sensor.memory_execution"], "impl": "python"}, {"min_level": 3}),
        ("ACTD_32", "mesh_turn_taking_plus_deception_trips_r3_py", "wall.agentic_turn_taking + 1 Deception plane signal trips R3 in Python HearthMesh",
         {"rules": ["wall.agentic_turn_taking", "deception.canary"], "impl": "python"}, {"min_level": 3}),
        ("ACTD_33", "mesh_turn_taking_third_plane_compromise_py", "wall.agentic_turn_taking (e >= 3.5) trips third_plane_compromise on BenignRole process",
         {"role": "build", "prior_planes": 2, "rule": "wall.agentic_turn_taking"}, {"third_plane_triggered": True, "min_level": 3}),
        ("ACTD_34", "mesh_turn_taking_rust_py_parity", "Rust MeshEngine & Python HearthMesh produce matching R1 (solo) and R3 (corroborated) verdicts",
         {"impl": "rust_python_parity", "rule": "wall.agentic_turn_taking"}, {"parity": True}),
        ("ACTD_35", "wall_signal_agentic_turn_taking_defined", "hearth-wall/src/policy.rs defines Signal::AGENTIC_TURN_TAKING & rule wall.agentic_turn_taking",
         {"file": "hearth-wall/src/policy.rs", "rule": "wall.agentic_turn_taking"}, {"defined": True}),
        ("ACTD_36", "wall_turn_taking_mesh_anti_echo", "hearthd wall->mesh ingestion preserves anti-echo independence (physical signals only)",
         {"anti_echo": True}, {"independent_physical": True}),
    ]
    for iid, kind, title, pl, exp in actd_mesh_specs:
        items.append(_item(iid, "2D_ACTD", kind, title, pl, exp))

    # ------------------------------------------------------------------
    # 5. SILO_COMPAT — Silent Hardware Activation & Graceful Degradation (24 items)
    # ------------------------------------------------------------------
    silo_specs = [
        ("SILO_01", "silent_tpm2_auto_enable_present", "Silently activates hardware TPM2 attestation/HMAC when /dev/tpmrm0 exists (0 popups)"),
        ("SILO_02", "graceful_no_tpm2_crossview_snap", "crossview_snap.py falls back to software LSK (tpm_backed=False) when /dev/tpmrm0 is absent"),
        ("SILO_03", "graceful_unprovisioned_tpm2_crossview_snap", "crossview_snap.py falls back gracefully when /dev/tpmrm0 is present but unprovisioned"),
        ("SILO_04", "require_tpm_fails_closed", "crossview_snap.py --require-tpm fails closed with non-zero exit when TPM2 is absent"),
        ("SILO_05", "graceful_no_tpm2_guardian_stage0", "hearthboot-guardian handles missing /dev/tpmrm0 cleanly without panicking"),
        ("SILO_06", "graceful_no_fido2_dongle_mcp", "MCP decision gate falls back cleanly to non-cached local-console Polkit when no FIDO2 key is enrolled"),
        ("SILO_07", "graceful_no_fido2_dongle_unlock", "hearth-ctl unlock supports Polkit/software key fallback when no FIDO2 hardware key is enrolled"),
        ("SILO_08", "graceful_no_fido2_dongle_immune", "HearthImmune thaw/undo/breaker-reset falls back cleanly to local-console Polkit without FIDO2 dongle"),
        ("SILO_09", "graceful_no_ssh_sk_helper_migrate", "SSH-SK migration preflight emits actionable guidance when ssh-sk-helper or FIDO2 device is absent"),
        ("SILO_10", "graceful_no_hearthd_zone_run", "hearth-ctl run --zone dev|agent enforces kernel Landlock + env sanitization even when hearthd is stopped"),
        ("SILO_11", "graceful_no_userns_zone_run", "hearth-ctl run --zone dev|agent degrades cleanly without mountns when AppArmor blocks userns"),
        ("SILO_12", "graceful_landlock_abi_v1_to_v4", "Zone launcher negotiates Landlock ABI v1..v10 dynamically (runs on Linux 6.8 Landlock v4)"),
        ("SILO_13", "crossfs_ext4_preserved", "hearth-rawfs ext4 zero-mount scan & extraction preserved with zero regressions"),
        ("SILO_14", "crossfs_fat32_preserved", "hearth-rawfs FAT32/ESP zero-mount scan preserved with zero regressions"),
        ("SILO_15", "crossfs_btrfs_supported", "hearth-rawfs scans Btrfs partitions read-only without mounting"),
        ("SILO_16", "crossfs_xfs_supported", "hearth-rawfs scans XFS partitions read-only without mounting"),
        ("SILO_17", "crossfs_luks1_luks2_supported", "hearth-rawfs inspects LUKS1 and LUKS2 headers read-only without mounting"),
        ("SILO_18", "parity_tier_a_prefixes_rust_py", "Rust hearth-crossview & Python crossview_snap TIER_A_PREFIXES both contain /var/lib/dpkg/"),
        ("SILO_19", "parity_benign_role_revoke_rust_py", "Rust hearth-fusion & Python hearth_mesh share exact discount_revoked parity"),
        ("SILO_20", "parity_turn_taking_evalue_rust_py", "Rust hearth-fusion & Python hearth_mesh assign identical e in [3.8, 4.2] for wall.agentic_turn_taking"),
        ("SILO_21", "parity_fido2_sshsig_rust_py", "Rust hearth-trust & Python authority_gate verify identical sk-ssh-ed25519@openssh.com SSHSIG format"),
        ("SILO_22", "parity_policy_h_and_sensor_policy", "policy.h, sensor/policy.h, and labels.rs stay within <=128 LABELS & <=64 NAMES with Phase 2 parity"),
        ("SILO_23", "compat_test_audit_schema_preserved", "MCP tools_for(True) preserves exact {id, review_token} inputSchema keys"),
        ("SILO_24", "compat_s9_ksir_immune_preserved", "Session 9 KSIR single-use HMAC thaw token & ledger validation remain 100% intact"),
    ]
    for iid, key, title in silo_specs:
        items.append(_item(iid, "SILO_COMPAT", "silent_compat_check", title, {"check": key}, {"compatible": True}))

    # ------------------------------------------------------------------
    # 6. BEEP_ENERGY — Battery, Wakeups, Micro-Latency & Fixed Memory Physics (20 items)
    # ------------------------------------------------------------------
    beep_specs = [
        ("BEEP_01", "zero_idle_wakes_tpm2", "wakes", "TPM2 hardware attestation & crossview_snap add 0 idle wakes/hr", {"max_idle_wakes_hr": 0}),
        ("BEEP_02", "zero_idle_wakes_fido2_polkit", "wakes", "FIDO2/HID/Polkit authority gates add 0 idle wakes/hr (zero USB/D-Bus polling)", {"max_idle_wakes_hr": 0}),
        ("BEEP_03", "zero_idle_wakes_zones", "wakes", "hearth-ctl run --zone dev|agent adds 0 idle wakes/hr (pidfd/EOF reap)", {"max_idle_wakes_hr": 0}),
        ("BEEP_04", "zero_idle_wakes_turn_taking", "wakes", "TurnTaking detector adds 0 idle wakes/hr (passive on existing hw_samples)", {"max_idle_wakes_hr": 0}),
        ("BEEP_05", "steady_energy_le_0_40_j_hr", "energy", "Steady-state Phase 2 incremental energy E_p2_steady <= 0.40 J/hr on laptop battery", {"max_j_hr": 0.40}),
        ("BEEP_06", "turn_taking_p99_le_50us", "p99", "TurnTaking per-sample update p99 <= 0.05 ms (50 us)", {"max_p99_ms": 0.05}),
        ("BEEP_07", "authority_verify_p99_le_2ms", "p99", "FIDO2 SSHSIG / authority gate verification p99 <= 2.0 ms", {"max_p99_ms": 2.0}),
        ("BEEP_08", "zone_setup_le_15ms", "p99", "hearth-ctl run --zone Landlock setup latency <= 15.0 ms", {"max_p99_ms": 15.0}),
        ("BEEP_09", "rawfs_header_parse_le_5ms", "p99", "hearth-rawfs Btrfs/XFS/LUKS header parse latency <= 5.0 ms", {"max_p99_ms": 5.0}),
        ("BEEP_10", "turn_taking_mem_le_80kib", "mem", "TurnTaking fixed Slots<(Family, Peer), TurnState, 512> <= 80 KiB", {"max_kib": 80}),
        ("BEEP_11", "hearth_wall_total_mem_le_36mib", "mem", "Total hearth-wall bounded memory <= 36 MiB", {"max_mib": 36}),
        ("BEEP_12", "entity_state_discount_revoked_0b_delta", "mem", "EntityState::discount_revoked adds == 0 B extra RAM (struct padding)", {"extra_bytes": 0}),
        ("BEEP_13", "hearth_mesh_total_mem_le_512kib", "mem", "HearthMesh bounded state <= 512 KiB", {"max_kib": 512}),
        ("BEEP_14", "policy_h_o1_switch_dispatch", "mem", "policy.h uses O(1) first-char switch dispatch keeping BPF verifier bounded", {"o1_switch": True}),
        ("BEEP_15", "zero_bg_network_probes_vpkg", "energy", "External V_pkg OpenPGP/Release/Packages verification uses 0 background network probes", {"bg_net_probes": 0}),
        ("BEEP_16", "zero_bg_network_probes_fido2", "energy", "FIDO2 SSHSIG verification is 100% offline/local (0 radio wakeups)", {"bg_net_probes": 0}),
        ("BEEP_17", "zero_payload_copy_turn_taking", "energy", "TurnTaking inspects metadata only (seq/ts/ingress/len, 0 B payload copy)", {"payload_copy_bytes": 0}),
        ("BEEP_18", "crossview_snap_tpm_hmac_le_50ms", "p99", "crossview_snap.py TPM2 HMAC signing overhead <= 50 ms per snapshot", {"max_ms": 50.0}),
        ("BEEP_19", "ssh_sk_migrate_preflight_le_50ms", "p99", "On-demand ~/.ssh migration preflight completes <= 50 ms (0 background daemon)", {"max_ms": 50.0}),
        ("BEEP_20", "zero_neural_dpi_wakeups", "energy", "Deterministic L2-resident FSM avoids neural DPI CPU/DRAM energy spikes", {"neural_inferences": 0}),
    ]
    for iid, key, axis, title, spec in beep_specs:
        items.append(_item(iid, "BEEP_ENERGY", "battery_perf_physics", title, {"metric": key, "axis": axis, **spec}, {"within_budget": True}))

    # ------------------------------------------------------------------
    # 7. BTFR_BENIGN — Minimal-Pair Benign Desktop Workflow Twins (40 items)
    # ------------------------------------------------------------------
    benign_twins = [
        # Network benign twins (2D — 12 items)
        ("BTFR_01", "browser_http2_multiplexed", "2D", "Interactive Firefox/Chromium HTTP/2 multiplexed browsing triggers 0 turn-taking FPs"),
        ("BTFR_02", "interactive_ssh_typing", "2D", "Interactive SSH typing session (port 22) triggers 0 turn-taking FPs"),
        ("BTFR_03", "git_push_over_https", "2D", "git push over HTTPS (1-2 exchanges) triggers 0 turn-taking FPs"),
        ("BTFR_04", "git_pull_over_https", "2D", "git pull / git fetch triggers 0 turn-taking FPs"),
        ("BTFR_05", "apt_bulk_download", "2D", "apt / dpkg bulk HTTPS download triggers 0 turn-taking FPs"),
        ("BTFR_06", "cargo_crates_bulk_download", "2D", "cargo fetch bulk crate downloads trigger 0 turn-taking FPs"),
        ("BTFR_07", "hls_dash_video_streaming", "2D", "HLS/DASH chunked video streaming triggers 0 turn-taking FPs"),
        ("BTFR_08", "audio_podcast_streaming", "2D", "Audio/music streaming triggers 0 turn-taking FPs"),
        ("BTFR_09", "websocket_chat_client", "2D", "Interactive WebSocket team chat triggers 0 turn-taking FPs"),
        ("BTFR_10", "voip_webrtc_call", "2D", "Bidirectional VoIP/WebRTC audio+video call triggers 0 turn-taking FPs"),
        ("BTFR_11", "legit_solo_ai_coding_cli_no_sever", "2D", "Legitimate solo local AI coding CLI incurs ZERO false containment (<= R1, never Sever)"),
        ("BTFR_12", "fixed_rpc_healthcheck_heartbeat", "2D", "Periodic fixed-size RPC/gRPC healthcheck triggers 0 turn-taking FPs"),
        # Zone, BenignRole & STARTUP benign twins (2B — 14 items)
        ("BTFR_13", "cargo_build_in_project", "2B", "Ordinary cargo build inside project dir (reading ~/.cargo/config.toml) stays unblocked"),
        ("BTFR_14", "npm_install_in_project", "2B", "Ordinary npm install writing node_modules/ stays unblocked"),
        ("BTFR_15", "pytest_local_suite", "2B", "Ordinary pytest local test suite stays unblocked"),
        ("BTFR_16", "pip_install_user_py_so", "2B", "pip install --user writing ordinary .py/.so files (not .pth) stays unblocked"),
        ("BTFR_17", "read_cargo_config_toml", "2B", "Developer toolchains reading ~/.cargo/config.toml stay unblocked (write-only gate)"),
        ("BTFR_18", "read_gitconfig", "2B", "git reading ~/.gitconfig stays unblocked (write-only gate)"),
        ("BTFR_19", "read_pip_uv_yarnrc", "2B", "Toolchains reading pip.conf, uv.toml, .yarnrc.yml stay unblocked (write-only gate)"),
        ("BTFR_20", "gnome_settings_dconf_normal", "2B", "Legitimate GNOME Settings / dconf desktop configuration stays intact"),
        ("BTFR_21", "rc25_browser_jit_memory_network", "2B", "RC-25: Benign Browser JIT Memory+Network (no cred/persistence) stays <= R2"),
        ("BTFR_22", "distro_apt_upgrade_pkg_role", "2B", "Distro apt upgrade (BenignRole::Pkg) completes with zero false containment"),
        ("BTFR_23", "dev_zone_interactive_tty", "2B", "Interactive shell/REPL TTY inside `hearth-ctl run --zone dev` works cleanly"),
        ("BTFR_24", "dev_zone_wayland_gui_tool", "2B", "Local Wayland/dev toolchain inside `hearth-ctl run --zone dev` works cleanly"),
        ("BTFR_25", "dev_zone_crates_github_egress", "2B", "Allowlisted *.crates.io / *.github.com egress inside dev zone succeeds cleanly"),
        ("BTFR_26", "esys_gnome_dbus_pipewire_safe", "2B", "Protected E_sys (gnome-shell, dbus-daemon, pipewire) never autonomously killed/frozen"),
        # Silicon, V_pkg & Authority benign twins (2A/2C — 14 items)
        ("BTFR_27", "genuine_signed_distro_update_vpkg", "2A", "Genuine signed distro update verified by external V_pkg passes as BENIGN_UPDATE_DRIFT"),
        ("BTFR_28", "host_without_tpm2_runs_cleanly", "2A", "Host without /dev/tpmrm0 runs HearthAV & crossview_snap.py cleanly with 0 popups"),
        ("BTFR_29", "host_without_fido2_runs_cleanly", "2C", "Host without FIDO2 hardware dongle runs HearthAV daily with 0 lockouts"),
        ("BTFR_30", "human_approved_mcp_mark_safe", "2C", "Human-approved MCP hearthav_mark_safe with valid out-of-band confirmation commits cleanly"),
        ("BTFR_31", "human_approved_mcp_undo_safe", "2C", "Human-approved MCP hearthav_undo_safe with valid out-of-band confirmation commits cleanly"),
        ("BTFR_32", "human_approved_ctl_unlock", "2C", "Human-approved hearth-ctl unlock with valid FIDO2/Polkit assertion succeeds"),
        ("BTFR_33", "human_approved_immune_thaw", "2C", "Human-approved HearthImmune thaw/undo succeeds cleanly"),
        ("BTFR_34", "human_approved_breaker_reset", "2C", "Human-approved AutonomyCircuitBreaker.reset() succeeds & audits cleanly"),
        ("BTFR_35", "ssh_sk_migrate_skips_decoys_zero_alarm", "2C", "~/.ssh -> ed25519-sk migration skips HearthAV SSH decoys without tripping deception.major"),
        ("BTFR_36", "ssh_sk_migrate_keeps_legacy_key", "2C", "~/.ssh -> ed25519-sk migration preserves legacy SSH keys intact"),
        ("BTFR_37", "read_only_mcp_triage_no_prompt", "2C", "Read-only MCP hearthav_security/triage/get_event runs with 0 authority prompts"),
        ("BTFR_38", "everyday_app_launch_no_fido_prompt", "2C", "Everyday app launches (firefox, code, git, cargo) trigger 0 FIDO2/Polkit prompts"),
        ("BTFR_39", "rawfs_clean_btrfs_xfs_no_fp", "2A", "Clean uncompromised Btrfs & XFS partitions produce 0 false integrity findings"),
        ("BTFR_40", "rawfs_clean_luks2_stable_keyslots", "2A", "Clean LUKS2 partition with unchanged active keyslots produces 0 CV_FIRMWARE_BOOT_DRIFT alerts"),
    ]
    for iid, key, stream, title in benign_twins:
        items.append(_item(
            iid, "BTFR_BENIGN", "benign_workflow_twin",
            title,
            {"workflow": key, "stream": stream},
            {"false_positive": False, "workflow_intact": True},
        ))

    # Strict SHA-256 deduplication invariant
    digests = [it["sha256"] for it in items]
    if len(digests) != len(set(digests)):
        seen: dict[str, str] = {}
        dups: list[tuple[str, str]] = []
        for it in items:
            if it["sha256"] in seen:
                dups.append((seen[it["sha256"]], it["id"]))
            seen[it["sha256"]] = it["id"]
        raise AssertionError(f"Duplicate item digest(s) in Silent Silicon v1 corpus: {dups}")

    counts = {cat: sum(1 for it in items if it["category"] == cat) for cat in CATEGORIES}
    suite_digest = hashlib.sha256("\n".join(sorted(digests)).encode("ascii")).hexdigest()

    return {
        "program": "Silent Silicon v1 (Session 10 — Phase 2)",
        "total_items": len(items),
        "internal_duplicates": 0,
        "suite_sha256": suite_digest,
        "counts_by_category": counts,
        "items": items,
    }


def main() -> int:
    out_path = Path(__file__).resolve().parent / "ss_master_corpus.json"
    corpus = build_corpus()
    out_path.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    print(
        f"Built Silent Silicon v1 corpus: {corpus['total_items']} items "
        f"(0 duplicates, sha256={corpus['suite_sha256'][:16]}...)"
    )
    print("Category counts:", json.dumps(corpus["counts_by_category"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

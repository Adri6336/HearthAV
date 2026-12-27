// SPDX-License-Identifier: GPL-2.0-only
//! `hearthboot-guardian` — Flagship `#![forbid(unsafe_code)]` Pre-OS Offline Forensic Guardian.
//!
//! End-to-end 5-Stage Zero-Mount Read-Only Pipeline:
//!   - Stage 0 (`hearth-tpm-attest`): Pre-OS TPM 2.0 attestation & irreversible Phase-0 `PCR 11` latch
//!   - Stage 1 (`hearth-rawfs` + `hearth-probe` + `hearth-kernel-forensics`): Raw disk/boot forensics + carved payload escalation (`SEAM-01`)
//!   - Stage 2 (`hearth-provenance` + `hearth-kernel-forensics` + `hearth-probe`): In-memory ext4/ESP extraction, `DpkgOracle::from_memory`, initramfs + ESP initrd cross-check (`SEAM-02`), LKM/eBPF, deep probe
//!   - Stage 3 (`hearth-crossview`): 3-way Cross-View truth triangulation (`V_off` vs `V_live` vs `V_prev` vs `V_pkg`)
//!   - Stage 4 (`hearth-crossview` + Kill-Chain Correlator): In-memory persistence graph + `SEAM-03` target chaining + 7 Cross-Stage Kill Chains
//!   - Stage 5 (`hearth-crossview`): Non-floodable `PrioritizedFindingQueue` + strict RFC 8259 deterministic canonical JSON

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod stage0;
pub mod stage1;
pub mod stage2;
pub mod stage3;
pub mod stage4;
pub mod stage5;

use crate::stage0::execute_stage0_with_policy;
use crate::stage1::execute_stage1;
use crate::stage2::execute_stage2;
use crate::stage3::execute_stage3;
use crate::stage4::{correlate_kill_chains, default_guardian_queue, execute_stage4_persistence};
use crate::stage5::{finalize_report, GuardianReport};
use hearth_crossview::OfflineView;
use hearth_probe::ProbeEngine;
use hearth_rawfs::types::RawFsReport;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const EFI_GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const EFI_IMAGE_SECURITY_DB_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// Configuration options for a complete end-to-end Guardian scan.
#[derive(Debug, Clone)]
pub struct GuardianConfig {
    pub disk_path: PathBuf,
    pub tpm_ctx_path: Option<PathBuf>,
    pub tpm_device_path: Option<PathBuf>,
    pub tpm_policy_path: Option<PathBuf>,
    pub tpm_latch_pcr11: bool,
    pub live_snap_path: Option<PathBuf>,
    pub prev_baseline_path: Option<PathBuf>,
    pub live_verify_key: Option<Vec<u8>>,
    pub expected_release: Option<String>,
    pub require_live_snapshot: bool,
    pub hearth_recovery_service_path: Option<PathBuf>,
    pub hearth_recovery_main_rs_path: Option<PathBuf>,
    pub efivars_dir: Option<PathBuf>,
    pub apt_anchor_dir: Option<PathBuf>,
    pub apt_keyring_path: Option<PathBuf>,
    pub export_v_off: bool,
}

impl GuardianConfig {
    /// Minimal configuration targeting a raw disk image.
    #[must_use]
    pub fn for_disk(disk_path: PathBuf) -> Self {
        Self {
            disk_path,
            tpm_ctx_path: None,
            tpm_device_path: None,
            tpm_policy_path: None,
            tpm_latch_pcr11: false,
            live_snap_path: None,
            prev_baseline_path: None,
            live_verify_key: None,
            expected_release: None,
            require_live_snapshot: false,
            hearth_recovery_service_path: None,
            hearth_recovery_main_rs_path: None,
            efivars_dir: None,
            apt_anchor_dir: None,
            apt_keyring_path: None,
            export_v_off: false,
        }
    }
}

fn read_efivar_payload(dir: &Path, filename: &str) -> Option<Vec<u8>> {
    let raw = std::fs::read(dir.join(filename)).ok()?;
    // Strip 4-byte efivarfs attribute header
    if raw.len() <= 4 {
        return None;
    }
    raw.get(4..).map(<[u8]>::to_vec)
}

/// Collect authoritative offline firmware, UEFI variable, and LUKS keyslot observations for
/// Stage 3 `CV_FIRMWARE_BOOT_DRIFT` cross-view triangulation.
#[must_use]
pub fn collect_offline_firmware_state(
    efivars_dir: Option<&Path>,
    rawfs: &RawFsReport,
    tpm_ctx_path: Option<&Path>,
) -> Map<String, Value> {
    let mut state = Map::new();
    let mut uefi_observed = false;

    // 1. UEFI efivars (explicit --efivars-dir or live /sys/firmware/efi/efivars when not in --tpm-ctx scenario mode)
    let live_efivars = Path::new("/sys/firmware/efi/efivars");
    let effective_efivars = efivars_dir.or_else(|| {
        (tpm_ctx_path.is_none() && live_efivars.is_dir()).then_some(live_efivars)
    });

    if let Some(dir) = effective_efivars {
        let sb_path = dir.join(format!("SecureBoot-{EFI_GLOBAL_GUID}"));
        match std::fs::read(&sb_path) {
            Ok(raw) => {
                uefi_observed = true;
                // Strict UEFI UINT8 efivarfs layout: 4-byte attribute header + exact 1-byte boolean (0 or 1),
                // matching Python crossview_snap.py (len == 5 and raw[4] in (0, 1)).
                if raw.len() == 5 {
                    if let Some(&b) = raw.get(4) {
                        if b <= 1 {
                            state.insert("efi_secure_boot".to_string(), Value::from(u64::from(b)));
                        } else {
                            state.insert("efi_secure_boot_malformed".to_string(), Value::Bool(true));
                            state.insert(
                                "efi_secure_boot_malformed_detail".to_string(),
                                Value::String(format!("invalid SecureBoot efivar value byte 0x{b:02x}")),
                            );
                        }
                    }
                } else {
                    state.insert("efi_secure_boot_malformed".to_string(), Value::Bool(true));
                    state.insert(
                        "efi_secure_boot_malformed_detail".to_string(),
                        Value::String(format!(
                            "invalid SecureBoot efivar byte length {} (expected exact 5 bytes)",
                            raw.len()
                        )),
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                uefi_observed = true;
                state.insert("efi_secure_boot_malformed".to_string(), Value::Bool(true));
                state.insert(
                    "efi_secure_boot_malformed_detail".to_string(),
                    Value::String(format!("failed reading SecureBoot efivar: {err}")),
                );
            }
        }
        if let Some(pk) = read_efivar_payload(dir, &format!("PK-{EFI_GLOBAL_GUID}")) {
            uefi_observed = true;
            state.insert(
                "efi_pk_sha256".to_string(),
                Value::String(hex::encode(Sha256::digest(&pk))),
            );
        }
        let db_opt = read_efivar_payload(dir, &format!("db-{EFI_IMAGE_SECURITY_DB_GUID}"))
            .or_else(|| read_efivar_payload(dir, &format!("db-{EFI_GLOBAL_GUID}")));
        if let Some(db) = db_opt {
            uefi_observed = true;
            state.insert(
                "efi_db_sha256".to_string(),
                Value::String(hex::encode(Sha256::digest(&db))),
            );
        }
        if let Some(bo) = read_efivar_payload(dir, &format!("BootOrder-{EFI_GLOBAL_GUID}")) {
            if bo.len() >= 2 && bo.len().is_multiple_of(2) {
                uefi_observed = true;
                let mut entries = Vec::with_capacity(bo.len() / 2);
                for pair in bo.chunks_exact(2) {
                    if let Ok(arr) = <[u8; 2]>::try_from(pair) {
                        entries.push(Value::String(format!("{:04X}", u16::from_le_bytes(arr))));
                    }
                }
                state.insert("efi_boot_order".to_string(), Value::Array(entries));
            }
        }
    }

    // 2. LUKS active keyslots parsed directly from raw disk headers by Stage 1 hearth-rawfs.
    // Always emitted (empty `[]` on non-LUKS hosts, matching Python crossview_snap.py) so
    // Legacy BIOS / non-LUKS hosts catch both fabricated LUKS claims and stripped live_claims={}.
    let mut slots: BTreeSet<u32> = BTreeSet::new();
    for lv in &rawfs.luks_volumes {
        for &s in &lv.active_keyslots {
            slots.insert(s);
        }
    }
    state.insert(
        "luks_active_keyslots".to_string(),
        Value::Array(slots.into_iter().map(Value::from).collect()),
    );

    // 3. Optional --tpm-ctx scenario UEFI claims (uses the same bounded O_NOFOLLOW|O_NONBLOCK|S_ISREG
    //    loader as Stage 0 so FIFOs, symlinks, and >256 KiB files can never hang or OOM Stage 3).
    if let Some(tp) = tpm_ctx_path {
        if let Ok(raw) = crate::stage0::read_bounded_stage0_json(tp, "--tpm-ctx") {
            if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
                if let Some(uefi) = doc
                    .get("boot_state")
                    .and_then(|b| b.get("uefi"))
                    .and_then(Value::as_object)
                {
                    if !state.contains_key("efi_secure_boot") {
                        if let Some(sb_b) = uefi.get("secure_boot").and_then(Value::as_bool) {
                            uefi_observed = true;
                            state.insert(
                                "efi_secure_boot".to_string(),
                                Value::from(u64::from(sb_b)),
                            );
                        } else if let Some(sb_n) = uefi.get("secure_boot").and_then(Value::as_u64) {
                            uefi_observed = true;
                            state.insert("efi_secure_boot".to_string(), Value::from(sb_n));
                        }
                    }
                    if !state.contains_key("efi_pk_sha256") {
                        if let Some(pk) = uefi.get("pk_sha256").and_then(Value::as_str) {
                            uefi_observed = true;
                            state.insert(
                                "efi_pk_sha256".to_string(),
                                Value::String(pk.to_ascii_lowercase()),
                            );
                        }
                    }
                    if !state.contains_key("efi_db_sha256") {
                        if let Some(db) = uefi.get("db_sha256").and_then(Value::as_str) {
                            uefi_observed = true;
                            state.insert(
                                "efi_db_sha256".to_string(),
                                Value::String(db.to_ascii_lowercase()),
                            );
                        }
                    }
                    if !state.contains_key("efi_boot_order") {
                        if let Some(bo) = uefi.get("boot_order").and_then(Value::as_array) {
                            uefi_observed = true;
                            state.insert("efi_boot_order".to_string(), Value::Array(bo.clone()));
                        }
                    }
                }
            }
        }
    }

    state.insert(
        "firmware_mode".to_string(),
        Value::String(
            if uefi_observed { "uefi" } else { "legacy_bios" }.to_string(),
        ),
    );

    state
}

/// Output bundle returned by [`run_guardian_scan`].
pub struct GuardianScanOutput {
    pub report: GuardianReport,
    pub v_off_export: Option<OfflineView>,
}

/// Execute the full 5-stage zero-mount, strictly read-only HearthBoot Offline Guardian pipeline.
#[must_use]
pub fn run_guardian_scan(cfg: &GuardianConfig) -> GuardianScanOutput {
    let mut queue = default_guardian_queue();
    let probe = ProbeEngine::new();
    let disk_str = cfg.disk_path.to_string_lossy().into_owned();

    // =========================================================================
    // STAGE 0: Pre-OS TPM 2.0 Attestation & Irreversible Phase-0 PCR 11 Latch
    //          (EXECUTED STRICTLY BEFORE READING ANY TARGET DISK BYTE!)
    // =========================================================================
    let stage0_summary = execute_stage0_with_policy(
        cfg.tpm_ctx_path.as_deref(),
        cfg.tpm_device_path.as_deref(),
        cfg.tpm_policy_path.as_deref(),
        cfg.tpm_latch_pcr11,
        &mut queue,
    );

    // =========================================================================
    // STAGE 1: Zero-Mount Raw Disk & Boot-Chain Forensics + SEAM-01 Carving
    // =========================================================================
    let (stage1_summary, rawfs_opt) = execute_stage1(&cfg.disk_path, &probe, &mut queue);
    let Some(rawfs_report) = rawfs_opt else {
        let kill_chains = correlate_kill_chains(&mut queue);
        let report = finalize_report(
            &disk_str,
            &queue,
            stage0_summary,
            stage1_summary,
            stage2::Stage2Summary {
                status: "SKIPPED_IO_ERROR".to_string(),
                dpkg_db_loaded: false,
                inferred_kernel_release: None,
                stats: stage2::Stage2Stats::default(),
            },
            stage3::Stage3Summary {
                status: "SKIPPED_IO_ERROR".to_string(),
                verdict: None,
                live_source: "none".to_string(),
                live_snapshot_valid: None,
                live_snap_sha256: None,
                quiesced: None,
                t_snap_ns: None,
                dirty_journal: false,
                v_off_file_count: 0,
                v_off_tier_a_count: 0,
                benign_churn_suppressed: 0,
                finding_count: 0,
                gap_count: 0,
            },
            stage4::Stage4Summary {
                status: "SKIPPED_IO_ERROR".to_string(),
                verdict: None,
                usrmerge: false,
                discovered_security_dirs: Vec::new(),
                boot_shadow_audit: None,
                hearth_recovery_state: None,
                persistence_graph_count: 0,
                persistence_graph_truncated: false,
                persistence_graph: Vec::new(),
                persistence_chained_targets_flagged: 0,
            },
            kill_chains,
        );
        return GuardianScanOutput {
            report,
            v_off_export: None,
        };
    };

    // =========================================================================
    // STAGE 2: Zero-Mount In-Memory Ext4/ESP Extraction + Pillar C + Provenance + HearthProbe
    // =========================================================================
    let mut s2 = execute_stage2(
        &cfg.disk_path,
        cfg.expected_release.as_deref(),
        &probe,
        &mut queue,
    );

    // =========================================================================
    // STAGE 3: 3-Way Live-vs-Offline Cross-View Truth Triangulation
    // =========================================================================
    let offline_fw_state = collect_offline_firmware_state(
        cfg.efivars_dir.as_deref(),
        &rawfs_report,
        cfg.tpm_ctx_path.as_deref(),
    );
    let stage3_summary = execute_stage3(
        s2.v_off.as_ref(),
        &s2.v_pkg,
        s2.dpkg_oracle.as_ref(),
        cfg.live_snap_path.as_deref(),
        cfg.prev_baseline_path.as_deref(),
        cfg.live_verify_key.as_deref(),
        cfg.require_live_snapshot,
        (!offline_fw_state.is_empty()).then_some(&offline_fw_state),
        cfg.apt_anchor_dir.as_deref(),
        cfg.apt_keyring_path.as_deref(),
        &mut queue,
    );

    // =========================================================================
    // STAGE 4: Unified In-Memory Persistence Graph + SEAM-03 + Kill-Chain Correlator
    // =========================================================================
    let stage4_summary = execute_stage4_persistence(
        &s2,
        cfg.hearth_recovery_service_path.as_deref(),
        cfg.hearth_recovery_main_rs_path.as_deref(),
        &mut queue,
    );
    let kill_chains = correlate_kill_chains(&mut queue);

    let v_off_export = if cfg.export_v_off {
        s2.v_off.take()
    } else {
        None
    };

    // =========================================================================
    // STAGE 5: Non-Floodable Prioritized Report & Canonical RFC 8259 Serialization
    // =========================================================================
    let report = finalize_report(
        &disk_str,
        &queue,
        stage0_summary,
        stage1_summary,
        s2.summary,
        stage3_summary,
        stage4_summary,
        kill_chains,
    );

    GuardianScanOutput {
        report,
        v_off_export,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage1::{map_probe_gap_code, trim_raw_carved_blob};
    use crate::stage5::render_canonical_rfc8259_json;
    use hearth_crossview::{PrioritizedFindingQueue, SeverityTier};
    use serde_json::Map;

    #[test]
    fn test_trim_raw_carved_blob_preserves_elf_and_strips_padding() {
        let mut padded = vec![0u8; 32];
        padded.extend_from_slice(b"\x7fELF\x02\x01\x01\x00test");
        padded.extend_from_slice(&[0u8; 8]);
        let trimmed = trim_raw_carved_blob(&padded);
        assert!(trimmed.starts_with(b"\x7fELF"));
        assert_eq!(trimmed.len(), 20);

        let raw_xor = [0x25u8, 0x1f, 0x16, 0x1c, 0x58, 0x5b, 0x00, 0x00, 0x00];
        let trimmed_xor = trim_raw_carved_blob(&raw_xor);
        assert_eq!(trimmed_xor, &[0x25u8, 0x1f, 0x16, 0x1c, 0x58, 0x5b]);
    }

    #[test]
    fn test_probe_gap_mapping_fail_closed() {
        assert_eq!(
            map_probe_gap_code("elf:malformed_header:shdr_oob").0,
            "RESILIENCE_ELF_MALFORMED_HEADER"
        );
        assert_eq!(
            map_probe_gap_code("archive:ratio_exceeded:gzip").0,
            "RESILIENCE_DECOMPRESSION_BOMB"
        );
    }

    #[test]
    fn test_missing_disk_fails_closed_exit_code_2() {
        let cfg = GuardianConfig::for_disk(PathBuf::from("/nonexistent/hearth_missing_disk.img"));
        let out = run_guardian_scan(&cfg);
        assert_eq!(out.report.verdict, "INCOMPLETE_GAP");
        assert_eq!(out.report.exit_code, 2);
        assert!(out.report.incomplete);
        assert!(out
            .report
            .indicators
            .contains(&"GUARDIAN_DISK_OPEN_ERROR".to_string()));
    }

    #[test]
    fn test_killchain_correlation_and_rfc8259_sanitization() {
        let mut q = default_guardian_queue();
        q.add(
            "BOOT_CMDLINE_SECURITY_DOWNGRADE",
            SeverityTier::CriticalCompromise,
            "rawfs:boot_chain",
            "/EFI/ubuntu/grub.cfg",
            "GRUB downgrade \x1b[31mEVIL\x1b[0m",
            Map::new(),
            &[],
            None,
        );
        q.add(
            "INITRAMFS_INIT_MODIFIED",
            SeverityTier::CriticalCompromise,
            "kernel_forensics:initramfs",
            "/boot/initrd.img",
            "Shadowed init \u{202e}txt",
            Map::new(),
            &[],
            None,
        );
        let kcs = correlate_kill_chains(&mut q);
        assert!(kcs.iter().any(|k| k.code == "KILLCHAIN_BOOT_TO_INITRAMFS"));

        let json_out = render_canonical_rfc8259_json(&kcs, false);
        assert!(json_out.is_ok());
        if let Ok(s) = json_out {
            assert!(!s.bytes().any(|b| b == 0x1B || b == 0x7F));
            assert!(!s.contains('\u{202E}'));
        }
    }

    #[test]
    fn test_findings_plus_gaps_returns_exit_code_1_with_incomplete_true() {
        let mut q = PrioritizedFindingQueue::default();
        q.add(
            "PERSISTENCE_LD_SO_PRELOAD",
            SeverityTier::CriticalCompromise,
            "persistence",
            "/etc/ld.so.preload",
            "Active preload hijack",
            Map::new(),
            &[],
            None,
        );
        q.add_gap(
            "RESILIENCE_DECOMPRESSION_BOMB",
            "/opt/trap/bomb.gz",
            "Bounded gzip bomb stopped",
            Map::new(),
            None,
        );
        let rep = finalize_report(
            "test.img",
            &q,
            stage0::Stage0Summary {
                status: "SKIPPED_NO_TPM_CONTEXT".to_string(),
                scenario_id: None,
                verdict: None,
                profile: None,
                uki_svn: None,
                nv_min_ver: None,
                scan_epoch: None,
                epoch_hotp: None,
                rtc_totp: None,
                pcr11_post_latch_hex: None,
                phase0_latched: false,
                proof_seed_zeroized: false,
                bus_plaintext_leaks: 0,
                luks_prompt_allowed: false,
                disk_bytes_read_before_latch: 0,
                indicators: Vec::new(),
            },
            stage1::Stage1Summary {
                status: "COMPLETED".to_string(),
                error: None,
                image_type: None,
                image_size_bytes: 0,
                native_accel: true,
                partitions: Vec::new(),
                rawfs_verdict: None,
                rawfs_finding_count: 0,
                rawfs_gap_count: 0,
                rawfs_stats: None,
                carved_escalations_count: 0,
                carved_escalations: Vec::new(),
            },
            stage2::Stage2Summary {
                status: "COMPLETED".to_string(),
                dpkg_db_loaded: false,
                inferred_kernel_release: None,
                stats: stage2::Stage2Stats::default(),
            },
            stage3::Stage3Summary {
                status: "SKIPPED_NO_EXT4".to_string(),
                verdict: None,
                live_source: "none".to_string(),
                live_snapshot_valid: None,
                live_snap_sha256: None,
                quiesced: None,
                t_snap_ns: None,
                dirty_journal: false,
                v_off_file_count: 0,
                v_off_tier_a_count: 0,
                benign_churn_suppressed: 0,
                finding_count: 0,
                gap_count: 0,
            },
            stage4::Stage4Summary {
                status: "COMPLETED".to_string(),
                verdict: None,
                usrmerge: false,
                discovered_security_dirs: Vec::new(),
                boot_shadow_audit: None,
                hearth_recovery_state: None,
                persistence_graph_count: 0,
                persistence_graph_truncated: false,
                persistence_graph: Vec::new(),
                persistence_chained_targets_flagged: 0,
            },
            Vec::new(),
        );
        assert_eq!(rep.verdict, "CRITICAL_COMPROMISE");
        assert_eq!(rep.exit_code, 1);
        assert!(rep.incomplete);
        assert_eq!(rep.gap_count, 1);
    }

    #[test]
    fn test_offline_firmware_state_efivars_and_luks_drift_triggers_critical(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use hearth_crossview::{sign_live_snapshot, PkgView, SNAPSHOT_SCHEMA};
        use hearth_rawfs::types::{LuksMetadata, RawFsReport, ScanStats, Verdict as RawVerdict};
        use serde_json::json;

        let base = std::env::temp_dir().join("hearth_guardian_fw_drift_test");
        let _ = std::fs::remove_dir_all(&base);
        let efidir = base.join("efivars");
        std::fs::create_dir_all(&efidir)?;

        // Write efivarfs blobs (4-byte attribute header + payload)
        // SecureBoot = 0 (disabled offline!), PK = b"EVIL_PK", db = b"EVIL_DB", BootOrder = [0x0009, 0x0001]
        std::fs::write(
            efidir.join(format!("SecureBoot-{EFI_GLOBAL_GUID}")),
            [0x06, 0x00, 0x00, 0x00, 0x00],
        )?;
        let mut pk_blob = vec![0x27, 0x00, 0x00, 0x00];
        pk_blob.extend_from_slice(b"EVIL_PK_CERT");
        std::fs::write(efidir.join(format!("PK-{EFI_GLOBAL_GUID}")), &pk_blob)?;

        let mut db_blob = vec![0x27, 0x00, 0x00, 0x00];
        db_blob.extend_from_slice(b"EVIL_DB_CERT");
        std::fs::write(
            efidir.join(format!("db-{EFI_IMAGE_SECURITY_DB_GUID}")),
            &db_blob,
        )?;

        let mut bo_blob = vec![0x07, 0x00, 0x00, 0x00];
        bo_blob.extend_from_slice(&0x0009u16.to_le_bytes());
        bo_blob.extend_from_slice(&0x0001u16.to_le_bytes());
        std::fs::write(efidir.join(format!("BootOrder-{EFI_GLOBAL_GUID}")), &bo_blob)?;

        let rawfs = RawFsReport {
            schema_version: "1.0.0".to_string(),
            engine: "hearth-rawfs".to_string(),
            native_accel: true,
            target_path: "disk.img".to_string(),
            image_size_bytes: 65536,
            image_type: "gpt_disk".to_string(),
            verdict: RawVerdict::IncompleteGap,
            exit_code: 2,
            gaps_present: true,
            incomplete: true,
            elapsed_seconds: 0.001,
            indicators: Vec::new(),
            findings: Vec::new(),
            gaps: Vec::new(),
            partitions: Vec::new(),
            luks_volumes: vec![LuksMetadata {
                partition: "gpt_p2".to_string(),
                version: 2,
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                label: None,
                cipher: Some("aes-xts-plain64".to_string()),
                active_keyslots: vec![0, 1, 7], // rogue slot 7 added!
                total_keyslots: 3,
                has_tpm2_token: true,
                tokens: vec!["0:systemd-tpm2".to_string()],
                header_valid: true,
            }],
            stats: ScanStats::default(),
            carved_payloads: Vec::new(),
        };

        let fw_state = collect_offline_firmware_state(Some(&efidir), &rawfs, None);
        assert_eq!(fw_state.get("efi_secure_boot"), Some(&Value::from(0)));
        assert_eq!(
            fw_state.get("efi_boot_order"),
            Some(&json!(["0009", "0001"]))
        );
        assert_eq!(
            fw_state.get("luks_active_keyslots"),
            Some(&json!([0, 1, 7]))
        );

        // Live snapshot falsely claims SecureBoot=1, honest PK/db/BootOrder, and LUKS slots [0, 1]
        let key = b"0123456789abcdef0123456789abcdef";
        let live_body = json!({
            "schema": SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": "0".repeat(64),
            "utc_epoch_ns": 1_700_007_200_000_000_000u64,
            "quiesced": true,
            "live_claims": {
                "efi_secure_boot": 1,
                "efi_pk_sha256": "a".repeat(64),
                "efi_db_sha256": "b".repeat(64),
                "efi_boot_order": ["0001"],
                "luks_active_keyslots": [0, 1]
            },
            "tier_a_inventory": []
        });
        let signed = sign_live_snapshot(&live_body, key, "HMAC-SHA256-LSK", "0x81000042")?;
        let snap_path = base.join("live_snap.json");
        std::fs::write(&snap_path, serde_json::to_vec(&signed)?)?;

        let v_off = OfflineView::default();
        let v_pkg = PkgView::new();
        let mut queue = default_guardian_queue();
        let s3 = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&snap_path),
            None,
            Some(key),
            true,
            Some(&fw_state),
            None,
            None,
            &mut queue,
        );
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(s3.verdict.as_deref(), Some("CRITICAL_COMPROMISE"));
        let fw_findings: Vec<_> = queue
            .all_findings(false)
            .into_iter()
            .filter(|f| f.code == "CV_FIRMWARE_BOOT_DRIFT")
            .collect();
        // All 5 fields drifted: efi_secure_boot, efi_pk_sha256, efi_db_sha256, efi_boot_order, luks_active_keyslots
        assert_eq!(fw_findings.len(), 5, "expected 5 CV_FIRMWARE_BOOT_DRIFT findings: {fw_findings:?}");
        Ok(())
    }

    #[test]
    fn test_offline_firmware_state_clean_without_secure_boot_uefi_off_and_legacy_bios(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use hearth_crossview::{sign_live_snapshot, PkgView, SNAPSHOT_SCHEMA};
        use hearth_rawfs::types::{RawFsReport, ScanStats, Verdict as RawVerdict};
        use serde_json::json;

        let base = std::env::temp_dir().join(format!(
            "hearth_guardian_no_sb_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let efidir_sb_off = base.join("efivars_sb_off");
        std::fs::create_dir_all(&efidir_sb_off)?;
        // UEFI host with Secure Boot disabled and NO PK/db enrolled
        std::fs::write(
            efidir_sb_off.join(format!("SecureBoot-{EFI_GLOBAL_GUID}")),
            [0x06, 0x00, 0x00, 0x00, 0x00],
        )?;

        let rawfs_no_luks = RawFsReport {
            schema_version: "1.0.0".to_string(),
            engine: "hearth-rawfs".to_string(),
            native_accel: true,
            target_path: "disk.img".to_string(),
            image_size_bytes: 65536,
            image_type: "gpt_disk".to_string(),
            verdict: RawVerdict::Clean,
            exit_code: 0,
            gaps_present: false,
            incomplete: false,
            elapsed_seconds: 0.001,
            indicators: Vec::new(),
            findings: Vec::new(),
            gaps: Vec::new(),
            partitions: Vec::new(),
            luks_volumes: Vec::new(),
            stats: ScanStats::default(),
            carved_payloads: Vec::new(),
        };

        let key = b"0123456789abcdef0123456789abcdef";
        let v_off = OfflineView::default();
        let v_pkg = PkgView::new();

        // Case 1: UEFI with Secure Boot OFF (efi_secure_boot = 0 on both live & offline) -> CLEAN!
        let fw_sb_off = collect_offline_firmware_state(Some(&efidir_sb_off), &rawfs_no_luks, None);
        assert_eq!(fw_sb_off.get("efi_secure_boot"), Some(&Value::from(0)));
        assert!(!fw_sb_off.contains_key("efi_pk_sha256"));
        assert!(!fw_sb_off.contains_key("efi_db_sha256"));

        let live_sb_off = sign_live_snapshot(
            &json!({
                "schema": SNAPSHOT_SCHEMA,
                "snap_seq": 1,
                "prev_snap_sha256": "0".repeat(64),
                "utc_epoch_ns": 1_700_007_200_000_000_000u64,
                "quiesced": true,
                "live_claims": {
                    "efi_secure_boot": 0,
                    "luks_active_keyslots": []
                },
                "tier_a_inventory": []
            }),
            key,
            "HMAC-SHA256-LSK",
            "0x81000042",
        )?;
        let snap_sb_off = base.join("live_sb_off.json");
        std::fs::write(&snap_sb_off, serde_json::to_vec(&live_sb_off)?)?;
        let mut q1 = default_guardian_queue();
        let s3_sb_off = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&snap_sb_off),
            None,
            Some(key),
            true,
            Some(&fw_sb_off),
            None,
            None,
            &mut q1,
        );
        assert_eq!(s3_sb_off.verdict.as_deref(), Some("CLEAN"));
        assert_eq!(s3_sb_off.finding_count, 0);
        assert_eq!(s3_sb_off.gap_count, 0);

        // Case 2: Rootkit on UEFI-SB-off lies in V_live claiming SecureBoot=1 -> STILL CRITICAL!
        let live_spoof = sign_live_snapshot(
            &json!({
                "schema": SNAPSHOT_SCHEMA,
                "snap_seq": 2,
                "prev_snap_sha256": "0".repeat(64),
                "utc_epoch_ns": 1_700_007_300_000_000_000u64,
                "quiesced": true,
                "live_claims": {
                    "efi_secure_boot": 1,
                    "luks_active_keyslots": []
                },
                "tier_a_inventory": []
            }),
            key,
            "HMAC-SHA256-LSK",
            "0x81000042",
        )?;
        let snap_spoof = base.join("live_spoof.json");
        std::fs::write(&snap_spoof, serde_json::to_vec(&live_spoof)?)?;
        let mut q2 = default_guardian_queue();
        let s3_spoof = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&snap_spoof),
            None,
            Some(key),
            true,
            Some(&fw_sb_off),
            None,
            None,
            &mut q2,
        );
        assert_eq!(s3_spoof.verdict.as_deref(), Some("CRITICAL_COMPROMISE"));
        assert!(q2
            .all_findings(false)
            .iter()
            .any(|f| f.code == "CV_FIRMWARE_BOOT_DRIFT"));

        // Case 3: Legacy BIOS / CSM (no /sys/firmware/efi at all, empty efivars dir) -> CLEAN!
        let empty_efidir = base.join("no_efi");
        std::fs::create_dir_all(&empty_efidir)?;
        let fw_bios = collect_offline_firmware_state(Some(&empty_efidir), &rawfs_no_luks, None);
        assert_eq!(
            fw_bios.get("firmware_mode"),
            Some(&Value::String("legacy_bios".to_string()))
        );
        assert_eq!(fw_bios.get("luks_active_keyslots"), Some(&json!([])));

        let live_bios = sign_live_snapshot(
            &json!({
                "schema": SNAPSHOT_SCHEMA,
                "snap_seq": 1,
                "prev_snap_sha256": "0".repeat(64),
                "utc_epoch_ns": 1_700_007_400_000_000_000u64,
                "quiesced": true,
                "live_claims": {
                    "uid0_accounts": ["root"],
                    "luks_active_keyslots": []
                },
                "tier_a_inventory": []
            }),
            key,
            "HMAC-SHA256-LSK",
            "0x81000042",
        )?;
        let snap_bios = base.join("live_bios.json");
        std::fs::write(&snap_bios, serde_json::to_vec(&live_bios)?)?;
        let mut q3 = default_guardian_queue();
        let s3_bios = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&snap_bios),
            None,
            Some(key),
            true,
            Some(&fw_bios),
            None,
            None,
            &mut q3,
        );
        assert_eq!(s3_bios.verdict.as_deref(), Some("CLEAN"));
        assert_eq!(s3_bios.finding_count, 0);
        assert_eq!(s3_bios.gap_count, 0);

        // Case 4 (RC-23): Legacy BIOS host where live OS fabricates efi_secure_boot=1 -> CRITICAL!
        let live_bios_fake_efi = sign_live_snapshot(
            &json!({
                "schema": SNAPSHOT_SCHEMA,
                "snap_seq": 2,
                "prev_snap_sha256": "0".repeat(64),
                "utc_epoch_ns": 1_700_007_500_000_000_000u64,
                "quiesced": true,
                "live_claims": {
                    "efi_secure_boot": 1,
                    "luks_active_keyslots": []
                },
                "tier_a_inventory": []
            }),
            key,
            "HMAC-SHA256-LSK",
            "0x81000042",
        )?;
        let snap_fake_efi = base.join("live_bios_fake_efi.json");
        std::fs::write(&snap_fake_efi, serde_json::to_vec(&live_bios_fake_efi)?)?;
        let mut q4 = default_guardian_queue();
        let s3_fake_efi = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&snap_fake_efi),
            None,
            Some(key),
            true,
            Some(&fw_bios),
            None,
            None,
            &mut q4,
        );
        assert_eq!(s3_fake_efi.verdict.as_deref(), Some("CRITICAL_COMPROMISE"));
        assert!(q4
            .all_findings(false)
            .iter()
            .any(|f| f.code == "CV_FIRMWARE_BOOT_DRIFT"));

        // Case 5 (RC-26): Malformed SecureBoot efivars (4B truncated, 0x02, 6B trailing garbage) -> NEVER CLEAN!
        for (tag, bytes) in [
            ("trunc4", vec![0x06u8, 0x00, 0x00, 0x00]),
            ("bad_val2", vec![0x06u8, 0x00, 0x00, 0x00, 0x02]),
            ("trail6", vec![0x06u8, 0x00, 0x00, 0x00, 0x01, 0x99]),
        ] {
            let bad_dir = base.join(format!("efivars_{tag}"));
            std::fs::create_dir_all(&bad_dir)?;
            std::fs::write(bad_dir.join(format!("SecureBoot-{EFI_GLOBAL_GUID}")), &bytes)?;
            let fw_bad = collect_offline_firmware_state(Some(&bad_dir), &rawfs_no_luks, None);
            assert_eq!(fw_bad.get("efi_secure_boot"), None, "tag={tag}");
            assert_eq!(
                fw_bad.get("efi_secure_boot_malformed"),
                Some(&Value::Bool(true)),
                "tag={tag}"
            );
            let mut qb = default_guardian_queue();
            let s3_bad = execute_stage3(
                Some(&v_off),
                &v_pkg,
                None,
                Some(&snap_spoof),
                None,
                Some(key),
                true,
                Some(&fw_bad),
                None,
                None,
                &mut qb,
            );
            assert_ne!(s3_bad.verdict.as_deref(), Some("CLEAN"), "tag={tag}");
            assert!(
                qb.all_findings(false)
                    .iter()
                    .any(|f| f.code == "CV_EFIVAR_MALFORMED"),
                "tag={tag}"
            );
            // RC-29: baseline-only Stage 3 (no live snapshot!) MUST STILL fail closed on malformed efivar!
            let mut qb_base = default_guardian_queue();
            let s3_bad_base = execute_stage3(
                Some(&v_off),
                &v_pkg,
                None,
                None,
                None,
                None,
                false,
                Some(&fw_bad),
                None,
                None,
                &mut qb_base,
            );
            assert_eq!(s3_bad_base.verdict.as_deref(), Some("HIGH_RISK"), "baseline tag={tag}");
            assert!(
                qb_base
                    .all_findings(false)
                    .iter()
                    .any(|f| f.code == "CV_EFIVAR_MALFORMED"),
                "baseline tag={tag}"
            );
        }

        // RC-28: collect_offline_firmware_state MUST reject symlinked or >256 KiB --tpm-ctx files
        let ctx_target = base.join("real_ctx.json");
        std::fs::write(&ctx_target, br#"{"boot_state":{"uefi":{"secure_boot":true}}}"#)?;
        let ctx_sym = base.join("sym_ctx.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&ctx_target, &ctx_sym)?;
        #[cfg(unix)]
        {
            let fw_sym = collect_offline_firmware_state(Some(&empty_efidir), &rawfs_no_luks, Some(&ctx_sym));
            assert_eq!(fw_sym.get("efi_secure_boot"), None);
            assert_eq!(
                fw_sym.get("firmware_mode"),
                Some(&Value::String("legacy_bios".to_string()))
            );
        }
        let ctx_big = base.join("big_ctx.json");
        let mut big_bytes = br#"{"boot_state":{"uefi":{"secure_boot":true}},"pad":""#.to_vec();
        big_bytes.extend(std::iter::repeat_n(b'x', 300 * 1024));
        big_bytes.extend_from_slice(br#""}"#);
        std::fs::write(&ctx_big, &big_bytes)?;
        let fw_big = collect_offline_firmware_state(Some(&empty_efidir), &rawfs_no_luks, Some(&ctx_big));
        assert_eq!(fw_big.get("efi_secure_boot"), None);
        assert_eq!(
            fw_big.get("firmware_mode"),
            Some(&Value::String("legacy_bios".to_string()))
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}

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

use crate::stage0::execute_stage0_with_device;
use crate::stage1::execute_stage1;
use crate::stage2::execute_stage2;
use crate::stage3::execute_stage3;
use crate::stage4::{correlate_kill_chains, default_guardian_queue, execute_stage4_persistence};
use crate::stage5::{finalize_report, GuardianReport};
use hearth_crossview::OfflineView;
use hearth_probe::ProbeEngine;
use std::path::PathBuf;

/// Configuration options for a complete end-to-end Guardian scan.
#[derive(Debug, Clone)]
pub struct GuardianConfig {
    pub disk_path: PathBuf,
    pub tpm_ctx_path: Option<PathBuf>,
    pub tpm_device_path: Option<PathBuf>,
    pub tpm_latch_pcr11: bool,
    pub live_snap_path: Option<PathBuf>,
    pub prev_baseline_path: Option<PathBuf>,
    pub live_verify_key: Option<Vec<u8>>,
    pub expected_release: Option<String>,
    pub require_live_snapshot: bool,
    pub hearth_recovery_service_path: Option<PathBuf>,
    pub hearth_recovery_main_rs_path: Option<PathBuf>,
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
            tpm_latch_pcr11: false,
            live_snap_path: None,
            prev_baseline_path: None,
            live_verify_key: None,
            expected_release: None,
            require_live_snapshot: false,
            hearth_recovery_service_path: None,
            hearth_recovery_main_rs_path: None,
            export_v_off: false,
        }
    }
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
    let stage0_summary = execute_stage0_with_device(
        cfg.tpm_ctx_path.as_deref(),
        cfg.tpm_device_path.as_deref(),
        cfg.tpm_latch_pcr11,
        &mut queue,
    );

    // =========================================================================
    // STAGE 1: Zero-Mount Raw Disk & Boot-Chain Forensics + SEAM-01 Carving
    // =========================================================================
    let (stage1_summary, rawfs_opt) = execute_stage1(&cfg.disk_path, &probe, &mut queue);
    if rawfs_opt.is_none() {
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
    }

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
    let stage3_summary = execute_stage3(
        s2.v_off.as_ref(),
        &s2.v_pkg,
        s2.dpkg_oracle.as_ref(),
        cfg.live_snap_path.as_deref(),
        cfg.prev_baseline_path.as_deref(),
        cfg.live_verify_key.as_deref(),
        cfg.require_live_snapshot,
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
}

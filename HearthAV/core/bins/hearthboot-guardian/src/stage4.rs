// SPDX-License-Identifier: GPL-2.0-only
//! Stage 4: Unified In-Memory Persistence Graph Audit (`hearth-crossview`),
//! `SEAM-03` Persistence-to-Implant Chaining, and 7 Cross-Stage Kill-Chain Correlators.

use crate::stage2::Stage2Artifacts;
use hearth_crossview::{
    scan_persistence_memory_with_options, BootShadowAudit, Finding, HearthRecoveryState,
    PersistenceNode, PkgSource, PrioritizedFindingQueue, SeverityTier, Verdict as CvVerdict,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Machine-readable Stage 4 persistence summary emitted into the Guardian report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage4Summary {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    pub usrmerge: bool,
    pub discovered_security_dirs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_shadow_audit: Option<BootShadowAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearth_recovery_state: Option<HearthRecoveryState>,
    pub persistence_graph_count: usize,
    pub persistence_graph_truncated: bool,
    pub persistence_graph: Vec<PersistenceNode>,
    pub persistence_chained_targets_flagged: usize,
}

/// Correlated multi-stage kill-chain narrative record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillChainRecord {
    pub code: String,
    pub severity: String,
    pub contributing_stages: Vec<String>,
    pub contributing_codes: Vec<String>,
    pub evidence_paths: Vec<String>,
    pub summary: String,
}

/// Execute Stage 4A: In-memory persistence graph audit + `SEAM-03` target chaining.
pub fn execute_stage4_persistence(
    s2: &Stage2Artifacts,
    hearth_recovery_service_path: Option<&Path>,
    hearth_recovery_main_rs_path: Option<&Path>,
    queue: &mut PrioritizedFindingQueue,
) -> Stage4Summary {
    if s2.v_off.is_none() {
        return Stage4Summary {
            status: "SKIPPED_NO_EXT4".to_string(),
            verdict: None,
            usrmerge: false,
            discovered_security_dirs: Vec::new(),
            boot_shadow_audit: None,
            hearth_recovery_state: None,
            persistence_graph_count: 0,
            persistence_graph_truncated: false,
            persistence_graph: Vec::new(),
            persistence_chained_targets_flagged: 0,
        };
    }

    let svc_text = hearth_recovery_service_path.and_then(|p| std::fs::read_to_string(p).ok());
    let main_text = hearth_recovery_main_rs_path.and_then(|p| std::fs::read_to_string(p).ok());

    let pkg_src = if let Some(oracle) = &s2.dpkg_oracle {
        Some(PkgSource::Oracle(oracle))
    } else if !s2.v_pkg.is_empty() {
        Some(PkgSource::Map(&s2.v_pkg))
    } else {
        None
    };

    // Run in-memory persistence scanner (zero temp files, zero mounts!)
    let mut pers_queue = PrioritizedFindingQueue::default();
    let pers_rep = scan_persistence_memory_with_options(
        &s2.mem_files,
        &s2.mem_symlinks,
        Some(&s2.mem_modes),
        pkg_src,
        s2.separate_boot_present,
        svc_text.as_deref(),
        main_text.as_deref(),
        Some(&mut pers_queue),
    );

    for pf in pers_rep.findings {
        let alias_refs: Vec<&str> = pf.aliases.iter().map(String::as_str).collect();
        let cat = format!("persistence:{}", pf.category);
        queue.add(
            &pf.code,
            pf.severity,
            &cat,
            &pf.path,
            pf.summary,
            pf.evidence,
            &alias_refs,
            None,
        );
    }
    for pg in pers_rep.gaps {
        let alias_refs: Vec<&str> = pg.aliases.iter().map(String::as_str).collect();
        queue.add(
            &pg.code,
            SeverityTier::GapIncomplete,
            "coverage_gap",
            &pg.path,
            pg.summary,
            pg.evidence,
            &alias_refs,
            None,
        );
    }

    // SEAM-03 & APT04-B2 Closure: Follow every persistence reference into raw ext4 findings!
    let chained_flagged = emit_persistence_chained_targets(s2, queue);

    let verdict_str = match pers_rep.verdict {
        CvVerdict::Clean => "CLEAN",
        CvVerdict::Suspicious => "SUSPICIOUS",
        CvVerdict::HighRisk => "HIGH_RISK",
        CvVerdict::CriticalCompromise => "CRITICAL_COMPROMISE",
        CvVerdict::IncompleteGap => "INCOMPLETE_GAP",
    };

    Stage4Summary {
        status: "COMPLETED".to_string(),
        verdict: Some(verdict_str.to_string()),
        usrmerge: pers_rep.usrmerge,
        discovered_security_dirs: pers_rep.discovered_security_dirs,
        boot_shadow_audit: Some(pers_rep.boot_shadow_audit),
        hearth_recovery_state: Some(pers_rep.hearth_recovery_state),
        persistence_graph_count: pers_rep.persistence_graph_count,
        persistence_graph_truncated: pers_rep.persistence_graph_truncated,
        persistence_graph: pers_rep.persistence_graph,
        persistence_chained_targets_flagged: chained_flagged,
    }
}

fn emit_persistence_chained_targets(
    s2: &Stage2Artifacts,
    queue: &mut PrioritizedFindingQueue,
) -> usize {
    let mut chained_count = 0usize;

    for (target_path, refs) in &s2.persistence_refs {
        let Some(t_finds_all) = s2.target_findings_by_path.get(target_path) else {
            continue;
        };
        let t_finds: Vec<_> = t_finds_all
            .iter()
            .filter(|tf| {
                matches!(
                    tf.severity,
                    SeverityTier::CriticalCompromise | SeverityTier::HighRisk
                )
            })
            .collect();
        if t_finds.is_empty() {
            continue;
        }

        let t_codes: Vec<String> = t_finds
            .iter()
            .map(|tf| tf.code.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let t_signals: Vec<String> = t_finds
            .iter()
            .flat_map(|tf| tf.signals.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let t_sha = t_finds.iter().find_map(|tf| tf.sha256.clone());

        for r in refs {
            let mut aliases: Vec<&str> = vec!["PERSISTENCE_CHAINED_MALICIOUS_TARGET"];
            match r.vector.as_str() {
                "systemd" => aliases.push("PERSISTENCE_SYSTEMD_MALICIOUS_EXEC"),
                "apt_hook" => aliases.push("PERSISTENCE_APT_CHAINED_PAYLOAD"),
                "ssh" => aliases.push("PERSISTENCE_SSH_CHAINED_TARGET"),
                _ => {}
            }
            chained_count += 1;

            let mut ev = Map::new();
            ev.insert("source_path".to_string(), Value::String(r.source_path.clone()));
            ev.insert("vector".to_string(), Value::String(r.vector.clone()));
            ev.insert("directive".to_string(), Value::String(r.directive.clone()));
            ev.insert("target_path".to_string(), Value::String(target_path.clone()));
            if let Some(sha) = &t_sha {
                ev.insert("target_sha256".to_string(), Value::String(sha.clone()));
            }
            ev.insert("target_finding_codes".to_string(), json!(t_codes));
            ev.insert("target_signals".to_string(), json!(t_signals));

            let dkey = format!("persist_chain:{}:{target_path}", r.source_path);
            queue.add(
                "PERSISTENCE_CHAINED_MALICIOUS_TARGET",
                SeverityTier::CriticalCompromise,
                "persistence:chained_target",
                &r.source_path,
                format!(
                    "Persistence {} config {} ({}) chains to malicious raw-ext4 target {} ({})",
                    r.vector,
                    r.source_path,
                    r.directive,
                    target_path,
                    t_codes.join(", ")
                ),
                ev,
                &aliases,
                Some(&dkey),
            );
        }
    }

    chained_count
}

fn finding_matches(f: &Finding, prefixes: &[&str], exact: &[&str]) -> bool {
    let mut all_codes = Vec::with_capacity(1 + f.aliases.len());
    all_codes.push(f.code.as_str());
    for a in &f.aliases {
        all_codes.push(a.as_str());
    }
    all_codes.iter().any(|c| {
        exact.contains(c) || prefixes.iter().any(|p| c.starts_with(p))
    })
}

/// Execute Stage 4B: Cross-Stage Kill-Chain Correlator across Stages 0..4.
///
/// Correlates all 7 canonical kill chains:
///   1. `KILLCHAIN_BOOT_TO_INITRAMFS`
///   2. `KILLCHAIN_ROOTKIT_CLOAK_COMBO`
///   3. `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`
///   4. `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN`
///   5. `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`
///   6. `KILLCHAIN_INITRAMFS_ROOTFS_DRIFT`
///   7. `KILLCHAIN_PERSISTENCE_TO_IMPLANT`
pub fn correlate_kill_chains(queue: &mut PrioritizedFindingQueue) -> Vec<KillChainRecord> {
    let all_f = queue.all_findings(false);
    let all_g = queue.all_gaps();

    let boot_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            f.category == "tpm_boot"
                || f.category == "boot_chain"
                || finding_matches(
                    f,
                    &["TPM_", "BOOT_", "GRUB_", "SDBOOT_", "EFI_", "PE_"],
                    &[
                        "CV_FIRMWARE_BOOT_DRIFT",
                        "BOOT_DECOY_SHADOWING",
                        "PCRSIG_CORRUPT_OR_INVALID",
                    ],
                )
        })
        .collect();

    let initramfs_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(f, &["INITRAMFS_", "INITRD_"], &["BOOT_DECOY_SHADOWING"])
                || (f.category.starts_with("kernel_forensics:")
                    && f.path.to_ascii_lowercase().contains("/initr"))
        })
        .collect();

    let crossview_cloak_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &["CV_CLOAKED_", "CROSSVIEW_"],
                &[
                    "CV_CLOAKED_FILE",
                    "CV_CLOAKED_CONTENT",
                    "CV_CLOAKED_SIZE",
                    "CV_CLOAKED_XATTR",
                    "CV_CONTENT_MISMATCH",
                    "CV_PHANTOM_LIVE_ENTRY",
                    "CV_XATTR_ESCALATION",
                    "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                    "CV_SNAPSHOT_TIMESTAMP_STALE",
                    "CV_SNAPSHOT_SIG_INVALID",
                ],
            )
        })
        .collect();

    let rootkit_or_hook_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[
                    "LKM_",
                    "BPF_",
                    "EBPF_",
                    "PERSISTENCE_BPF_",
                    "PERSISTENCE_LKM_",
                    "PERSISTENCE_PAM_",
                    "PERSISTENCE_NSS_",
                ],
                &[
                    "PERSISTENCE_LD_SO_PRELOAD",
                    "PERSIST_LD_SO_PRELOAD",
                    "HEARTHPROBE_DIRECT_SYSCALL_IMPLANT",
                    "ELF_RTLD_NEXT_HOOK_PATTERN",
                    "RAW_CARVED_EBPF_IMPLANT",
                    "RAW_CARVED_LKM_IMPLANT",
                ],
            ) || (f.category == "hearthprobe"
                && matches!(
                    f.severity,
                    SeverityTier::CriticalCompromise | SeverityTier::HighRisk
                ))
        })
        .collect();

    let raw_hidden_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[],
                &[
                    "EXT4_ORPHAN_INODE_ACTIVE",
                    "EXT4_UNREACHABLE_ALLOCATED_INODE",
                    "EXT4_DIRENT_SLACK_HIDDEN",
                    "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY",
                    "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                    "EXT4_XATTR_LARGE_PAYLOAD",
                    "EXT4_FILE_TAIL_SLACK",
                    "FS_FILE_TAIL_SLACK_NONZERO",
                    "BOOT_POST_GPT_GAP_NONZERO",
                    "BOOT_INTER_PARTITION_GAP_NONZERO",
                ],
            )
        })
        .collect();

    let carved_exec_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(f, &["RAW_CARVED_"], &["CV_ORPHAN_INODE_EXEC"])
                && matches!(
                    f.severity,
                    SeverityTier::CriticalCompromise | SeverityTier::HighRisk
                )
        })
        .collect();

    let supply_chain_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[
                    "DPKG_",
                    "PERSISTENCE_PKG_INTEGRITY",
                    "PERSISTENCE_PYTHON_",
                    "PERSISTENCE_APT_",
                    "PERSIST_APT_",
                ],
                &[
                    "PKG_BINARY_HASH_MISMATCH",
                    "HEARTHPROBE_TAMPERED_PKG",
                    "TAMPERED_PKG",
                    "CRITICAL_CONFFILE_MODIFIED",
                    "ELF_FDO_NOTE_VERSION_MISMATCH",
                    "HEARTHPROBE_GHOST_SYS_BIN",
                    "GHOST_SYS_BIN",
                    "HEARTHPROBE_OBFUSCATED_PAYLOAD",
                    "POLYGLOT_PNG_ZIP_OVERLAY",
                ],
            )
        })
        .collect();

    let persistence_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            f.category.starts_with("persistence")
                || finding_matches(f, &["PERSISTENCE_", "PERSIST_"], &[])
        })
        .collect();

    let anti_forensic_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[
                    "EXT4_MACB_",
                    "EXT4_TIMESTOMP_",
                    "EXT4_INODE_ORDER_",
                    "FAT_TIMESTAMP_",
                    "OFFLINE_SYMLINK_",
                ],
                &[
                    "FILENAME_BIDI_OVERRIDE_DETECTED",
                    "EXT4_DIRENT_SLACK_HIDDEN",
                    "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY",
                    "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                    "CV_SNAPSHOT_TIMESTAMP_STALE",
                    "TPM_RTC_ROLLBACK_DETECTED",
                ],
            )
        })
        .collect();

    let anti_forensic_gaps: Vec<&Finding> = all_g
        .iter()
        .filter(|g| {
            matches!(
                g.code.as_str(),
                "RESILIENCE_DECOMPRESSION_BOMB"
                    | "RESILIENCE_EXT4_DIR_CYCLE"
                    | "RESILIENCE_FAT_CLUSTER_CYCLE"
                    | "RESILIENCE_ELF_MALFORMED_HEADER"
            )
        })
        .collect();

    let initrd_drift_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[],
                &[
                    "INITRAMFS_MODULE_ROOTFS_DIVERGENCE",
                    "INITRAMFS_ROOTFS_KMOD_DIVERGENCE",
                    "INITRAMFS_ROGUE_MODULE",
                ],
            )
        })
        .collect();

    let chained_persist_findings: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            finding_matches(
                f,
                &[],
                &[
                    "PERSISTENCE_CHAINED_MALICIOUS_TARGET",
                    "PERSISTENCE_SYSTEMD_MALICIOUS_EXEC",
                    "PERSISTENCE_APT_CHAINED_PAYLOAD",
                    "PERSISTENCE_SSH_CHAINED_TARGET",
                ],
            )
        })
        .collect();

    let mut kill_chains: Vec<KillChainRecord> = Vec::new();
    let mut to_enqueue: Vec<(KillChainRecord, SeverityTier, usize)> = Vec::new();

    let mut add_kc = |code: &str,
                      sev: SeverityTier,
                      summary: String,
                      stages: Vec<&str>,
                      contrib: &[&Finding]| {
        let contrib_codes: Vec<String> = contrib
            .iter()
            .map(|f| f.code.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let contrib_paths: Vec<String> = contrib
            .iter()
            .map(|f| f.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(12)
            .collect();
        let rec = KillChainRecord {
            code: code.to_string(),
            severity: sev.as_str().to_string(),
            contributing_stages: stages.into_iter().map(str::to_string).collect(),
            contributing_codes: contrib_codes,
            evidence_paths: contrib_paths,
            summary,
        };
        kill_chains.push(rec.clone());
        to_enqueue.push((rec, sev, contrib.len()));
    };

    // 1. KILLCHAIN_BOOT_TO_INITRAMFS
    let pure_initramfs: Vec<&Finding> = initramfs_findings
        .iter()
        .copied()
        .filter(|f| f.code != "BOOT_DECOY_SHADOWING")
        .collect();
    if !boot_findings.is_empty() && !pure_initramfs.is_empty() {
        let mut contrib = boot_findings.clone();
        contrib.extend(pure_initramfs);
        add_kc(
            "KILLCHAIN_BOOT_TO_INITRAMFS",
            SeverityTier::CriticalCompromise,
            "Correlated Boot-to-Initramfs compromise: boot-chain/TPM anomaly paired with initramfs tampering or kernel-stage injection".to_string(),
            vec!["Stage0/Stage1_Boot", "Stage2_Initramfs_PillarC"],
            &contrib,
        );
    }

    // 2. KILLCHAIN_ROOTKIT_CLOAK_COMBO
    if !crossview_cloak_findings.is_empty() && !rootkit_or_hook_findings.is_empty() {
        let mut contrib = crossview_cloak_findings.clone();
        contrib.extend(rootkit_or_hook_findings.iter().copied());
        add_kc(
            "KILLCHAIN_ROOTKIT_CLOAK_COMBO",
            SeverityTier::CriticalCompromise,
            "Correlated Rootkit + Cloaking attack: live-vs-offline Cross-View deception paired with kernel/eBPF/userspace implant or preload hook".to_string(),
            vec!["Stage2/Stage4_Implant_Hook", "Stage3_CrossView_Cloaking"],
            &contrib,
        );
    }

    // 3. KILLCHAIN_FILELESS_ORPHAN_IMPLANT
    if !raw_hidden_findings.is_empty() && !carved_exec_findings.is_empty() {
        let mut contrib = raw_hidden_findings.clone();
        contrib.extend(carved_exec_findings.iter().copied());
        contrib.extend(persistence_findings.iter().copied().filter(|f| {
            matches!(
                f.severity,
                SeverityTier::CriticalCompromise | SeverityTier::HighRisk
            )
        }));
        add_kc(
            "KILLCHAIN_FILELESS_ORPHAN_IMPLANT",
            SeverityTier::CriticalCompromise,
            "Correlated Fileless/Hidden-Storage Implant: unreferenced raw disk gap/orphan/dir-slack/xattr/tail-slack payload confirmed malicious/executable by HearthProbe/Pillar C".to_string(),
            vec!["Stage1_RawDisk_HiddenStorage", "Stage1_CarvedPayload_HearthProbe_PillarC"],
            &contrib,
        );
    }

    // 4. KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN
    let has_gap_flood = queue.dropped_count(SeverityTier::GapIncomplete) > 0
        || queue.received_count(SeverityTier::GapIncomplete) >= 10;
    let has_high_or_crit = queue.received_count(SeverityTier::CriticalCompromise) > 0
        || queue.received_count(SeverityTier::HighRisk) > 0;
    if (!supply_chain_findings.is_empty()
        && (!persistence_findings.is_empty()
            || !crossview_cloak_findings.is_empty()
            || has_gap_flood))
        || (has_gap_flood && has_high_or_crit)
    {
        let mut contrib: Vec<&Finding> = supply_chain_findings.clone();
        contrib.extend(persistence_findings.iter().copied().take(8));
        contrib.extend(crossview_cloak_findings.iter().copied().take(8));
        if contrib.is_empty() {
            contrib.extend(
                all_f
                    .iter()
                    .filter(|f| {
                        matches!(
                            f.severity,
                            SeverityTier::CriticalCompromise | SeverityTier::HighRisk
                        )
                    })
                    .take(8),
            );
        }
        let mut stages = vec!["Stage2_Tier0_HearthProbe"];
        if !persistence_findings.is_empty() {
            stages.push("Stage4_Persistence");
        }
        if !crossview_cloak_findings.is_empty() {
            stages.push("Stage3_CrossView");
        }
        if has_gap_flood {
            stages.push("Stage5_AlertFlood_Smokescreen");
        }
        add_kc(
            "KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN",
            SeverityTier::CriticalCompromise,
            "Correlated Supply-Chain / Smokescreen compromise: package-provenance tamper or high-severity implant accompanied by persistence, cross-view drift, or alert/gap flooding".to_string(),
            stages,
            &contrib,
        );
    }

    // 5. KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK
    let mut af_all = anti_forensic_findings.clone();
    af_all.extend(anti_forensic_gaps.iter().copied());
    let distinct_af_codes: BTreeSet<&str> = af_all.iter().map(|f| f.code.as_str()).collect();
    let other_crit_high: Vec<&Finding> = all_f
        .iter()
        .filter(|f| {
            matches!(
                f.severity,
                SeverityTier::CriticalCompromise | SeverityTier::HighRisk
            ) && !distinct_af_codes.contains(f.code.as_str())
        })
        .collect();
    if distinct_af_codes.len() >= 2
        || (!distinct_af_codes.is_empty() && !other_crit_high.is_empty())
    {
        let sev = if distinct_af_codes.len() >= 2
            || other_crit_high
                .iter()
                .any(|f| f.severity == SeverityTier::CriticalCompromise)
        {
            SeverityTier::CriticalCompromise
        } else {
            SeverityTier::HighRisk
        };
        let mut contrib = af_all;
        contrib.extend(other_crit_high.into_iter().take(6));
        add_kc(
            "KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK",
            sev,
            format!(
                "Correlated Anti-Forensic / Hostile-Disk evasion: {} distinct evasion technique(s) (timestomping, Bidi spoofing, dir-slack, symlink traps, or parser bombs)",
                distinct_af_codes.len()
            ),
            vec!["Stage1_RawFS_AntiForensic", "Stage2/Stage3/Stage4_Evasion"],
            &contrib,
        );
    }

    // 6. KILLCHAIN_INITRAMFS_ROOTFS_DRIFT (SEAM-02)
    if !initrd_drift_findings.is_empty() {
        let mut contrib = initrd_drift_findings.clone();
        contrib.extend(boot_findings.iter().copied().take(4));
        add_kc(
            "KILLCHAIN_INITRAMFS_ROOTFS_DRIFT",
            SeverityTier::CriticalCompromise,
            "Correlated Initramfs-to-Rootfs Module Consistency Drift: embedded initramfs kernel module diverges from or is absent in raw ext4 /lib/modules/ partition".to_string(),
            vec!["Stage1_Bootloader_Config", "Stage2_Initramfs_PillarC", "Stage2_RawExt4_LibModules"],
            &contrib,
        );
    }

    // 7. KILLCHAIN_PERSISTENCE_TO_IMPLANT (SEAM-03)
    if !chained_persist_findings.is_empty() {
        let linked_targets: BTreeSet<String> = chained_persist_findings
            .iter()
            .filter_map(|f| {
                f.evidence
                    .get("target_path")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        let mut contrib = chained_persist_findings.clone();
        contrib.extend(
            all_f
                .iter()
                .filter(|f| {
                    linked_targets.contains(&f.path)
                        && matches!(
                            f.severity,
                            SeverityTier::CriticalCompromise | SeverityTier::HighRisk
                        )
                })
                .take(8),
        );
        add_kc(
            "KILLCHAIN_PERSISTENCE_TO_IMPLANT",
            SeverityTier::CriticalCompromise,
            "Correlated Persistence-to-Implant Chaining: persistence unit/config invokes an unpackaged or tampered raw-ext4 target proven malicious by HearthProbe/Pillar C".to_string(),
            vec!["Stage4_Persistence_Unit", "Stage2_HearthProbe_PillarC_Target"],
            &contrib,
        );
    }

    for (rec, sev, contrib_count) in to_enqueue {
        let path = rec
            .evidence_paths
            .first()
            .map_or("killchain://correlator", String::as_str);
        let mut ev = Map::new();
        ev.insert(
            "contributing_stages".to_string(),
            json!(rec.contributing_stages),
        );
        ev.insert(
            "contributing_codes".to_string(),
            json!(rec.contributing_codes),
        );
        ev.insert("evidence_paths".to_string(), json!(rec.evidence_paths));
        ev.insert("contributing_count".to_string(), json!(contrib_count));
        let dkey = format!("killchain:{}", rec.code);
        queue.add(
            &rec.code,
            sev,
            "kill_chain",
            path,
            rec.summary,
            ev,
            &[],
            Some(&dkey),
        );
    }

    kill_chains.sort_by(|a, b| a.code.cmp(&b.code));
    kill_chains
}

/// Helper to build default Guardian queue tier capacities matching Python reference.
pub fn default_guardian_queue() -> PrioritizedFindingQueue {
    PrioritizedFindingQueue::new(hearth_crossview::TierCaps {
        critical_compromise: 512,
        high_risk: 512,
        medium_suspicious: 256,
        low_review: 128,
        gap_incomplete: 128,
    })
}

/// Expose sorted indicators snapshot helper for internal callers.
pub fn sorted_indicator_list(queue: &PrioritizedFindingQueue) -> Vec<String> {
    let mut out = BTreeMap::<String, ()>::new();
    for ind in queue.indicators() {
        out.insert(ind.clone(), ());
    }
    out.into_keys().collect()
}

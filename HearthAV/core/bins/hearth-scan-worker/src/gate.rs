// SPDX-License-Identifier: GPL-2.0-only
//! Full-byte cache for the pre-exec path. The scan generation is the
//! lifetime of this confined worker. A write, inode replacement or owner
//! change forces a miss, even on filesystems with coarse timestamps.
#![forbid(unsafe_code)]
use hearth_ipc::gate::Evidence;
use hearth_probe::{DetailedProbeVerdict, ProbeSignal};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, fs::Metadata, io, os::unix::fs::MetadataExt};

const CAPACITY: usize = 1024;

#[derive(PartialEq, Eq)]
struct Key {
    uid: u32,
    dev: u64,
    ino: u64,
    ctime: (i64, i64),
    digest: [u8; 32],
}

#[derive(Default)]
pub(super) struct Cache {
    accepted: VecDeque<Key>,
    candidate: Option<(u64, Key)>,
}

impl Cache {
    pub(super) fn confirm(&mut self, accepted: u64) -> io::Result<()> {
        let candidate = self.candidate.take();
        if accepted == 0 {
            return Ok(());
        }
        let Some((_, key)) = candidate.filter(|(seq, _)| *seq == accepted) else {
            return Err(io::Error::other("stale cache acknowledgement"));
        };
        if self.accepted.len() >= CAPACITY {
            self.accepted.pop_front();
        }
        self.accepted.push_back(key);
        Ok(())
    }

    pub(super) fn evaluate(
        &mut self,
        seq: u64,
        metadata: &Metadata,
        data: &[u8],
        scanner: &mut yara_x::Scanner,
        probe: &hearth_probe::ProbeEngine,
    ) -> io::Result<Evidence> {
        let key = Key {
            uid: metadata.uid(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            digest: Sha256::digest(data).into(),
        };
        if self.accepted.contains(&key) {
            return Ok(Evidence::Cached);
        }
        let finding = grade(data, key.digest, scanner, probe)?;
        if seq != 0 && finding == Evidence::Clear {
            self.candidate = Some((seq, key));
        }
        Ok(finding)
    }
}

fn grade(
    data: &[u8],
    digest: [u8; 32],
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<Evidence> {
    let result = scanner.scan(data).map_err(io::Error::other)?;
    let mut yara = false;
    for hit in result.matching_rules() {
        if hit.identifier() == "test_signature" {
            return Ok(Evidence::TestSignature);
        }
        yara = true;
    }
    Ok(classify(&probe.scan_bytes_detailed("", data), digest, yara))
}

// Whole-file correlations can accumulate a high score in ordinary utilities
// and even manuals. Only reviewed, individual findings can authorize refusal.
// A new Probe rule starts as advisory, even if a separate YARA rule fires.
fn eligible_for_gate_denial(signal: &ProbeSignal) -> bool {
    (8.0..=10.0).contains(&signal.severity)
        && matches!(
            (signal.stage.as_str(), signal.code.as_str()),
            (
                "stage2",
                "ACG_PERSIST_ENV_DROPIN"
                    | "ACG_PERSIST_SSH_PROXYCOMMAND"
                    | "ACG_PERSIST_GNOME_GJS"
                    | "ACG_PERSIST_DESKTOP_AUTOSTART"
                    | "ACG_COVERT_DNS_EXFIL"
                    | "ACG_STEALTH_RANSOMWARE"
                    | "ACG_CTYPES_DIRECT_SYSCALL"
                    | "ACG_LD_PRELOAD_ROOTKIT"
                    | "ACG_AI_AGENT_HIJACK"
                    | "ACG_SUPPLY_CHAIN_PYPROJECT"
            ) | (
                "stage3",
                "elf.raw_syscall_fileless_net"
                    | "elf.raw_syscall_injection"
                    | "elf.raw_syscall_kernel_implant"
                    | "elf.raw_syscall_net_shell"
                    | "elf.dynamic_linker_hijack_and_execstack"
                    | "pyc.cred_egress_bytecode"
            )
        )
}

fn classify(report: &DetailedProbeVerdict, digest: [u8; 32], yara: bool) -> Evidence {
    let verdict = &report.verdict;
    if verdict.incomplete {
        return Evidence::Incomplete;
    }
    if verdict.score >= 8.0 {
        // Probe orders signals by descending severity. Bind reversals to
        // the specific qualifying rule, even if another signal ranked higher.
        if let Some(signal) = report.signals.iter().find(|s| eligible_for_gate_denial(s)) {
            return Evidence::High {
                rule: Sha256::digest(signal.code.as_bytes()).into(),
                content: digest,
                dual: yara && signal.severity >= 8.5,
            };
        }
    }
    if yara || verdict.tier >= 2 {
        return Evidence::Review;
    }
    if verdict.detected {
        return Evidence::Low;
    }
    Evidence::Clear
}

/// Exercise both decision paths after confinement. Do not advertise a
/// scanner whose built-in test control no longer produces a signature.
pub(super) fn self_test(
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<()> {
    for (data, expected) in [
        (&b"#!/bin/sh\nexit 0\n"[..], Evidence::Clear),
        (
            &b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"[..],
            Evidence::TestSignature,
        ),
    ] {
        if grade(data, Sha256::digest(data).into(), scanner, probe)? != expected {
            return Err(io::Error::other("gate startup control failed"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(stage: &str, code: &str, severity: f64) -> ProbeSignal {
        ProbeSignal {
            code: code.into(),
            severity,
            stage: stage.into(),
            mitre: String::new(),
            detail: String::new(),
        }
    }

    #[test]
    fn aggregate_and_unreviewed_signals_stay_advisory() {
        let mut report = DetailedProbeVerdict {
            verdict: hearth_probe::ProbeVerdict {
                detected: true,
                tier: 4,
                score: 9.3,
                top_signal: "ACG_OBFUSCATED_EXEC".into(),
                incomplete: false,
                coverage_gaps: Vec::new(),
            },
            signals: vec![
                signal("stage2", "ACG_FILELESS_MEMFD_EXEC", 9.0),
                signal("stage2", "ACG_OBFUSCATED_EXEC", 8.5),
                signal("stage2", "ACG_PERSIST_LOADER_HIJACK", 8.5),
                signal("stage2", "ACG_STAGED_REMOTE_EXEC", 8.0),
                signal("stage2", "new_unreviewed", 8.0),
                signal("stage1", "ACG_PERSIST_ENV_DROPIN", 8.0),
                signal("stage2", "ACG_PERSIST_ENV_DROPIN", 7.99),
            ],
        };
        for yara in [true, false] {
            assert_eq!(classify(&report, [1; 32], yara), Evidence::Review);
        }
        let code = "ACG_PERSIST_ENV_DROPIN";
        for (severity, yara, dual) in [(8.0, true, false), (8.5, false, false), (8.5, true, true)] {
            report.signals.insert(1, signal("stage2", code, severity));
            assert_eq!(
                classify(&report, [1; 32], yara),
                Evidence::High {
                    rule: Sha256::digest(code.as_bytes()).into(),
                    content: [1; 32],
                    dual,
                }
            );
            report.signals.remove(1);
        }
        report.signals.insert(1, signal("stage2", code, 8.5));
        report.verdict.incomplete = true;
        assert_eq!(classify(&report, [1; 32], true), Evidence::Incomplete);
    }

    fn candidate(seq: u64) -> (u64, Key) {
        (
            seq,
            Key {
                uid: 1000,
                dev: 8,
                ino: seq,
                ctime: (0, 1),
                digest: [1; 32],
            },
        )
    }

    #[test]
    fn stale_cache_acceptance_is_rejected_and_entries_are_bounded() -> io::Result<()> {
        let mut cache = Cache {
            candidate: Some(candidate(2)),
            ..Default::default()
        };
        assert!(cache.confirm(1).is_err());
        assert!(cache.confirm(2).is_err());
        assert!(cache.accepted.is_empty());
        for seq in 1..=CAPACITY as u64 + 1 {
            cache.candidate = Some(candidate(seq));
            cache.confirm(seq)?;
        }
        assert_eq!(cache.accepted.len(), CAPACITY);
        assert!(!cache.accepted.contains(&candidate(1).1));
        assert!(cache.accepted.contains(&candidate(2).1));
        Ok(())
    }
}

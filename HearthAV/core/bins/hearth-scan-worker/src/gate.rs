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

    /// Discard any pending clean-cache candidate (e.g. when the file mutated mid-scan).
    pub(super) fn discard_candidate(&mut self) {
        self.candidate = None;
    }
}

/// Evaluate a standalone byte window without populating or consulting the clean cache.
pub(super) fn grade_slice(
    data: &[u8],
    digest: [u8; 32],
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<Evidence> {
    grade(data, digest, scanner, probe)
}

const YARA_SUBWINDOW: usize = 240 * 1024;

/// Compute bounded `< 256 KiB` sub-window ranges: up to 4 quarter-bucketed
/// marker-targeted hits from a linear chunked pre-scan (64 B overlap so markers
/// never split across chunk edges), plus head/tail/quartile fallbacks.
/// Strictly capped at 5 sub-windows (<= 6 total passes including full-buffer scan).
/// Clean oversized ELFs with zero script/text markers still scan head + tail (<= 2 sub-windows).
fn find_marker_offsets(data: &[u8], limit: usize) -> Vec<usize> {
    const MARKERS: &[&[u8]] = &[
        b"#!/", b"EICAR", b"<?php", b"<script", b"import ",
        b"curl ", b"wget ", b"eval(", b"exec(", b"/bin/sh",
        b"powershell", b"base64",
    ];
    let len = data.len();
    if len == 0 || limit == 0 {
        return Vec::new();
    }
    let quarter = (len / 4).max(1);
    let mut bucket_hit: [Option<usize>; 4] = [None; 4];
    let step = YARA_SUBWINDOW / 2;
    let overlap = 64usize;
    let mut pos = 0usize;
    while pos < len {
        let q = (pos / quarter).min(3);
        if bucket_hit[q].is_none() {
            let end = pos.saturating_add(step).saturating_add(overlap).min(len);
            let chunk = data.get(pos..end).unwrap_or(&[]);
            if MARKERS.iter().any(|m| {
                m.len() <= chunk.len() && chunk.windows(m.len()).any(|w| w.eq_ignore_ascii_case(m))
            }) {
                bucket_hit[q] = Some(pos);
                // Jump to start of next quarter so decoy markers in Q0 never shadow Q1..Q3.
                let next_q = (q + 1).saturating_mul(quarter);
                if next_q <= pos {
                    break;
                }
                pos = next_q;
                continue;
            }
        } else {
            let next_q = (q + 1).saturating_mul(quarter);
            if next_q <= pos {
                break;
            }
            pos = next_q;
            continue;
        }
        let next = pos.saturating_add(step);
        if next <= pos || next >= len {
            break;
        }
        pos = next;
    }
    bucket_hit.into_iter().flatten().take(limit).collect()
}

fn yara_subwindow_ranges(data: &[u8]) -> Vec<std::ops::Range<usize>> {
    let len = data.len();
    if len <= YARA_SUBWINDOW {
        return Vec::new();
    }
    let marker_hits = find_marker_offsets(data, 4);
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::with_capacity(5);
    let push_win = |rs: &mut Vec<std::ops::Range<usize>>, start: usize, cap: usize| {
        if rs.len() >= cap {
            return;
        }
        let s = start.min(len.saturating_sub(YARA_SUBWINDOW));
        let e = s.saturating_add(YARA_SUBWINDOW).min(len);
        let r = s..e;
        if !r.is_empty() && !rs.iter().any(|existing| {
            existing.start.abs_diff(r.start) < YARA_SUBWINDOW / 4
        }) {
            rs.push(r);
        }
    };
    if data.starts_with(b"\x7fELF") && marker_hits.is_empty() {
        push_win(&mut ranges, 0, 2);
        push_win(&mut ranges, len.saturating_sub(YARA_SUBWINDOW), 2);
        return ranges;
    }
    // Prioritize quarter-bucketed marker windows (up to 4), then fill with head / tail / quartiles.
    for off in marker_hits {
        push_win(&mut ranges, off, 5);
    }
    let base_starts = [
        0usize,
        len.saturating_sub(YARA_SUBWINDOW),
        (len / 4).saturating_sub(YARA_SUBWINDOW / 2),
        (len * 3 / 4).saturating_sub(YARA_SUBWINDOW / 2),
        (len / 2).saturating_sub(YARA_SUBWINDOW / 2),
    ];
    for start in base_starts {
        push_win(&mut ranges, start, 5);
    }
    ranges
}

/// Scan `data` with YARA-X using 1 full-buffer pass plus at most 3 bounded
/// `< 256 KiB` sub-windows (head, middle, tail) so `filesize`-bounded script
/// rules still match inside multi-MiB buffers without a rescan storm.
/// Returns `(test_signature, any_other_yara_match)`.
pub(super) fn scan_yara_windowed(
    data: &[u8],
    scanner: &mut yara_x::Scanner,
) -> io::Result<(bool, bool)> {
    let (test_sig, yara, _scans) = scan_yara_windowed_counted(data, scanner)?;
    Ok((test_sig, yara))
}

fn scan_yara_windowed_counted(
    data: &[u8],
    scanner: &mut yara_x::Scanner,
) -> io::Result<(bool, bool, usize)> {
    let mut yara = false;
    let mut scans = 1usize;
    {
        let result = scanner.scan(data).map_err(io::Error::other)?;
        for hit in result.matching_rules() {
            if hit.identifier() == "test_signature" {
                return Ok((true, true, scans));
            }
            yara = true;
        }
    }
    if !yara && data.len() > YARA_SUBWINDOW {
        for r in yara_subwindow_ranges(data) {
            if let Some(sub) = data.get(r) {
                scans = scans.saturating_add(1);
                let result = scanner.scan(sub).map_err(io::Error::other)?;
                for hit in result.matching_rules() {
                    if hit.identifier() == "test_signature" {
                        return Ok((true, true, scans));
                    }
                    yara = true;
                }
            }
        }
    }
    Ok((false, yara, scans))
}

/// Evaluate a multi-MiB oversized file window with both windowed YARA-X and HearthProbe.
pub(super) fn grade_oversized_window(
    data: &[u8],
    digest: [u8; 32],
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<Evidence> {
    let (is_test_sig, yara) = scan_yara_windowed(data, scanner)?;
    if is_test_sig {
        return Ok(Evidence::TestSignature);
    }
    Ok(classify(&probe.scan_bytes_detailed("", data), digest, yara))
}

/// Returns `true` when `gap` is a non-fatal ELF structural warning emitted while
/// `hearth-probe` still completed PT_LOAD, syscall, and section inspection on an
/// already-buffered file. Fatal ELF header failures (`truncated_ehdr`, `invalid_ident`)
/// and archive/budget truncation gaps remain fail-closed `Incomplete`.
fn is_non_fatal_elf_structural_warning(gap: &str) -> bool {
    matches!(
        gap,
        "elf:shnum_capped"
            | "elf:malformed_header:e_shnum_limit"
            | "elf:malformed_header:e_shentsize_invalid"
            | "elf:malformed_header:shdr_oob"
            | "elf:malformed_header:e_shstrndx_oob"
            | "elf:malformed_header:shstrtab_oob"
            | "elf:malformed_header:shstrtab_unterminated"
            | "elf:malformed_header:e_phnum_limit"
            | "elf:malformed_header:e_phentsize_invalid"
            | "elf:malformed_header:phdr_oob"
    )
}

/// Returns `true` when a `verdict.incomplete` flag represents a substantive coverage
/// failure rather than non-fatal ELF structural warnings on a buffered file.
pub(super) fn has_substantive_gap(gaps: &[String]) -> bool {
    gaps.is_empty() || gaps.iter().any(|g| !is_non_fatal_elf_structural_warning(g))
}

fn grade(
    data: &[u8],
    digest: [u8; 32],
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<Evidence> {
    let (is_test_sig, yara) = scan_yara_windowed(data, scanner)?;
    if is_test_sig {
        return Ok(Evidence::TestSignature);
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
                    | "ml.pickle.unsafe_callable_exec"
                    | "ml.pickle.build_setstate_tamper"
                    | "ml.gguf.jinja_ssti"
            )
        )
}

fn classify(report: &DetailedProbeVerdict, digest: [u8; 32], yara: bool) -> Evidence {
    let verdict = &report.verdict;
    // Evaluate confirmed positive detections strictly BEFORE `verdict.incomplete` so
    // attacker-crafted parser limits (e.g., e_shnum > 512) or truncated tails can never
    // downgrade an Evidence::High or Evidence::Review finding to Evidence::Incomplete.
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
    if verdict.incomplete && has_substantive_gap(&verdict.coverage_gaps) {
        return Evidence::Incomplete;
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
        // Confirmed positive detections MUST take strict precedence over `verdict.incomplete`.
        assert_eq!(
            classify(&report, [1; 32], true),
            Evidence::High {
                rule: Sha256::digest(code.as_bytes()).into(),
                content: [1; 32],
                dual: true,
            }
        );
        // Without positive findings (tier < 2 and !yara), a substantive gap stays Incomplete.
        let clean_incomplete = DetailedProbeVerdict {
            verdict: hearth_probe::ProbeVerdict {
                detected: false,
                tier: 0,
                score: 0.0,
                top_signal: String::new(),
                incomplete: true,
                coverage_gaps: vec!["elf:malformed_header:truncated_ehdr".into()],
            },
            signals: Vec::new(),
        };
        assert_eq!(classify(&clean_incomplete, [1; 32], false), Evidence::Incomplete);
        // YARA match still upgrades to Review even when probe is incomplete.
        assert_eq!(classify(&clean_incomplete, [1; 32], true), Evidence::Review);

        // Non-fatal ELF structural warnings on a buffered file must not force Incomplete.
        let non_fatal_elf = DetailedProbeVerdict {
            verdict: hearth_probe::ProbeVerdict {
                detected: false,
                tier: 0,
                score: 0.0,
                top_signal: String::new(),
                incomplete: true,
                coverage_gaps: vec![
                    "elf:shnum_capped".into(),
                    "elf:malformed_header:e_shnum_limit".into(),
                ],
            },
            signals: Vec::new(),
        };
        assert_eq!(classify(&non_fatal_elf, [1; 32], false), Evidence::Clear);
    }

    #[test]
    fn elf_with_e_shnum_600_still_returns_evidence_high() {
        // Stripped x86-64 ELF with e_shnum = 600 (> MAX_SHNUM=512) and raw syscalls
        // memfd_create (319), socket (41), connect (42).
        let code: &[u8] = &[
            0x48, 0xc7, 0xc0, 0x3f, 0x01, 0x00, 0x00, // mov $319, %rax
            0x0f, 0x05, // syscall
            0x48, 0xc7, 0xc0, 0x29, 0x00, 0x00, 0x00, // mov $41, %rax
            0x0f, 0x05, // syscall
            0x48, 0xc7, 0xc0, 0x2a, 0x00, 0x00, 0x00, // mov $42, %rax
            0x0f, 0x05, // syscall
        ];
        let mut elf = Vec::new();
        elf.extend_from_slice(b"\x7fELF");
        elf.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf.extend_from_slice(&(0x400000u64 + 120).to_le_bytes());
        elf.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        elf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf.extend_from_slice(&600u16.to_le_bytes()); // e_shnum = 600 (> 512)
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
        let fsz = (120 + code.len()) as u64;
        elf.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf.extend_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&0x400000u64.to_le_bytes());
        elf.extend_from_slice(&0x400000u64.to_le_bytes());
        elf.extend_from_slice(&fsz.to_le_bytes());
        elf.extend_from_slice(&fsz.to_le_bytes());
        elf.extend_from_slice(&0x1000u64.to_le_bytes());
        elf.extend_from_slice(code);

        let probe = hearth_probe::ProbeEngine::new();
        let report = probe.scan_bytes_detailed("", &elf);
        assert!(
            report
                .verdict
                .coverage_gaps
                .iter()
                .any(|g| g.contains("e_shnum_limit")),
            "expected e_shnum_limit coverage gap, got {:?}",
            report.verdict.coverage_gaps
        );
        let ev = classify(&report, Sha256::digest(&elf).into(), false);
        assert!(
            matches!(ev, Evidence::High { .. }),
            "e_shnum=600 malicious ELF must return Evidence::High, got {:?}",
            ev
        );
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

    #[test]
    fn h13_pyc_cred_egress_bytecode_is_eligible_for_gate_denial() {
        let sig = ProbeSignal {
            stage: "stage3".into(),
            code: "pyc.cred_egress_bytecode".into(),
            severity: 8.5,
            mitre: "T1552.001".into(),
            detail: "synthetic test".into(),
        };
        assert!(eligible_for_gate_denial(&sig));
    }

    #[test]
    fn w2_ml_signals_are_eligible_for_gate_denial() {
        for (code, sev) in [
            ("ml.pickle.unsafe_callable_exec", 9.0),
            ("ml.pickle.build_setstate_tamper", 8.5),
            ("ml.gguf.jinja_ssti", 8.5),
        ] {
            let sig = ProbeSignal {
                stage: "stage3".into(),
                code: code.into(),
                severity: sev,
                mitre: "T1059".into(),
                detail: "synthetic test".into(),
            };
            assert!(eligible_for_gate_denial(&sig), "{code} must be gate-deniable");
        }
    }

    #[test]
    fn w2_yara_windowed_bounds_scans_on_16mib_and_catches_head_mid_tail() -> io::Result<()> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(
                r##"rule small_script_payload {
                    strings: $s = "#!/bin/sh\nTEST_PAYLOAD"
                    condition: filesize < 256KB and $s
                }"##,
            )
            .map_err(io::Error::other)?;
        let rules = compiler.build();
        let mut scanner = yara_x::Scanner::new(&rules);

        let size = 16 * 1024 * 1024;
        // Clean 16 MiB non-ELF buffer: strictly <= 6 scans (1 full + up to 5 sub-windows).
        let clean = vec![b'A'; size];
        let (is_test, matched, scans) = scan_yara_windowed_counted(&clean, &mut scanner)?;
        assert!(!is_test && !matched);
        assert!(scans <= 6, "expected <= 6 scans on 16 MiB buffer, got {scans}");

        // Clean 16 MiB ELF header lacking script/text markers: scans head + tail (<= 3 total scans).
        let mut clean_elf = vec![0u8; size];
        clean_elf[..4].copy_from_slice(b"\x7fELF");
        let (is_test, matched, elf_scans) = scan_yara_windowed_counted(&clean_elf, &mut scanner)?;
        assert!(!is_test && !matched);
        assert!(elf_scans <= 3, "clean ELF must scan at most full + head + tail, got {elf_scans}");

        // Decoy `import ` comments at offset 0 must not shadow a real payload at 6 MiB.
        let mut decoy_buf = vec![b' '; size];
        decoy_buf[0..14].copy_from_slice(b"import os\n    ");
        let six_mib = 6 * 1024 * 1024;
        let payload = b"#!/bin/sh\nTEST_PAYLOAD";
        decoy_buf[six_mib..six_mib + payload.len()].copy_from_slice(payload);
        let (is_test, matched, decoy_scans) = scan_yara_windowed_counted(&decoy_buf, &mut scanner)?;
        assert!(!is_test);
        assert!(matched, "decoy marker at offset 0 must not shadow payload at 6 MiB");
        assert!(decoy_scans <= 6, "expected <= 6 scans with decoy, got {decoy_scans}");

        // Script payloads at head, 25%, 37% (targeted marker scan), 50%, 75%, and tail must match within <= 6 scans.
        for offset in [0usize, size / 4, size * 37 / 100, size / 2, size * 3 / 4, size - payload.len()] {
            let mut buf = vec![b' '; size];
            buf[offset..offset + payload.len()].copy_from_slice(payload);
            let (is_test, matched, hit_scans) = scan_yara_windowed_counted(&buf, &mut scanner)?;
            assert!(!is_test);
            assert!(matched, "expected match for payload at offset {offset}");
            assert!(hit_scans <= 6, "expected <= 6 scans at offset {offset}, got {hit_scans}");
        }
        Ok(())
    }
}

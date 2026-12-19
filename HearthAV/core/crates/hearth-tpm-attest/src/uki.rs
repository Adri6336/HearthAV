// SPDX-License-Identifier: GPL-2.0-only
//! Guardian UKI kernel `.config`, immutable `.cmdline`, PE section, A/B slot,
//! and `hearth-recovery` (`H-01`/`H-02`/`H-03`) hardening auditor.

use crate::types::{
    HearthRecoveryAuditReport, HearthRecoveryFinding, UkiAuditReport, UkiManifestInput,
    UkiViolation,
};
use std::collections::{BTreeMap, BTreeSet};

/// Kernel config symbols that MUST be explicitly disabled (`=n` / `# CONFIG_X is not set`)
/// in the Guardian UKI monolithic kernel.
pub const REQUIRED_KERNEL_DISABLED: [&str; 18] = [
    "CONFIG_EXT4_FS",
    "CONFIG_EXT2_FS",
    "CONFIG_EXT3_FS",
    "CONFIG_VFAT_FS",
    "CONFIG_FAT_FS",
    "CONFIG_BTRFS_FS",
    "CONFIG_XFS_FS",
    "CONFIG_NTFS3_FS",
    "CONFIG_FUSE_FS",
    "CONFIG_MODULES",
    "CONFIG_NET",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_HIBERNATION",
    "CONFIG_SWAP",
    "CONFIG_DEVMEM",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_IO_URING",
];

/// Critical kernel config symbols whose violation escalates immediately to `CRITICAL_COMPROMISE`.
const CRITICAL_DISABLED_SYMBOLS: [&str; 5] = [
    "CONFIG_EXT4_FS",
    "CONFIG_VFAT_FS",
    "CONFIG_MODULES",
    "CONFIG_NET",
    "CONFIG_KEXEC",
];

/// Kernel config symbols that MUST be explicitly enabled (`=y`) in the Guardian UKI kernel.
pub const REQUIRED_KERNEL_ENABLED: [&str; 6] = [
    "CONFIG_TCG_TPM",
    "CONFIG_WATCHDOG",
    "CONFIG_WATCHDOG_NOWAYOUT",
    "CONFIG_SECURITY_LANDLOCK",
    "CONFIG_SECCOMP_FILTER",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
];

/// Hardening tokens that MUST appear in the immutable Guardian UKI `.cmdline`.
pub const REQUIRED_CMDLINE_TOKENS: [&str; 13] = [
    "ro",
    "lockdown=confidentiality",
    "oops=panic",
    "panic=5",
    "rd.lvm=0",
    "rd.md=0",
    "rd.dm=0",
    "rd.luks=0",
    "noresume",
    "noswap",
    "init_on_alloc=1",
    "init_on_free=1",
    "iommu.strict=1",
];

/// Debug/shell/bypass prefixes and exact tokens FORBIDDEN in UKI `.cmdline` and `LoadOptions`.
pub const FORBIDDEN_CMDLINE_PREFIXES: [&str; 19] = [
    "init=",
    "rdinit=",
    "rd.break",
    "rd.break=",
    "rd.shell",
    "break=",
    "emergency",
    "rescue",
    "systemd.unit=emergency.target",
    "systemd.unit=rescue.target",
    "hearth.safemode=1",
    "avfw.safemode=1",
    "lockdown=none",
    "nokaslr",
    "module.sig_enforce=0",
    "apparmor=0",
    "selinux=0",
    "systemd.debug-shell=1",
    "single",
];

/// Required UAPI UKI PE/COFF sections.
pub const REQUIRED_UKI_SECTIONS: [&str; 8] = [
    ".osrel", ".cmdline", ".linux", ".initrd", ".uname", ".sbat", ".pcrpkey", ".pcrsig",
];

/// Canonical hardened immutable Guardian UKI `.cmdline`.
pub const IMMUTABLE_GUARDIAN_CMDLINE: &str = "ro quiet lockdown=confidentiality oops=panic panic=5 rd.lvm=0 rd.md=0 rd.dm=0 rd.luks=0 noresume noswap init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 intel_iommu=on amd_iommu=on iommu.strict=1 mitigations=auto";

/// Return a compliant default Guardian UKI kernel `.config` map.
#[must_use]
pub fn default_hardened_kconfig() -> BTreeMap<String, String> {
    let mut cfg = BTreeMap::new();
    for sym in REQUIRED_KERNEL_DISABLED {
        cfg.insert(sym.to_owned(), "n".to_owned());
    }
    for sym in REQUIRED_KERNEL_ENABLED {
        cfg.insert(sym.to_owned(), "y".to_owned());
    }
    cfg
}

/// Parse a Linux kernel `.config` text (`CONFIG_X=y/n/m` and `# CONFIG_X is not set`).
#[must_use]
pub fn parse_kconfig(config_text: &str) -> BTreeMap<String, String> {
    let mut cfg = BTreeMap::new();
    for raw_line in config_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let trimmed = rest.trim();
            if let Some(sym) = trimmed.strip_suffix("is not set") {
                let sym = sym.trim();
                if sym.starts_with("CONFIG_")
                    && sym
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    cfg.insert(sym.to_owned(), "n".to_owned());
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() {
                cfg.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    cfg
}

/// Inspect a kernel `.cmdline` string and return all forbidden debug/shell/bypass tokens.
#[must_use]
pub fn find_forbidden_cmdline_tokens(cmdline: &str) -> Vec<String> {
    let mut found = Vec::new();
    for tok in cmdline.split_whitespace() {
        for forb in FORBIDDEN_CMDLINE_PREFIXES {
            if tok == forb || (forb.ends_with('=') && tok.starts_with(forb)) {
                found.push(tok.to_owned());
                break;
            }
        }
    }
    found
}

/// Audit a parsed kernel `.config` map against all mandatory Guardian UKI invariants.
#[must_use]
pub fn audit_kconfig_map(kcfg: &BTreeMap<String, String>) -> Vec<UkiViolation> {
    let mut violations = Vec::new();

    for sym in REQUIRED_KERNEL_DISABLED {
        let actual = kcfg.get(sym).map(String::as_str);
        if actual != Some("n") {
            let severity = if CRITICAL_DISABLED_SYMBOLS.contains(&sym) {
                "CRITICAL_COMPROMISE"
            } else {
                "HIGH_RISK"
            };
            violations.push(UkiViolation {
                code: "UKI_KCONFIG_MUST_BE_DISABLED".to_owned(),
                severity: severity.to_owned(),
                symbol: Some(sym.to_owned()),
                expected: Some("n".to_owned()),
                actual: Some(actual.unwrap_or("MISSING").to_owned()),
                token: None,
                missing_sections: Vec::new(),
                detail: None,
            });
        }
    }

    for sym in REQUIRED_KERNEL_ENABLED {
        let actual = kcfg.get(sym).map(String::as_str);
        if actual != Some("y") {
            violations.push(UkiViolation {
                code: "UKI_KCONFIG_MUST_BE_ENABLED".to_owned(),
                severity: "HIGH_RISK".to_owned(),
                symbol: Some(sym.to_owned()),
                expected: Some("y".to_owned()),
                actual: Some(actual.unwrap_or("MISSING").to_owned()),
                token: None,
                missing_sections: Vec::new(),
                detail: None,
            });
        }
    }

    violations
}

/// Audit a complete Guardian UKI build manifest (`.config`, `.cmdline`, PE sections, A/B slots).
#[must_use]
pub fn verify_uki_manifest(manifest: &UkiManifestInput) -> UkiAuditReport {
    let kcfg = if let Some(map) = &manifest.kconfig {
        map.clone()
    } else if let Some(text) = &manifest.kconfig_text {
        parse_kconfig(text)
    } else {
        BTreeMap::new()
    };

    let mut violations = audit_kconfig_map(&kcfg);

    // 2. Immutable .cmdline invariants
    let tokens: BTreeSet<&str> = manifest.cmdline.split_whitespace().collect();
    for req in REQUIRED_CMDLINE_TOKENS {
        if !tokens.contains(req) {
            violations.push(UkiViolation {
                code: "UKI_CMDLINE_MISSING_HARDENING".to_owned(),
                severity: "HIGH_RISK".to_owned(),
                symbol: None,
                expected: Some(req.to_owned()),
                actual: None,
                token: Some(req.to_owned()),
                missing_sections: Vec::new(),
                detail: None,
            });
        }
    }

    for bad_tok in find_forbidden_cmdline_tokens(&manifest.cmdline) {
        violations.push(UkiViolation {
            code: "UKI_CMDLINE_FORBIDDEN_TOKEN".to_owned(),
            severity: "CRITICAL_COMPROMISE".to_owned(),
            symbol: None,
            expected: None,
            actual: None,
            token: Some(bad_tok),
            missing_sections: Vec::new(),
            detail: None,
        });
    }

    // 3. Required UAPI UKI PE/COFF sections
    let present: BTreeSet<&str> = manifest.sections.iter().map(String::as_str).collect();
    let mut missing = Vec::new();
    for sec in REQUIRED_UKI_SECTIONS {
        if !present.contains(sec) {
            missing.push(sec.to_owned());
        }
    }
    missing.sort();
    if !missing.is_empty() {
        violations.push(UkiViolation {
            code: "UKI_MISSING_PE_SECTIONS".to_owned(),
            severity: "HIGH_RISK".to_owned(),
            symbol: None,
            expected: None,
            actual: None,
            token: None,
            missing_sections: missing,
            detail: None,
        });
    }

    // 4. A/B ESP slot layout & monotonic SVN
    if let Some(ab) = &manifest.ab_slots {
        let active_path = ab.active_path.replace('/', "\\");
        let standby_path = ab.standby_path.replace('/', "\\");
        let slot_a = r"\EFI\HearthBoot\hearthboot-a.efi";
        let slot_b = r"\EFI\HearthBoot\hearthboot-b.efi";
        let active_ok = active_path == slot_a || active_path == slot_b;
        let standby_ok = standby_path == slot_a || standby_path == slot_b;
        if !active_ok || !standby_ok || active_path == standby_path {
            violations.push(UkiViolation {
                code: "UKI_INVALID_AB_SLOT_LAYOUT".to_owned(),
                severity: "HIGH_RISK".to_owned(),
                symbol: None,
                expected: Some(format!("{slot_a} / {slot_b}")),
                actual: Some(format!("{active_path} / {standby_path}")),
                token: None,
                missing_sections: Vec::new(),
                detail: Some("A/B slots must point to distinct HearthBoot ESP binaries".to_owned()),
            });
        }
        if ab.uki_svn < ab.nv_min_ver || ab.uki_svn < 1 {
            violations.push(UkiViolation {
                code: "UKI_SVN_ROLLBACK_IN_MANIFEST".to_owned(),
                severity: "CRITICAL_COMPROMISE".to_owned(),
                symbol: None,
                expected: Some(format!(">= {}", ab.nv_min_ver.max(1))),
                actual: Some(ab.uki_svn.to_string()),
                token: None,
                missing_sections: Vec::new(),
                detail: Some("UKI_SVN is lower than NV_MIN_VER".to_owned()),
            });
        }
    } else {
        violations.push(UkiViolation {
            code: "UKI_MISSING_AB_SLOTS".to_owned(),
            severity: "HIGH_RISK".to_owned(),
            symbol: None,
            expected: None,
            actual: None,
            token: None,
            missing_sections: Vec::new(),
            detail: Some("UKI manifest missing ab_slots descriptor".to_owned()),
        });
    }

    UkiAuditReport {
        compliant: violations.is_empty(),
        violation_count: violations.len(),
        violations,
    }
}

/// Audit `hearth-recovery.service` and `hearth-recovery/src/main.rs` for `H-01`, `H-02`, and `H-03`.
#[must_use]
pub fn audit_hearth_recovery_sources(
    service_path_label: Option<&str>,
    main_rs_path_label: Option<&str>,
    service_text: Option<&str>,
    main_rs_text: Option<&str>,
) -> HearthRecoveryAuditReport {
    let mut findings = Vec::new();

    if let Some(svc) = service_text {
        let has_h01 = svc.lines().any(|line| {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                k.trim() == "ConditionPathExists" && v.trim() == "/etc/hearthd/firewall"
            } else {
                false
            }
        });
        if has_h01 {
            findings.push(HearthRecoveryFinding {
                id: "H-01".to_owned(),
                code: "HEARTH_RECOVERY_CONDITION_BYPASS".to_owned(),
                severity: "CRITICAL_COMPROMISE".to_owned(),
                file: service_path_label
                    .unwrap_or("hearth-recovery.service")
                    .to_owned(),
                summary: "ConditionPathExists=/etc/hearthd/firewall causes systemd to skip hearth-recovery.service if /etc/hearthd/firewall is deleted offline, bypassing managed-mode failsafe enforcement.".to_owned(),
                remediation: Some("Remove ConditionPathExists=/etc/hearthd/firewall from [Unit] so hearth-recovery always executes fail-closed.".to_owned()),
            });
        }
    }

    if let Some(rs) = main_rs_text {
        let has_sym_meta = rs.contains("symlink_metadata(\"/etc/hearthd/firewall\")");
        let has_path_read = rs.contains("read_to_string(\"/etc/hearthd/firewall\")");
        let has_nofollow_fd =
            rs.contains("O_NOFOLLOW") && (rs.contains("take(") || rs.contains("Read::take"));
        if has_sym_meta && has_path_read && !has_nofollow_fd {
            findings.push(HearthRecoveryFinding {
                id: "H-02".to_owned(),
                code: "HEARTH_RECOVERY_FIREWALL_TOCTOU".to_owned(),
                severity: "HIGH_RISK".to_owned(),
                file: main_rs_path_label
                    .unwrap_or("hearth-recovery/src/main.rs")
                    .to_owned(),
                summary: "Validates /etc/hearthd/firewall via symlink_metadata() then reopens by path via read_to_string() without O_NOFOLLOW FD pinning, fstat() re-verification, or bounded take(4097) read.".to_owned(),
                remediation: Some("Open /etc/hearthd/firewall once with O_NOFOLLOW | O_CLOEXEC, validate file.metadata() on the open FD, and read via file.take(4097).".to_owned()),
            });
        }

        if rs.contains("read_to_string(\"/proc/cmdline\")") && !rs.contains("PROC_SUPER_MAGIC") {
            findings.push(HearthRecoveryFinding {
                id: "H-03".to_owned(),
                code: "HEARTH_RECOVERY_UNVERIFIED_PROC_CMDLINE".to_owned(),
                severity: "MEDIUM_SUSPICIOUS".to_owned(),
                file: main_rs_path_label
                    .unwrap_or("hearth-recovery/src/main.rs")
                    .to_owned(),
                summary: "Reads /proc/cmdline without verifying PROC_SUPER_MAGIC.".to_owned(),
                remediation: Some("Verify PROC_SUPER_MAGIC via statfs before trusting /proc/cmdline, and enforce immutable UKI .cmdline.".to_owned()),
            });
        }
    }

    let audit_pass = !findings.iter().any(|f| f.id == "H-01" || f.id == "H-02");
    HearthRecoveryAuditReport {
        audit_pass,
        finding_count: findings.len(),
        findings,
    }
}

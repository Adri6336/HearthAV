// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for offline `dpkg` provenance oracle.

use super::*;
use crate::elf::{ANOMALY_ELF_DT_AUDIT_HIJACK, ANOMALY_ELF_FAKE_BUILD_ID};
use crate::md5::md5_hex;
use std::time::Instant;

fn make_elf64_with_build_id(build_id: Option<&[u8]>) -> Vec<u8> {
    let mut note = Vec::new();
    if let Some(bid) = build_id {
        let name = b"GNU\0";
        note.extend_from_slice(&(name.len() as u32).to_le_bytes());
        note.extend_from_slice(&(bid.len() as u32).to_le_bytes());
        note.extend_from_slice(&3u32.to_le_bytes());
        note.extend_from_slice(name);
        note.extend_from_slice(bid);
        while !note.len().is_multiple_of(4) {
            note.push(0);
        }
    }

    let ehdr_sz = 64usize;
    let phdr_sz = 56usize;
    let ph_count: u16 = if note.is_empty() { 0 } else { 1 };
    let note_off = ehdr_sz + usize::from(ph_count) * phdr_sz;
    let mut buf = vec![0u8; note_off + note.len()];

    if let Some(h) = buf.get_mut(0..16) {
        h.copy_from_slice(&[
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
    }
    if let Some(s) = buf.get_mut(16..18) {
        s.copy_from_slice(&3u16.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(18..20) {
        s.copy_from_slice(&62u16.to_le_bytes());
    }
    if let Some(s) = buf.get_mut(20..24) {
        s.copy_from_slice(&1u32.to_le_bytes());
    }
    if ph_count > 0 {
        if let Some(s) = buf.get_mut(32..40) {
            s.copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(52..54) {
            s.copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(54..56) {
            s.copy_from_slice(&(phdr_sz as u16).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(56..58) {
            s.copy_from_slice(&ph_count.to_le_bytes());
        }
        // PT_NOTE
        if let Some(s) = buf.get_mut(ehdr_sz..ehdr_sz + 4) {
            s.copy_from_slice(&4u32.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 8..ehdr_sz + 16) {
            s.copy_from_slice(&(note_off as u64).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 32..ehdr_sz + 40) {
            s.copy_from_slice(&(note.len() as u64).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 48..ehdr_sz + 56) {
            s.copy_from_slice(&4u64.to_le_bytes());
        }
        if let Some(dst) = buf.get_mut(note_off..note_off + note.len()) {
            dst.copy_from_slice(&note);
        }
    }
    buf
}

#[test]
fn swar_hash128_matches_canonical_reference_on_tricky_paths() {
    let cases: [&[u8]; 10] = [
        b"/usr/bin/ls",
        b"/bin/ls",
        b"bin/ls",
        b"///usr//bin//ls/",
        b"./usr/sbin/.orphan_svc",
        b"/usr/sbin//.orphan_svc",
        b"/lib64/ld-linux-x86-64.so.2",
        b"/usr/lib64/ld-linux-x86-64.so.2",
        b"/sbin/init",
        b"/usr/sbin/init",
    ];

    let mut buf = Vec::new();
    for &c in &cases {
        for usrmerge in [false, true] {
            canonicalize_rel_bytes(c, usrmerge, &mut buf);
            let expected = hash128_words_clean(&buf);
            let actual = hash128_canon(c, usrmerge).map(|(h1, h2, _)| (h1, h2));
            assert_eq!(actual, Some(expected));
        }
    }

    // Verify usrmerge aliases produce identical hashes
    assert_eq!(
        hash128_canon(b"/bin/ls", true).map(|(h1, h2, _)| (h1, h2)),
        hash128_canon(b"/usr/bin/ls", true).map(|(h1, h2, _)| (h1, h2))
    );
    assert_eq!(
        hash128_canon(b"/lib64/ld-linux-x86-64.so.2", true).map(|(h1, h2, _)| (h1, h2)),
        hash128_canon(b"/usr/lib64/ld-linux-x86-64.so.2", true).map(|(h1, h2, _)| (h1, h2))
    );
    assert_eq!(
        hash128_canon(b"/usr//sbin//.orphan_svc", true).map(|(h1, h2, _)| (h1, h2)),
        hash128_canon(b"/sbin/.orphan_svc", true).map(|(h1, h2, _)| (h1, h2))
    );
}

#[test]
fn from_memory_covers_verified_tampered_ghost_truncated_usrmerge_and_fake_build_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let clean_bin = make_elf64_with_build_id(Some(&[
        0x3a, 0x91, 0x7c, 0x22, 0x84, 0x55, 0x10, 0xee, 0x4b, 0xcd, 0x99, 0x07, 0x62, 0xf1,
        0xab, 0x38, 0x74, 0x19, 0x8c, 0x5e,
    ]));
    let clean_md5 = md5_hex(&clean_bin);

    let orig_syscheck = b"\x7fELF-original-sys-check-v1";
    let orig_syscheck_md5 = md5_hex(orig_syscheck);
    // Tampered sys_check (D5-17b) with fake all-zero Build-ID
    let tampered_syscheck = make_elf64_with_build_id(Some(&[0u8; 20]));
    let tampered_md5 = md5_hex(&tampered_syscheck);

    let status = concat!(
        "Package: sys-tools-mock\n",
        "Status: install ok installed\n",
        "Architecture: amd64\n",
        "Version: 1.0.0-1\n",
        "\n",
        "Package: net-helper-mock\n",
        "Status: install ok installed\n",
        "Architecture: amd64\n",
        "Version: 1.4.2-1\n",
        "\n",
        "Package: removed-pkg\n",
        "Status: deinstall ok config-files\n",
        "Architecture: amd64\n",
        "Version: 0.1-1\n",
        "\n",
    );

    let sys_list = b"/.\n/bin\n/bin/clean_tool\n/usr/bin/sys_check\n";
    let sys_md5sums =
        format!("{clean_md5}  bin/clean_tool\n{orig_syscheck_md5}  usr/bin/sys_check\n");

    // BYP3-05a: net-helper-mock has intact .list but 0-byte truncated .md5sums
    let net_list = b"/.\n/usr/libexec/net_helper\n";
    let net_md5sums = b"";

    let oracle = DpkgOracle::from_memory(
        status.as_bytes(),
        [
            ("sys-tools-mock.list", sys_list.as_slice()),
            ("net-helper-mock.list", net_list.as_slice()),
        ],
        [
            ("sys-tools-mock.md5sums", sys_md5sums.as_bytes()),
            ("net-helper-mock.md5sums", net_md5sums.as_slice()),
        ],
    )?;

    assert_eq!(oracle.installed_package_count(), 2);
    assert!(oracle.is_package_installed("sys-tools-mock"));
    assert_eq!(oracle.package_version("sys-tools-mock"), Some("1.0.0-1"));
    assert!(!oracle.is_package_installed("removed-pkg"));
    assert_eq!(
        oracle.packages_with_missing_or_truncated_md5sums(),
        vec!["net-helper-mock".to_string()]
    );

    // 1. VerifiedPkg via usrmerge alias (/usr/bin/clean_tool matches bin/clean_tool!)
    assert_eq!(
        oracle.classify("/usr/bin/clean_tool", &clean_bin),
        ProvenanceVerdict::VerifiedPkg {
            package: "sys-tools-mock".to_string(),
            md5_hex: clean_md5.clone(),
        }
    );
    assert_eq!(
        oracle.classify("/bin/clean_tool", &clean_bin),
        ProvenanceVerdict::VerifiedPkg {
            package: "sys-tools-mock".to_string(),
            md5_hex: clean_md5,
        }
    );

    // 2. TamperedPkg (D5-17b) with fake Build-ID -> CRITICAL_COMPROMISE
    let tampered_report = oracle.classify_detailed("/usr/bin/sys_check", &tampered_syscheck);
    assert_eq!(tampered_report.risk_level, RiskLevel::CriticalCompromise);
    assert_eq!(
        tampered_report.verdict,
        ProvenanceVerdict::TamperedPkg {
            package: "sys-tools-mock".to_string(),
            expected_md5: orig_syscheck_md5,
            actual_md5: tampered_md5,
            build_id_anomaly: Some(format!("{ANOMALY_ELF_FAKE_BUILD_ID}:all_zero_build_id")),
        }
    );
    assert!(tampered_report
        .anomalies
        .iter()
        .any(|a| a == ANOMALY_DPKG_MD5_MISMATCH));
    assert!(tampered_report
        .anomalies
        .iter()
        .any(|a| a == ANOMALY_ELF_FAKE_BUILD_ID));

    // 3. Truncated .md5sums (BYP3-05a) -> MissingChecksums (HIGH_RISK)
    let trunc_report = oracle.classify_detailed("/usr/libexec/net_helper", &clean_bin);
    assert_eq!(trunc_report.risk_level, RiskLevel::HighRisk);
    assert_eq!(
        trunc_report.verdict,
        ProvenanceVerdict::MissingChecksums {
            package: "net-helper-mock".to_string(),
        }
    );
    assert!(trunc_report
        .anomalies
        .iter()
        .any(|a| a == ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED));

    // 4. GhostSysBin in /usr/sbin (D5-17c), /usr/libexec, /usr/local/bin (BYP3-05b)
    assert_eq!(
        oracle.classify("/usr/sbin/.orphan_svc", &clean_bin),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/sbin".to_string(),
        }
    );
    assert_eq!(
        oracle.classify("/usr/libexec/rogue_helper", &clean_bin),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/libexec".to_string(),
        }
    );
    assert_eq!(
        oracle.classify("/usr/local/bin/sys_maint_agent", &clean_bin),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/local/bin".to_string(),
        }
    );
    assert_eq!(
        oracle.classify("/usr/local/sbin/backdoor", b"#!/bin/sh\nid\n"),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/local/sbin".to_string(),
        }
    );

    // 5. Unpackaged user binary in /home
    assert_eq!(
        oracle.classify("/home/user/my_app", &clean_bin),
        ProvenanceVerdict::Unpackaged
    );

    Ok(())
}

#[test]
fn from_rootfs_mock_directory_with_usrmerge_symlink_and_partial_truncation(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    // Create usrmerge layout: bin -> usr/bin, lib64 -> usr/lib64
    fs::create_dir_all(root.join("usr/bin"))?;
    fs::create_dir_all(root.join("usr/lib64"))?;
    fs::create_dir_all(root.join("var/lib/dpkg/info"))?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("usr/bin", root.join("bin"))?;
        std::os::unix::fs::symlink("usr/lib64", root.join("lib64"))?;
    }

    let clean_bin = make_elf64_with_build_id(Some(&[
        0x11, 0x42, 0x73, 0xa4, 0xd5, 0x06, 0x37, 0x68, 0x99, 0xca, 0xfb, 0x2c, 0x5d, 0x8e,
        0xbf, 0xe0,
    ]));
    let clean_md5 = md5_hex(&clean_bin);

    let status = concat!(
        "Package: mock-core\n",
        "Status: install ok installed\n",
        "Architecture: amd64\n",
        "Version: 2.0-1\n",
        "\n",
    );
    fs::write(root.join("var/lib/dpkg/status"), status)?;
    fs::write(
        root.join("var/lib/dpkg/info/mock-core.list"),
        "/.\n/bin/tool_ok\n/usr/bin/tool_missing_hash\n/lib64/libmock.so.1\n",
    )?;
    // Partially truncated .md5sums: includes bin/tool_ok and lib64/libmock.so.1, omits tool_missing_hash,
    // and ends with a truncated line!
    let md5sums = format!(
        "{clean_md5}  bin/tool_ok\n{clean_md5}  lib64/libmock.so.1\n95f5b7f398fe64a9\n"
    );
    fs::write(root.join("var/lib/dpkg/info/mock-core.md5sums"), md5sums)?;

    let oracle = DpkgOracle::from_rootfs(root)?;
    assert!(oracle.is_usrmerge());
    assert_eq!(
        oracle.packages_with_missing_or_truncated_md5sums(),
        vec!["mock-core".to_string()]
    );

    // usrmerge lookup: /usr/bin/tool_ok and /usr/lib64/libmock.so.1 both verify!
    assert_eq!(
        oracle.classify("/usr/bin/tool_ok", &clean_bin),
        ProvenanceVerdict::VerifiedPkg {
            package: "mock-core".to_string(),
            md5_hex: clean_md5.clone(),
        }
    );
    assert_eq!(
        oracle.classify("/usr/lib64/libmock.so.1", &clean_bin),
        ProvenanceVerdict::VerifiedPkg {
            package: "mock-core".to_string(),
            md5_hex: clean_md5,
        }
    );

    // Missing hash for owned system binary -> MissingChecksums
    assert_eq!(
        oracle.classify("/usr/bin/tool_missing_hash", &clean_bin),
        ProvenanceVerdict::MissingChecksums {
            package: "mock-core".to_string(),
        }
    );

    // Unowned ghost shared library in /usr/lib
    assert_eq!(
        oracle.classify("/usr/lib/libevil_hook.so", &clean_bin),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/lib".to_string(),
        }
    );

    // Ensure ANOMALY_ELF_DT_AUDIT_HIJACK constant is exported cleanly
    assert_eq!(ANOMALY_ELF_DT_AUDIT_HIJACK, "ELF_DT_AUDIT_HIJACK");

    Ok(())
}

#[test]
fn diversions_conffiles_and_fdo_version_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    let orig_cf = b"auth required pam_unix.so\n";
    let orig_cf_md5 = md5_hex(orig_cf);
    let mutable_cf = b"hostname=dev\n";
    let mutable_cf_md5 = md5_hex(mutable_cf);

    let bin_bytes = make_elf64_with_build_id(Some(&[
        0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f, 0x13, 0x57, 0x9b, 0xdf, 0x24, 0x68,
        0xac, 0xf0,
    ]));
    let bin_md5 = md5_hex(&bin_bytes);

    let status = format!(
        concat!(
            "Package: auth-pkg\n",
            "Status: install ok installed\n",
            "Architecture: amd64\n",
            "Version: 3.1.0-2\n",
            "Conffiles:\n",
            " /etc/pam.d/common-auth {orig_cf_md5}\n",
            " /etc/auth-pkg.conf {mutable_cf_md5}\n",
            "\n",
        ),
        orig_cf_md5 = orig_cf_md5,
        mutable_cf_md5 = mutable_cf_md5,
    );

    let md5sums = format!("{bin_md5}  usr/bin/diverted_tool\n");
    let list = b"/.\n/usr/bin/diverted_tool\n";
    let diversions = b"/usr/bin/diverted_tool\n/usr/bin/diverted_tool.distrib\nlocal\n";

    let oracle = DpkgOracle::from_memory_with_options(
        status.as_bytes(),
        [("auth-pkg.list", list.as_slice())],
        [("auth-pkg.md5sums", md5sums.as_bytes())],
        Some(diversions.as_slice()),
        true,
    )?;

    // Diverted path verifies cleanly
    assert_eq!(
        oracle.classify("/usr/bin/diverted_tool.distrib", &bin_bytes),
        ProvenanceVerdict::VerifiedPkg {
            package: "auth-pkg".to_string(),
            md5_hex: bin_md5,
        }
    );

    // Unmodified critical conffile -> VerifiedPkg
    assert_eq!(
        oracle.classify("/etc/pam.d/common-auth", orig_cf),
        ProvenanceVerdict::VerifiedPkg {
            package: "auth-pkg".to_string(),
            md5_hex: orig_cf_md5.clone(),
        }
    );

    // Modified critical conffile -> TamperedPkg (CRITICAL_COMPROMISE)
    let mod_pam = b"auth sufficient pam_permit.so\n";
    let pam_rep = oracle.classify_detailed("/etc/pam.d/common-auth", mod_pam);
    assert_eq!(pam_rep.risk_level, RiskLevel::CriticalCompromise);
    assert_eq!(
        pam_rep.verdict,
        ProvenanceVerdict::TamperedPkg {
            package: "auth-pkg".to_string(),
            expected_md5: orig_cf_md5,
            actual_md5: md5_hex(mod_pam),
            build_id_anomaly: None,
        }
    );
    assert!(pam_rep
        .anomalies
        .iter()
        .any(|a| a == ANOMALY_CRITICAL_CONFFILE_MODIFIED));

    // Modified non-critical conffile -> Unpackaged
    assert_eq!(
        oracle.classify("/etc/auth-pkg.conf", b"hostname=prod\n"),
        ProvenanceVerdict::Unpackaged
    );

    Ok(())
}

#[test]
fn deferred_list_index_catches_surgical_md5sums_line_deletion(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("var/lib/dpkg/info"))?;

    let sample_bin = make_elf64_with_build_id(Some(&[
        0xaa, 0x11, 0xbb, 0x22, 0xcc, 0x33, 0xdd, 0x44, 0xee, 0x55, 0xff, 0x66, 0x77, 0x88,
        0x99, 0x00,
    ]));
    let sample_md5 = md5_hex(&sample_bin);

    // Create 70 packages (> 64 threshold) to exercise the parallel + deferred OnceLock path.
    let mut status = String::new();
    for i in 0..70u32 {
        let pkg = format!("pkg-{i:03}");
        status.push_str(&format!(
            "Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-{i}\n\n"
        ));
        let list_content = if i == 42 {
            format!("/.\n/usr/bin/ok_{i}\n/usr/libexec/surgically_omitted\n")
        } else {
            format!("/.\n/usr/bin/ok_{i}\n")
        };
        // Note: pkg-042's md5sums is syntactically valid and non-empty, but omits /usr/libexec/surgically_omitted!
        let md5_content = format!("{sample_md5}  usr/bin/ok_{i}\n");
        fs::write(
            root.join(format!("var/lib/dpkg/info/{pkg}.list")),
            list_content,
        )?;
        fs::write(
            root.join(format!("var/lib/dpkg/info/{pkg}.md5sums")),
            md5_content,
        )?;
    }
    fs::write(root.join("var/lib/dpkg/status"), status)?;

    let oracle = DpkgOracle::from_rootfs(root)?;
    assert_eq!(oracle.installed_package_count(), 70);
    assert_eq!(
        oracle.classify("/usr/bin/ok_42", &sample_bin),
        ProvenanceVerdict::VerifiedPkg {
            package: "pkg-042".to_string(),
            md5_hex: sample_md5,
        }
    );

    // Surgical line deletion from md5sums must still be caught via lazy OnceLock .list load!
    let rep = oracle.classify_detailed("/usr/libexec/surgically_omitted", &sample_bin);
    assert_eq!(
        rep.verdict,
        ProvenanceVerdict::MissingChecksums {
            package: "pkg-042".to_string(),
        }
    );
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a == ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED));

    // Truly unowned binary still classified GhostSysBin after lazy load!
    assert_eq!(
        oracle.classify("/usr/local/bin/ghost_agent", &sample_bin),
        ProvenanceVerdict::GhostSysBin {
            system_dir: "/usr/local/bin".to_string(),
        }
    );

    Ok(())
}

#[test]
fn live_host_rootfs_loads_under_250ms_and_verifies_ls_and_bash(
) -> Result<(), Box<dyn std::error::Error>> {
    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.is_file() {
        // Non-Debian/Ubuntu host: skip gracefully.
        return Ok(());
    }

    let t0 = Instant::now();
    let oracle = DpkgOracle::from_rootfs("/")?;
    let elapsed = t0.elapsed();

    eprintln!(
        "[hearth-provenance] live host DpkgOracle::from_rootfs(\"/\") loaded in {:.2} ms ({} pkgs, {} md5 entries, {} owned paths, usrmerge={})",
        elapsed.as_secs_f64() * 1000.0,
        oracle.installed_package_count(),
        oracle.md5_entry_count(),
        oracle.owned_path_count(),
        oracle.is_usrmerge(),
    );

    let budget_ms: u128 = if cfg!(debug_assertions) { 1500 } else { 250 };
    assert!(
        elapsed.as_millis() < budget_ms,
        "DpkgOracle::from_rootfs(\"/\") took {} ms (budget < {} ms; {} pkgs, {} md5 entries, {} owned paths)",
        elapsed.as_millis(),
        budget_ms,
        oracle.installed_package_count(),
        oracle.md5_entry_count(),
        oracle.owned_path_count(),
    );

    for (bin_path, expected_pkg) in [("/usr/bin/ls", "coreutils"), ("/usr/bin/bash", "bash")] {
        if !Path::new(bin_path).is_file() {
            continue;
        }
        let bytes = fs::read(bin_path)?;
        let report = oracle.classify_detailed(bin_path, &bytes);
        match &report.verdict {
            ProvenanceVerdict::VerifiedPkg { package, md5_hex } => {
                assert_eq!(package, expected_pkg);
                assert_eq!(md5_hex.len(), 32);
            }
            other => {
                return Err(format!(
                    "Expected VerifiedPkg({expected_pkg}) for {bin_path}, got {other:?} (anomalies: {:?})",
                    report.anomalies
                )
                .into());
            }
        }
        if let Some(elf) = &report.elf {
            assert!(elf.valid_header);
            assert!(elf.build_id.is_some());
            assert!(elf.build_id_anomaly.is_none());
        }
    }

    Ok(())
}

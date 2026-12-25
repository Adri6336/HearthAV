// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for Stage 0 container and polyglot inspection.

use super::*;

#[test]
fn empty_zip_member_does_not_absorb_the_next_record() {
    let mut state = ScanState::new();
    let mut entry = ZipEntry {
        name: "empty".into(),
        flags: 0,
        method: 0,
        comp_size: 0,
        uncomp_size: 0,
        lfh_offset: 0,
        central_pos: None,
        data_offset: Some(0),
    };
    assert!(decompress_zip_entry(b"next", &entry, 0, &mut state).is_none());
    assert!(state.limits.is_empty());
    entry.comp_size = 4;
    entry.uncomp_size = 4;
    assert!(decompress_zip_entry(b"cut", &entry, 0, &mut state).is_none());
    assert_eq!(state.limits, ["archive:zip_member_oob"]);
    entry.method = 8;
    assert!(decompress_zip_entry(b"\xff\xff\xff\xff", &entry, 0, &mut state).is_none());
    assert!(state.limits.iter().any(|s| s == "archive:decode_failed:zip"));
}

#[test]
fn plain_member_budget_counts_partial_and_omitted_data() {
    let mut state = ScanState::new();
    state.total_extracted = MAX_TOTAL_EXTRACTED - 4;
    inspect_plain_members(
        b"12345!",
        "root",
        "tar",
        0,
        &mut state,
        vec![("hello.txt".into(), 0, 5), ("more.txt".into(), 5, 6)],
    );
    assert_eq!(state.remaining_bytes(), 0);
    assert_eq!(state.extracted_views, [("root!tar:hello.txt".into(), b"1234".to_vec())]);
    assert_eq!(state.limits, ["archive:member_size_capped:4", "budget:max_total_extracted:4194304"]);
}

#[test]
fn duplicate_views_are_charged_once_per_read() {
    let mut state = ScanState::new();
    state.total_extracted = MAX_TOTAL_EXTRACTED - 8;
    assert!(state.add_view("first".into(), b"note"));
    assert!(!state.add_view("second".into(), b"note"));
    assert_eq!(state.remaining_bytes(), 0);
    assert_eq!(state.extracted_views.len(), 1);
    assert!(state.limits.is_empty());
    assert!(!state.add_view("last".into(), b"more"));
    assert_eq!(state.limits, ["budget:max_total_extracted:4194304"]);
}

#[test]
fn revisit_nested_members_only_with_more_depth() -> std::io::Result<()> {
    use std::io::Write;
    let gzip = |data: &[u8]| -> std::io::Result<Vec<u8>> {
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        writer.write_all(data)?;
        writer.finish()
    };
    let inner = gzip(b"note")?;
    let outer = gzip(&inner)?;
    let mut state = ScanState::new();
    for depth in [MAX_RECURSION_DEPTH - 2, 0, 1] {
        inspect_plain_members(
            &outer,
            "root",
            "tar",
            depth,
            &mut state,
            vec![("example.gz".into(), 0, outer.len())],
        );
    }
    assert!(state.extracted_views.iter().any(|(_, data)| data == b"note"));
    assert_eq!(state.extracted_views.len(), 3);
    // Each outer member was read, two visits expanded it. Only the
    // shallower second visit could reach the note in the inner gzip.
    assert_eq!(state.total_extracted, 3 * outer.len() + 2 * inner.len() + 4);
    Ok(())
}

#[test]
fn gzip_checks_the_trailer_at_the_exact_limit() -> std::io::Result<()> {
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"hello")?;
    let mut encoded = gzip.finish()?;
    let decode = |data: &[u8]| safe_decompress_stream_bounded(data, Codec::Gzip, 5);
    assert_eq!(decode(&encoded), (Some(b"hello".to_vec()), None));
    encoded.pop();
    assert_eq!(
        decode(&encoded),
        (Some(b"hello".to_vec()), Some("archive:decode_failed:gzip".into()))
    );
    Ok(())
}

fn make_tar_header(name: &str, typeflag: u8, size: usize) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    let nlen = nb.len().min(100);
    if let (Some(dst), Some(src)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
        dst.copy_from_slice(src);
    }
    if let Some(dst) = hdr.get_mut(100..108) {
        dst.copy_from_slice(b"0000644\0");
    }
    if let Some(dst) = hdr.get_mut(108..116) {
        dst.copy_from_slice(b"0000000\0");
    }
    if let Some(dst) = hdr.get_mut(116..124) {
        dst.copy_from_slice(b"0000000\0");
    }
    let sz_oct = format!("{size:011o}\0");
    if let Some(dst) = hdr.get_mut(124..136) {
        dst.copy_from_slice(sz_oct.as_bytes());
    }
    if let Some(dst) = hdr.get_mut(136..148) {
        dst.copy_from_slice(b"00000000000\0");
    }
    if let Some(dst) = hdr.get_mut(148..156) {
        dst.fill(b' ');
    }
    if let Some(slot) = hdr.get_mut(156) {
        *slot = typeflag;
    }
    if let Some(dst) = hdr.get_mut(257..265) {
        dst.copy_from_slice(b"ustar\x0000");
    }
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    if let Some(dst) = hdr.get_mut(148..156) {
        dst.copy_from_slice(chk.as_bytes());
    }
    hdr
}

fn append_tar_record(out: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
    out.extend_from_slice(&make_tar_header(name, typeflag, payload.len()));
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!(" {key}={val}\n");
    let mut digits = 1usize;
    loop {
        let total = digits + body.len();
        let s = total.to_string();
        if s.len() == digits {
            return format!("{s}{body}").into_bytes();
        }
        digits = s.len();
    }
}

#[test]
fn tar_pax_path_traversal_and_malformed_size_fail_closed() {
    let mut tar = Vec::new();
    let pax = pax_record("path", "../../../etc/cron.d/safe_test_marker");
    append_tar_record(&mut tar, "PaxHeader/m", b'x', &pax);
    append_tar_record(&mut tar, "benign.txt", b'0', b"payload-data");
    tar.resize(tar.len() + 1024, 0);

    let mut state = ScanState::new();
    assert!(inspect_tar_bytes(&tar, "test.tar", 0, &mut state));
    assert!(
        state.signals.iter().any(|(c, _, _)| c == "archive.path_traversal"),
        "expected archive.path_traversal, got {:?}",
        state.signals
    );
    assert!(
        state.limits.iter().any(|l| l == "archive:path_traversal_rejected"),
        "expected path_traversal_rejected limit, got {:?}",
        state.limits
    );

    let mut bad_tar = Vec::new();
    let bad_pax = pax_record("size", "not_a_number");
    append_tar_record(&mut bad_tar, "PaxHeader/bad", b'x', &bad_pax);
    append_tar_record(&mut bad_tar, "a.txt", b'0', b"abc");
    bad_tar.resize(bad_tar.len() + 1024, 0);

    let mut bad_state = ScanState::new();
    assert!(inspect_tar_bytes(&bad_tar, "bad.tar", 0, &mut bad_state));
    assert!(
        bad_state.limits.iter().any(|l| l == "archive:tar_invalid_size"),
        "expected tar_invalid_size limit, got {:?}",
        bad_state.limits
    );
}

#[test]
fn tar_gnu_longname_and_pax_long_cred_bundle_detected() {
    let long_prefix = "a/".repeat(60);
    let mut tar = Vec::new();
    let gnu_name = format!("{long_prefix}.ssh/id_rsa\0");
    append_tar_record(&mut tar, "././@LongLink", b'L', gnu_name.as_bytes());
    append_tar_record(&mut tar, "truncated_0", b'0', b"ssh-key-data");

    let pax_aws = pax_record("path", &format!("{long_prefix}.aws/credentials"));
    append_tar_record(&mut tar, "PaxHeader/1", b'x', &pax_aws);
    append_tar_record(&mut tar, "truncated_1", b'0', b"aws-key-data");

    let pax_kube = pax_record("path", &format!("{long_prefix}.kube/config"));
    append_tar_record(&mut tar, "PaxHeader/2", b'x', &pax_kube);
    append_tar_record(&mut tar, "truncated_2", b'0', b"kube-cfg-data");
    tar.resize(tar.len() + 1024, 0);

    let mut state = ScanState::new();
    assert!(inspect_tar_bytes(&tar, "creds.tar", 0, &mut state));
    assert!(
        state.signals.iter().any(|(c, _, _)| c == "archive.private_stores_v2"),
        "expected private_stores_v2 from GNU L + PAX x paths, got {:?}",
        state.signals
    );
}

// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use serde_json::json;

fn reader() -> Stream {
    Stream {
        enrolled: BTreeSet::from([1000, 1001]),
        ..Default::default()
    }
}

#[test]
fn only_enrolled_structured_signals_without_message_or_process_arguments() {
    let mut s = reader();
    let at = Instant::now();
    let mut notices = Vec::new();
    for (kind, result, actor) in [
        ("1100", "failed", "sudo"),
        ("1105", "success", "sshd-session"),
        ("1105", "success", "pkexec"),
    ] {
        let row = json!({"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"1000",
            "_AUDIT_TYPE":kind, "AUDIT_FIELD_RES":result,"AUDIT_FIELD_COMM":actor});
        let frame = format!("{row}\n");
        for part in frame.as_bytes().chunks(3) {
            s.push(part, at, &mut notices);
        }
    }
    let timer = json!({"_TRANSPORT":"journal","MESSAGE_ID":UNIT_STARTED,"_COMM":"systemd",
        "_SYSTEMD_UNIT":"user@1001.service", "_UID":"1001","_SYSTEMD_USER_UNIT":"init.scope","USER_UNIT":"hidden.timer"});
    s.push(format!("{timer}\n").as_bytes(), at, &mut notices);
    assert_eq!(
        notices,
        [
            (1000, "journal.auth_failed"),
            (1000, "journal.ssh_session"),
            (1000, "journal.privileged_session"),
            (1001, "journal.timer_started")
        ]
    );
    for unwanted in [
        "MESSAGE,",
        "_CMDLINE",
        "AUDIT_FIELD_ACCT",
        "AUDIT_FIELD_EXE",
        "_HOSTNAME",
    ] {
        assert!(!FIELDS.contains(unwanted));
    }
}

#[test]
fn ignore_spoofed_unattributed_and_oversized_records_then_recover() {
    let mut s = reader();
    let start = Instant::now();
    let mut out = Vec::new();
    for row in [
        json!({"_TRANSPORT":"stdout","PRIORITY":"1"}),
        json!({"_TRANSPORT":"kernel","PRIORITY":"4"}),
        json!({"_TRANSPORT":"audit","_UID":"1000","_AUDIT_LOGINUID":"1000","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"failed"}),
        json!({"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"9999","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"failed"}),
        json!({"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"1000","MESSAGE":"sudo privilege granted"}),
        json!({"_TRANSPORT":"journal","MESSAGE_ID":UNIT_STARTED,"_COMM":"systemd","_UID":"1001",
            "_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"init.scope","USER_UNIT":"rogue.timer"}),
    ] {
        s.push(format!("{row}\n").as_bytes(), start, &mut out);
    }
    let kernel = b"{\"_TRANSPORT\":\"kernel\",\"PRIORITY\":\"2\"}\n";
    s.push(&[b' '; 5000], start, &mut out);
    assert!(s.pending.len() <= 4096);
    s.push(kernel, start, &mut out);
    assert!(out.is_empty());
    s.push(kernel, start, &mut out);
    s.push(kernel, start + Duration::from_secs(59), &mut out);
    assert_eq!(
        out,
        [
            (1000, "journal.kernel_critical"),
            (1001, "journal.kernel_critical")
        ]
    );
    s.push(kernel, start + Duration::from_secs(60), &mut out);
    assert_eq!(out.len(), 4);
}

#[test]
fn socket_reader_delivers_final_batch_before_reporting_disconnect() {
    let mut stream = Stream::new(&[1000]).unwrap();
    let mut input = &b"{\"_TRANSPORT\":\"kernel\",\"PRIORITY\":\"1\"}\n"[..];
    assert_eq!(
        stream.poll(&mut input).unwrap(),
        [(1000, "journal.kernel_critical")]
    );
    assert!(stream.poll(&mut input).is_err());
}

#[test]
fn journal_unit_receives_no_daemon_capabilities_or_credentials() {
    let unit = include_str!("../../../../system/hearth-journal@.service");
    let socket = include_str!("../../../../system/hearth-journal.socket");
    for setting in [
        "DynamicUser=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "StandardInput=null",
        "StandardOutput=socket",
        "NoNewPrivileges=yes",
        "SupplementaryGroups=systemd-journal",
        "ProtectHome=yes",
        "InaccessiblePaths=-/etc/hearthd -/var/lib/hearthd -/run/hearthd -/run/credentials",
    ] {
        assert!(unit.lines().any(|s| s == setting), "{setting}");
    }
    assert!(unit.contains(FIELDS));
    assert!(unit.contains(&format!("MESSAGE_ID={UNIT_STARTED}")));
    assert!(!unit.contains("LoadCredential"));
    assert!(!unit.contains("PassEnvironment"));
    for setting in [
        "SocketMode=0660",
        "Accept=yes",
        "SocketUser=root",
        "SocketGroup=hearthd",
        "ConditionPathExists=/etc/hearthd/journal",
    ] {
        assert!(socket.lines().any(|s| s == setting), "{setting}");
    }
}

#[test]
fn escaped_strings_and_unrelated_non_strings_survive_decoding() {
    for field in [
        r#""a\"b""#,
        "[65,66,255]",
        r#"["one","two"]"#,
        "null",
        r#""\u03b1""#,
    ] {
        let input = format!(
            r#"{{"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"\u0031000","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"fail\u0065d","AUDIT_FIELD_COMM":"s\"shd","USER_UNIT":{field},"_COMM":{field}}}"#
        );
        let mut s = reader();
        let mut out = vec![];
        let now = Instant::now();
        for chunk in format!("{input}\n").as_bytes().chunks(3) {
            s.push(chunk, now, &mut out);
        }
        assert_eq!(out, [(1000, "journal.auth_failed")]);
        assert_eq!(s.lost, 0);
    }
    let mut s = reader();
    let mut out = vec![];
    let row = br#"{"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"1001","_AUDIT_TYPE":"1105","AUDIT_FIELD_RES":"success","AUDIT_FIELD_COMM":"ss\u0068d-session","USER_UNIT":null,"USER_UNIT":"ignored"}
"#;
    s.push(row, Instant::now(), &mut out);
    assert_eq!(out, [(1001, "journal.ssh_session")]);
    assert_eq!(s.lost, 0);
}

#[test]
fn only_explicit_unset_ssh_failures_receive_a_host_notice() {
    let mut s = reader();
    let mut out = vec![];
    let now = Instant::now();
    let failed = json!({"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"4294967295",
        "_AUDIT_TYPE":"1100","AUDIT_FIELD_COMM":"sshd","AUDIT_FIELD_RES":"failed",
        "AUDIT_FIELD_ACCT":"private", "MESSAGE":"hidden"});
    for (name, value) in [
        ("_TRANSPORT", "journal"),
        ("_UID", "1000"),
        ("_AUDIT_LOGINUID", "1002"),
        ("_AUDIT_TYPE", "1105"),
        ("AUDIT_FIELD_COMM", "sudo"),
        ("AUDIT_FIELD_COMM", "ssh"),
        ("AUDIT_FIELD_RES", "success"),
    ] {
        let mut row = failed.clone();
        row[name] = json!(value);
        s.push(format!("{row}\n").as_bytes(), now, &mut out);
    }
    assert!(out.is_empty());
    for (at, actor) in [
        (0, "sshd"),
        (1, "sshd-session"),
        (59, "sshd"),
        (60, "sshd-session"),
    ] {
        let mut row = failed.clone();
        row["AUDIT_FIELD_COMM"] = json!(actor);
        s.push(
            format!("{row}\n").as_bytes(),
            now + Duration::from_secs(at),
            &mut out,
        );
    }
    assert_eq!(out, [(0, SSH_UNATTRIBUTED); 2]);
    assert_eq!(s.last.len(), 1);
    assert!(!format!("{out:?}").contains("private"));
    assert!(!format!("{out:?}").contains("hidden"));
}

#[test]
fn ambiguous_required_metadata_never_maps_to_a_person_or_host() {
    let mut s = reader();
    let mut out = vec![];
    let now = Instant::now();
    let failed = json!({"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"4294967295",
        "_AUDIT_TYPE":"1100","AUDIT_FIELD_COMM":"sshd","AUDIT_FIELD_RES":"failed"});
    for name in [
        "_TRANSPORT",
        "_UID",
        "_AUDIT_LOGINUID",
        "_AUDIT_TYPE",
        "AUDIT_FIELD_COMM",
        "AUDIT_FIELD_RES",
    ] {
        for shape in [
            json!([65, 66, 255]),
            json!(null),
            json!([failed[name], failed[name]]),
            json!(true),
            json!(1000),
        ] {
            let mut row = failed.clone();
            row[name] = shape;
            s.push(format!("{row}\n").as_bytes(), now, &mut out);
        }
    }
    for uid in ["", "+1000", "01000", "-1", "1000 ", "1000\0", "4294967296"] {
        let mut row = failed.clone();
        row["_AUDIT_LOGINUID"] = json!(uid);
        s.push(format!("{row}\n").as_bytes(), now, &mut out);
    }
    let fields = r#""_TRANSPORT":"audit","_UID":"0","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"failed","AUDIT_FIELD_COMM":"sshd""#;
    s.push(format!("{{{fields}}}\n").as_bytes(), now, &mut out);
    s.push(
        format!("{{{fields},\"_AUDIT_LOGINUID\":\"1000\",\"_AUDIT_LOGINUID\":\"4294967295\"}}\n")
            .as_bytes(),
        now,
        &mut out,
    );
    // Benign system-unit starts lacking USER_UNIT / _SYSTEMD_USER_UNIT and
    // non-UTF8 byte-array audit fields must be skipped without incrementing lost.
    let system_unit = json!({
        "_TRANSPORT": "journal",
        "_UID": "0",
        "MESSAGE_ID": UNIT_STARTED,
        "_COMM": "systemd",
        "_SYSTEMD_UNIT": "init.scope"
    });
    s.push(format!("{system_unit}\n").as_bytes(), now, &mut out);
    assert_eq!(s.lost, 0);
    assert!(out.is_empty());
}

#[test]
fn boundary_oversize_truncation_and_row_errors_are_counted_once() {
    let mut s = reader();
    let mut out = vec![];
    let kernel = br#"{"_TRANSPORT":"kernel","PRIORITY":"1"}"#;
    let mut bytes = kernel.to_vec();
    bytes.resize(LINE_LIMIT, b' ');
    bytes.extend_from_slice(b"\nmalformed\n");
    bytes.extend_from_slice(&[b'x'; LINE_LIMIT * 5]);
    bytes.extend_from_slice(b"\npartial");
    let mut input = bytes.as_slice();
    out.extend(s.poll(&mut input).unwrap());
    assert_eq!(s.lost, 2);
    assert!(s.pending.is_empty());
    assert!(s.poll(&mut input).is_err());
    assert_eq!(s.lost, 3);
    assert!(s.poll(&mut input).is_err());
    assert_eq!(s.lost, 3);
    assert!(s.pending.is_empty());
    assert_eq!(
        out,
        [
            (1000, "journal.kernel_critical"),
            (1001, "journal.kernel_critical")
        ]
    );
}

#[test]
fn journal_poll_is_limited_and_recovers_after_a_single_large_record() {
    let mut s = reader();
    let mut bytes = vec![b'x'; 16 * 1024];
    bytes.extend_from_slice(b"\n{\"_TRANSPORT\":\"kernel\",\"PRIORITY\":\"1\"}\n");
    let mut input = bytes.as_slice();
    assert!(s.poll(&mut input).unwrap().is_empty());
    assert_eq!(input.len(), bytes.len() - 16 * 1024);
    assert_eq!(s.lost, 1);
    assert_eq!(s.poll(&mut input).unwrap().len(), 2);
    assert_eq!(s.lost, 1);
}

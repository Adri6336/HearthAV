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

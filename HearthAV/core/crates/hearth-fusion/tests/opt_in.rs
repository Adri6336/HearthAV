// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic end-to-end restart, account isolation and advisory checks.
//! No journal process, host events, credentials or system paths are used.
use hearth_abi::{Class, Kind, SECOND, V2_SIZE};
use hearth_fusion::{
    checkpoint::{public_key, Snapshot, Store},
    journal::replay_metadata,
    Pipeline,
};
use std::{fs, os::unix::fs::PermissionsExt};

const UID: u32 = 1000;
const RULES: &str = include_str!("../examples/rules.json");

fn event(at: u64, kind: Kind, class: Class) -> [u8; V2_SIZE] {
    let mut b = [0; V2_SIZE];
    b[..8].copy_from_slice(&(at * SECOND).to_le_bytes());
    b[8] = 1;
    b[48] = 12;
    b[60] = kind as u8;
    b[64] = class as u8;
    b[68..72].copy_from_slice(&UID.to_le_bytes());
    b[72..79].copy_from_slice(b"fixture");
    if kind == Kind::Connect {
        b[122] = 2;
        b[120..122].copy_from_slice(&443u16.to_le_bytes());
    }
    b
}

#[test]
fn staged_learning_restart_external_rules_and_metadata_are_separate() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let seed = [22; 32];
    let trust = format!("{} 1", public_key(&seed).unwrap());
    {
        let mut p = Pipeline::default();
        p.load_rules(RULES).unwrap();
        let store = Store::open(dir.path(), &seed, &trust).unwrap();
        assert!(!store.restore(&mut p, UID, 1).unwrap());
        p.feed(&event(1, Kind::Fork, Class::Other)).unwrap();
        p.feed(&event(2, Kind::Exit, Class::Other)).unwrap();
        store.save(&p, UID, 3).unwrap();
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        p.feed(&event(86401, Kind::Fork, Class::Other)).unwrap();
        p.feed(&event(86402, Kind::Open, Class::Document)).unwrap();
        let snapshot = Snapshot::capture(&p, UID).unwrap().unwrap();
        let writer = std::thread::spawn(move || store.persist(snapshot, 86403));
        drop(p);
        assert!(!writer.join().unwrap().unwrap());
    }
    let file = dir.path().join("learning-1000.signed");
    let mut bytes = fs::read(&file).unwrap();
    assert!(!bytes.windows(7).any(|s| s == b"fixture"));
    let mut p = Pipeline::default();
    let store = Store::open(dir.path(), &seed, &trust).unwrap();
    p.load_rules(RULES).unwrap();
    assert!(store.restore(&mut p, UID, 86405).unwrap());
    assert!(!store.restore(&mut p, UID + 1, 86405).unwrap());
    assert!(p
        .feed(&event(1, Kind::Connect, Class::Tcp))
        .unwrap()
        .is_empty());
    let mut open = event(2, Kind::Open, Class::Document);
    open[92] = 1;
    let notices = p.feed(&open).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0].external_id.as_deref(),
        Some("zone_document_read")
    );
    assert!(!notices[0].major);
    let mut connect = event(3, Kind::Connect, Class::Tcp);
    connect[92] = 1;
    let notices = p.feed(&connect).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0].external_id.as_deref(),
        Some("document_then_https")
    );
    assert!(!notices[0].major);
    let journal = br#"{"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"1000","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"failed"}
{"_TRANSPORT":"audit","_UID":"0","_AUDIT_LOGINUID":"1001","_AUDIT_TYPE":"1100","AUDIT_FIELD_RES":"failed"}
{"_TRANSPORT":"stdout","PRIORITY":"1"}
"#;
    assert_eq!(
        replay_metadata(&[UID], journal).unwrap(),
        [(UID, "journal.auth_failed")]
    );
    assert!(!store.save(&p, UID, 86407).unwrap());
    assert_eq!(fs::read(&file).unwrap(), bytes);
    bytes[0] ^= 1;
    fs::write(&file, &bytes).unwrap();
    assert!(store.restore(&mut Pipeline::default(), UID, 86409).is_err());
    assert!(store.save(&p, UID, 86409).is_err());
    assert_eq!(fs::read(file).unwrap(), bytes);
}

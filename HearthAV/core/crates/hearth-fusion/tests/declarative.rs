// SPDX-License-Identifier: GPL-2.0-only
use hearth_abi::{Class, Kind, SECOND, V2_SIZE};
use hearth_fusion::Pipeline;
use serde_json::json;

fn event(ts: u64, action: Kind, class: Class) -> [u8; V2_SIZE] {
    let mut b = [0; V2_SIZE];
    b[..8].copy_from_slice(&(ts * SECOND).to_le_bytes());
    b[8] = 1;
    b[48] = 5;
    b[60] = action as u8;
    b[64] = class as u8;
    b[68..72].copy_from_slice(&1000u32.to_le_bytes());
    b[72..76].copy_from_slice(b"demo");
    if action == Kind::Connect {
        b[122] = 2;
        b[120..122].copy_from_slice(&443u16.to_le_bytes());
    }
    b
}

fn eql(query: &str) -> String {
    json!({"eql":[{"id":"review","query":query}]}).to_string()
}

const QUERY: &str = r#"sequence by process.entity_id with maxspan=20s [any where event.action == "write" and target.class == "document"] [any where event.action == "connect" and destination.port == 443]"#;
const SIGMA: &str = r#"{"id":"local_notice","detection":{"condition":"selection","selection":{"event.action":"open","target.class":"document","process.name":"demo","agent.zone":false}}}"#;

#[test]
fn typed_selections_emit_only_advisories_and_respect_cooldown() {
    let mut p = Pipeline::default();
    let config = format!("{{\"sigma\":[{SIGMA}]}}");
    p.load_rules(&config).unwrap();
    assert!(p
        .feed(&event(1, Kind::Open, Class::Other))
        .unwrap()
        .is_empty());
    let result = p.feed(&event(2, Kind::Open, Class::Document)).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].rule, "fusion.sigma");
    assert_eq!(result[0].external_id.as_deref(), Some("local_notice"));
    assert!(!result[0].major);
    assert!(!format!("{result:?}").contains("demo"));
    assert!(p.load_rules(&config).is_err());
    assert!(p
        .feed(&event(3, Kind::Open, Class::Document))
        .unwrap()
        .is_empty());
    assert_eq!(
        p.feed(&event(62, Kind::Open, Class::Document))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn sequence_does_not_join_accounts_new_processes_or_zones() {
    let mut p = Pipeline::default();
    p.load_rules(&eql(QUERY)).unwrap();
    p.feed(&event(1, Kind::Write, Class::Document)).unwrap();
    let connect = event(21, Kind::Connect, Class::Tcp);
    for offset in [68, 8, 48, 92, 120] {
        let mut other = connect;
        other[offset] += 1;
        assert!(p.feed(&other).unwrap().is_empty());
    }
    let cards = p.feed(&connect).unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].rule, "fusion.eql");
    assert!(!cards[0].major);
}

#[test]
fn loss_termination_and_expiry_discard_partial_matches() {
    let mut loss = [0; V2_SIZE];
    loss[..8].copy_from_slice(&(2 * SECOND).to_le_bytes());
    loss[40] = 1;
    loss[60] = Kind::Loss as u8;
    loss[68..72].copy_from_slice(&1000u32.to_le_bytes());
    for (mid, end) in [
        (loss, 3),
        (event(2, Kind::Exit, Class::Other), 3),
        (event(2, Kind::Open, Class::Document), 22),
    ] {
        let mut p = Pipeline::default();
        p.load_rules(&eql(QUERY)).unwrap();
        p.feed(&event(1, Kind::Write, Class::Document)).unwrap();
        p.feed(&mid).unwrap();
        assert!(p
            .feed(&event(end, Kind::Connect, Class::Tcp))
            .unwrap()
            .is_empty());
    }
}

#[test]
fn same_record_cannot_complete_multiple_stages() {
    let mut p = Pipeline::default();
    let step = r#"[any where event.action == "open"]"#;
    p.load_rules(&eql(&format!(
        "sequence by process.entity_id with maxspan=300s {}",
        step.repeat(4)
    )))
    .unwrap();
    for i in 1..=4 {
        let cards = p.feed(&event(i, Kind::Open, Class::Document)).unwrap();
        assert_eq!(cards.len(), usize::from(i == 4));
    }
}

#[test]
fn strict_compiler_rejects_ambiguous_or_partial_installation() {
    let mut p = Pipeline::default();
    p.load_rules(&eql(QUERY)).unwrap();
    let sigma = format!("{{\"sigma\":[{SIGMA}]}}");
    for text in [
        "{}".into(),
        "x".repeat(65537),
        format!("{{\"sigma\":[{SIGMA},{SIGMA}]}}"),
        sigma.replace("\"demo\"", "null"),
        sigma.replace("demo", "d.*"),
        sigma.replace("event.action", "unsupported"),
        sigma.replace("local_notice", "private name"),
        sigma.replace("selection", "1 of selection"),
        eql(&QUERY.replace("20s", "301s")),
        eql(&QUERY.replace("443", "65536")),
        eql(&QUERY.replace("process.entity_id", "user")),
        eql(&QUERY.replace("==", "!=")),
        eql(&QUERY.replace(" and ", " or ")),
        eql(&QUERY.replace("443", "null")),
        eql(&QUERY.replace("destination.port == 443", "event.action == \"open\"")),
        eql(&format!("{QUERY} trailing")),
    ] {
        assert!(p.load_rules(&text).is_err());
    }
    p.feed(&event(1, Kind::Write, Class::Document)).unwrap();
    assert_eq!(
        p.feed(&event(5, Kind::Connect, Class::Tcp)).unwrap().len(),
        1
    );
}

#[test]
fn external_matches_revoke_delayed_learning_even_when_deduplicated() {
    use hearth_fusion::checkpoint::{public_key, Store};
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let seed = [18; 32];
    let trust = format!("{} 1", public_key(&seed).unwrap());
    let store = Store::open(dir.path(), &seed, &trust).unwrap();
    let mut p = Pipeline::default();
    let config = format!("{{\"sigma\":[{SIGMA}]}}");
    p.load_rules(&config).unwrap();
    assert!(!store.restore(&mut p, 1000, 1).unwrap());
    p.feed(&event(1, Kind::Fork, Class::Other)).unwrap();
    assert_eq!(
        p.feed(&event(50, Kind::Open, Class::Document))
            .unwrap()
            .len(),
        1
    );
    for (at, kind, class) in [
        (61, Kind::Fork, Class::Other),
        (62, Kind::Open, Class::Document),
        (90_000, Kind::Fork, Class::Other),
    ] {
        let mut frame = event(at, kind, class);
        frame[48] = if at < 90_000 { 6 } else { 7 };
        let cards = p.feed(&frame).unwrap();
        if at == 62 {
            assert_eq!(cards.len(), 1);
            assert!(cards[0].grouped);
        } else {
            assert!(cards.is_empty());
        }
    }
    store.save(&p, 1000, 90_000).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn distinct_lineages_share_only_the_desktop_notice() {
    for (config, action, class) in [
        (
            format!("{{\"sigma\":[{SIGMA}]}}"),
            Kind::Open,
            Class::Document,
        ),
        (eql(QUERY), Kind::Connect, Class::Tcp),
    ] {
        let mut p = Pipeline::default();
        p.load_rules(&config).unwrap();
        let mut first = None;
        for (ts, uid, pid, grouped) in [
            (10, 1000u32, 5, false),
            (11, 1000, 6, true),
            (12, 1001, 6, false),
            (70, 1000, 6, false),
        ] {
            let make = |kind, class| {
                let mut frame = event(ts, kind, class);
                frame[48] = pid;
                frame[68..72].copy_from_slice(&uid.to_le_bytes());
                frame
            };
            if action == Kind::Connect {
                p.feed(&make(Kind::Write, Class::Document)).unwrap();
            }
            let cards = p.feed(&make(action, class)).unwrap();
            assert_eq!(cards.len(), 1);
            assert_eq!(cards[0].grouped, grouped);
            assert_eq!(cards[0].uid, uid);
            assert!(!cards[0].major);
            if grouped {
                assert_ne!(first, Some(cards[0].lineage));
            }
            first = Some(cards[0].lineage);
            assert!(p.feed(&make(action, class)).unwrap().is_empty());
        }
    }
}

#[test]
fn repeated_pid_churn_cannot_grow_lineage_history_or_desktop_output() {
    let mut p = Pipeline::default();
    let config = format!("{{\"sigma\":[{SIGMA}]}}");
    p.load_rules(&config).unwrap();
    let mut recorded = 0;
    let mut desktop = 0;
    for pid in 1..=20_000u32 {
        let mut frame = event(10, Kind::Open, Class::Document);
        frame[48..52].copy_from_slice(&pid.to_le_bytes());
        for card in p.feed(&frame).unwrap() {
            recorded += 1;
            desktop += usize::from(!card.grouped);
        }
    }
    assert_eq!((recorded, desktop), (8, 1));
    let cards = p.feed(&event(70, Kind::Open, Class::Document)).unwrap();
    assert_eq!(cards.len(), 1);
    assert!(!cards[0].grouped);
}

#[test]
fn eql_sequence_survives_fork_between_stages() {
    let mut p = Pipeline::default();
    p.load_rules(&eql(QUERY)).unwrap();
    assert!(p
        .feed(&event(1, Kind::Write, Class::Document))
        .unwrap()
        .is_empty());
    let mut fork = event(2, Kind::Fork, Class::Other);
    fork[48] = 6; // child pid
    fork[8] = 2; // child start
    fork[52] = 5; // parent pid
    fork[16] = 1; // parent start
    assert!(p.feed(&fork).unwrap().is_empty());
    let mut connect = event(3, Kind::Connect, Class::Tcp);
    connect[48] = 6;
    connect[8] = 2;
    connect[52] = 5;
    connect[16] = 1;
    let cards = p.feed(&connect).unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].rule, "fusion.eql");
    assert_eq!(cards[0].external_id.as_deref(), Some("review"));
}

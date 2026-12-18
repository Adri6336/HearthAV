// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the actual dev3 generators. Compare every emitted tuple, including
//! legitimate overlap, to the reference correlator on the same byte stream.
use hearth_abi::{Class, Event, Kind, Reason, SECOND, V1_SIZE, V2_SIZE};
use hearth_fusion::{Context, Pipeline};
use std::{process::Command, time::Instant};

const FIXTURES: &str = r#"
import runpy,struct,sys
b=runpy.run_path("../../../../benchmarks/core_replay.py")
for group in ("developer","positive","benign_overlap"):
    stream=b["BinaryStream"](1000)
    for cycle in range(b["CYCLES"] if sys.argv[1]=="full" else 128):
        from collections import Counter
        data,expected=[],Counter()
        b["trace"](group,cycle,data,expected)
        for record in data:
            frame=b["encode"](record,True)
            result=list(stream.feed(frame))
            assert len(result)<=1
            rule=b""
            if result:
                a=result[0]
                rule=("sensor."+a["rule"]).encode("ascii")
                assert len(rule)<32
                if group!="benign_overlap":
                    expected[a["rule"],a["pid"],a["start"],a["ts"]]-=1
            sys.stdout.buffer.write(frame+rule.ljust(32,b'\0'))
        assert all(x==0 for x in expected.values())
"#;

#[test]
fn dev3_byte_replay() {
    let checks = Command::new("/usr/bin/python3")
        .args([
            "-IBS",
            "-c",
            FIXTURES,
            if cfg!(debug_assertions) {
                "smoke"
            } else {
                "full"
            },
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        checks.status.success(),
        "{}",
        String::from_utf8_lossy(&checks.stderr)
    );
    let mut p = Pipeline::default();
    let stride = V1_SIZE + 32;
    assert_eq!(checks.stdout.len() % stride, 0);
    let mut seen = 0;
    let mut before = 0;
    let now = Instant::now();
    for record in checks.stdout.chunks_exact(stride) {
        let frame = &record[..V1_SIZE];
        let e = Event::decode(frame).unwrap();
        if e.ts < before {
            p = Pipeline::default()
        }
        before = e.ts;
        let cards = p.feed(frame).unwrap();
        let expected = std::str::from_utf8(&record[V1_SIZE..])
            .unwrap()
            .trim_end_matches('\0');
        assert_eq!(
            cards.len(),
            usize::from(!expected.is_empty()),
            "frame {} {:?}",
            e.ts,
            cards
        );
        if let Some(card) = cards.first() {
            assert_eq!(
                (card.rule, card.pid, card.start, card.ts),
                (expected, e.pid, e.start, e.ts)
            );
            assert!(!card.major);
            seen += 1;
        }
    }
    eprintln!(
        "{} records, {} exact cards incl. benign overlap, {:?}",
        checks.stdout.len() / stride,
        seen,
        now.elapsed()
    );
    assert!(seen > 1000)
}

fn frame(ts: u64, kind: Kind, class: Class) -> [u8; V2_SIZE] {
    let mut b = [0; V2_SIZE];
    b[..8].copy_from_slice(&ts.to_le_bytes());
    b[8] = 2;
    b[32] = 3;
    b[48] = 5;
    b[60] = kind as u8;
    b[64] = class as u8;
    b[68..72].copy_from_slice(&1000u32.to_le_bytes());
    b[72..78].copy_from_slice(b"HIDDEN");
    b
}

#[test]
fn pid_reuse_cross_account_zone_and_reversed_events_do_not_join() {
    let mut p = Pipeline::default();
    let exec = frame(1, Kind::Exec, Class::UserExec);
    let secret = frame(5, Kind::Open, Class::Credential);
    p.feed(&exec).unwrap();
    p.feed(&secret).unwrap();
    assert!(p
        .feed(&frame(2, Kind::Connect, Class::Tcp))
        .unwrap()
        .is_empty());
    let network = frame(7, Kind::Connect, Class::Tcp);
    for i in [8, 48, 68, 92] {
        let mut other = network;
        other[i] += 1;
        assert!(p.feed(&other).unwrap().is_empty());
    }
    let cards = p.feed(&network).unwrap();
    assert_eq!(cards[0].rule, "sensor.credential_egress");
    assert!(!format!("{:?}", cards).contains("HIDDEN"));
    assert!(p.feed(&network).unwrap().is_empty());
}

#[test]
fn generation_scopes_copy_and_exec_hints() {
    for generation in [1, 2] {
        let mut p = Pipeline::default();
        let mut origin = frame(1, Kind::Write, Class::Download);
        origin[48] = 10;
        origin[88] = 1;
        p.feed(&origin).unwrap();
        let mut exec = frame(2, Kind::Exec, Class::Other);
        exec[88] = generation;
        p.feed(&exec).unwrap();
        p.feed(&frame(3, Kind::Open, Class::Credential)).unwrap();
        let a = p.feed(&frame(4, Kind::Connect, Class::Tcp)).unwrap();
        assert_eq!(!a.is_empty(), generation == 1);
    }
}

#[test]
fn hard_rule_bypasses_calibration_without_disclosing_destination() {
    let mut p = Pipeline::default();
    let mut block = frame(1, Kind::Connect, Class::Tcp);
    block[92] = 2;
    block[104..108].copy_from_slice(&[169, 254, 169, 254]);
    block[122] = 2;
    block[124] = Reason::Zone as u8;
    let alert = p.feed(&block).unwrap();
    assert_eq!(alert.len(), 2);
    assert_eq!(alert[0].rule, "agent.denied");
    assert_eq!(alert[1].rule, "fusion.major");
    assert_eq!(alert[1].p, 1.);
    assert!(alert[1].major);
    assert!(!format!("{alert:?}").contains("169.254"));
}

#[test]
fn weak_signals_and_unrelated_tasks_do_not_raise_a_major_alarm() {
    let mut p = Pipeline::default();
    for ts in 1..100 {
        let e = frame(ts, Kind::Write, Class::Persistence);
        assert!(p
            .feed_with_context(
                &e,
                Context {
                    tls_mismatch: true,
                    network_burst: true,
                    ..Context::default()
                }
            )
            .unwrap()
            .is_empty());
    }
    let mut mem = frame(200, Kind::Exec, Class::MemfdExec);
    mem[48] = 7;
    assert_eq!(p.feed(&mem).unwrap().len(), 1);
    let mut change = frame(201, Kind::Write, Class::SensitivePersistence);
    change[48] = 8;
    assert_eq!(p.feed(&change).unwrap().len(), 1);
    let mut signal = frame(202, Kind::VmWritev, Class::Other);
    signal[48] = 7;
    assert_eq!(p.feed(&signal).unwrap().len(), 1);
    change[48] = 7;
    change[..8].copy_from_slice(&(SECOND + 204).to_le_bytes());
    let cards = p.feed(&change).unwrap();
    assert!(cards.iter().any(|c| c.major));
    assert!(cards.iter().all(|c| c.pid == 7));
}

#[test]
fn suspicious_scores_stay_private_and_tenant_scoped() {
    let mut p = Pipeline::default();
    // Synthetic forks separated by more than one minute give the bounded
    // learner enough clean candidates to get through the 24 h hold.
    for i in 1u64..=1800 {
        let ts = i * 61 * SECOND;
        let mut birth = frame(ts, Kind::Fork, Class::Other);
        birth[8..16].copy_from_slice(&ts.to_le_bytes());
        assert!(p.feed(&birth).unwrap().is_empty());
        birth[60] = Kind::Exit as u8;
        assert!(p.feed(&birth).unwrap().is_empty());
    }
    let mut novel = frame(1801 * 61 * SECOND, Kind::Open, Class::Document);
    let c = p.feed(&novel).unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].rule, "fusion.suspicion");
    assert!(c[0].p < 0.01);
    assert!(!c[0].major);
    assert!(c[0]
        .factors
        .iter()
        .all(|(k, v)| !k.is_empty() && v.is_finite()));
    novel[68] += 1;
    assert!(p.feed(&novel).unwrap().is_empty());
}

#[test]
fn tier_zero_survives_unrelated_padding_and_repeated_denials_are_coalesced() {
    let mut p = Pipeline::default();
    for ts in 1..=500 {
        let mut e = frame(ts, Kind::Open, Class::Other);
        e[48] = 42;
        assert!(p.feed(&e).unwrap().is_empty());
    }
    let mut tamper = frame(501, Kind::Ptrace, Class::Other);
    tamper[124] = Reason::SelfDefense as u8;
    let block = p.feed(&tamper).unwrap();
    assert!(block.iter().any(|c| c.major && c.pid == 5));
    assert!(p.feed(&tamper).unwrap().is_empty());
}

// Reuse the dev3 adversarial and negative sequences as well as the benchmark.
// The JSON-only non-DNS local socket case has no v1 binary representation.
const EDGE_CASES: &str = r#"
import runpy,sys,unittest
b=runpy.run_path("../../../../benchmarks/core_replay.py")
import test_correlation as suite
original=suite.replay
def replay(*records):
    result=original(*records)
    if any(record.get("external") is False and record["class"] not in ("dns","local_dns")
           for record in records):
        return result
    stream=b["BinaryStream"](1000)
    for record in records:
        frame=b["encode"](record,True)
        alerts=list(stream.feed(frame))
        rule=("sensor."+alerts[0]["rule"]).encode("ascii") if alerts else b""
        sys.stdout.buffer.write(frame+rule.ljust(32,b'\0'))
    sys.stdout.buffer.write(bytes(120))
    return result
suite.replay=replay
tests=unittest.defaultTestLoader.loadTestsFromTestCase(suite.Correlation)
assert unittest.TextTestRunner(verbosity=0).run(tests).wasSuccessful()
"#;

#[test]
fn dev3_temporal_edge_cases() {
    let checks = Command::new("/usr/bin/python3")
        .args(["-IBS", "-c", EDGE_CASES])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        checks.status.success(),
        "{}",
        String::from_utf8_lossy(&checks.stderr)
    );
    let mut p = Pipeline::default();
    let stride = V1_SIZE + 32;
    let mut groups = 0;
    assert_eq!(checks.stdout.len() % stride, 0);
    for record in checks.stdout.chunks_exact(stride) {
        if record[0..8] == [0; 8] {
            groups += 1;
            p = Pipeline::default();
            continue;
        }
        let frame = &record[..V1_SIZE];
        let expected = std::str::from_utf8(&record[V1_SIZE..])
            .unwrap()
            .trim_end_matches('\0');
        let cards = p.feed(frame).unwrap();
        let actual = cards
            .iter()
            .find(|c| c.rule.starts_with("sensor."))
            .map_or("", |c| c.rule);
        assert_eq!(actual, expected, "case {groups}, frame {frame:?}");
    }
    eprintln!("{groups} additional dev3 sequence comparisons");
    assert!(groups >= 100);
}

#[test]
fn silent_evidence_keeps_parent_and_child_fusion_identical_after_interleaving() {
    for displace in [false, true] {
        let mut p = Pipeline::default();
        let mut exec = frame(1, Kind::Exec, Class::UserExec);
        exec[72..79].copy_from_slice(b"PyThOn3");
        assert!(p.feed(&exec).unwrap().is_empty());
        let context = Context {
            tls_mismatch: true,
            network_burst: true,
            ..Context::default()
        };
        assert!(p
            .feed_with_context(&frame(2, Kind::Open, Class::Credential), context)
            .unwrap()
            .is_empty());
        if displace {
            let mut unrelated = frame(3, Kind::Open, Class::Other);
            unrelated[48] = 9;
            assert!(p.feed(&unrelated).unwrap().is_empty());
        }
        let mut fork = frame(4, Kind::Fork, Class::Other);
        fork[48] = 6;
        fork[52] = 5;
        fork[16] = 2;
        let mut observed = None;
        assert!(p
            .feed_observed(&fork, Context::default(), |event| observed = Some(*event))
            .unwrap()
            .is_empty());
        let observed = observed.unwrap();
        assert_eq!((observed.actor_role, observed.parent_role), (2, 2));
        let mut send = frame(5, Kind::Connect, Class::Tcp);
        send[48] = 6;
        let cards = p.feed(&send).unwrap();
        assert_eq!(cards.len(), 1);
        let card = &cards[0];
        assert_eq!(card.rule, "sensor.credential_egress");
        assert_eq!((card.lineage, card.pid), (1, 6));
        // Egress, script access, TLS mismatch and burst all share one tactic.
        let expected = 2.5_f32 + 0.3 + 0.2 + 0.2;
        assert_eq!(card.score.to_bits(), expected.to_bits());
        assert!(!card.major);
        assert!(p
            .feed(&frame(6, Kind::Connect, Class::Tcp))
            .unwrap()
            .is_empty());
    }
}

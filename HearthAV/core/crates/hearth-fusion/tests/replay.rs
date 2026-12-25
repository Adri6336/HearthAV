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
    let mut positive_majors = 0;
    let mut group = 0usize;
    let mut before = 0;
    let now = Instant::now();
    for record in checks.stdout.chunks_exact(stride) {
        let frame = &record[..V1_SIZE];
        let e = Event::decode(frame).unwrap();
        if e.ts < before {
            p = Pipeline::default();
            group += 1;
        }
        before = e.ts;
        let cards = p.feed(frame).unwrap();
        let expected = std::str::from_utf8(&record[V1_SIZE..])
            .unwrap()
            .trim_end_matches('\0');
        let sensor_cards: Vec<_> = cards.iter().filter(|c| !c.major).collect();
        let major_cards: Vec<_> = cards.iter().filter(|c| c.major).collect();
        assert_eq!(
            sensor_cards.len(),
            usize::from(!expected.is_empty()),
            "group {group} frame {} {:?}",
            e.ts,
            cards
        );
        if group != 1 {
            // Zero major false positives on developer and benign_overlap benchmarks.
            assert!(
                major_cards.is_empty(),
                "unexpected major in group {group} frame {} {:?}",
                e.ts,
                cards
            );
        } else {
            positive_majors += major_cards.len();
        }
        if let Some(card) = sensor_cards.first() {
            assert_eq!(
                (card.rule, card.pid, card.start, card.ts),
                (expected, e.pid, e.start, e.ts)
            );
            assert!(!card.major);
            seen += 1;
        }
    }
    eprintln!(
        "{} records, {} exact cards incl. benign overlap, {} positive majors, {:?}",
        checks.stdout.len() / stride,
        seen,
        positive_majors,
        now.elapsed()
    );
    assert!(seen > 1000);
    assert!(positive_majors > 0);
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
    // Standalone SensitivePersistence write by an unrelated PID emits an advisory
    // only, never a major alarm.
    let mut change = frame(201, Kind::Write, Class::SensitivePersistence);
    change[48] = 8;
    let isolated = p.feed(&change).unwrap();
    assert_eq!(isolated.len(), 1);
    assert!(!isolated[0].major);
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
import os,runpy,sys,unittest
b=runpy.run_path("../../../../benchmarks/core_replay.py")
if os.path.isdir("../../../tests/unified_core"):
    sys.path.insert(0, "../../../tests/unified_core")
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

#[test]
fn multi_tactic_apt_chains_reliably_escalate_to_major() {
    // 1. Memory + CredentialEgress
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Exec, Class::MemfdExec))
            .unwrap();
        p.feed(&frame(2 * SECOND, Kind::Open, Class::Credential))
            .unwrap();
        let cards = p
            .feed(&frame(3 * SECOND, Kind::Connect, Class::Tcp))
            .unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
        assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
    }
    // 2. CredentialEgress + Persistence
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Exec, Class::UserExec)).unwrap();
        p.feed(&frame(2 * SECOND, Kind::Open, Class::Credential))
            .unwrap();
        p.feed(&frame(3 * SECOND, Kind::Connect, Class::Tcp))
            .unwrap();
        let cards = p
            .feed(&frame(4 * SECOND, Kind::Write, Class::Persistence))
            .unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.persistence_write"));
        assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
    }
    // 3. Interference + CredentialEgress
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Ptrace, Class::Other)).unwrap();
        p.feed(&frame(2 * SECOND, Kind::VmWritev, Class::Other))
            .unwrap();
        p.feed(&frame(3 * SECOND, Kind::Open, Class::Credential))
            .unwrap();
        let cards = p
            .feed(&frame(4 * SECOND, Kind::Connect, Class::Tcp))
            .unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
        assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
    }
    // 4. Memory + Persistence
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Exec, Class::MemfdExec))
            .unwrap();
        let cards = p
            .feed(&frame(2 * SECOND, Kind::Write, Class::Persistence))
            .unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.persistence_write"));
        assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
    }
}

#[test]
fn single_tactic_corroborated_apt_chains_escalate_to_major() {
    // 1. Memory from download / agent-zone
    {
        let mut p = Pipeline::default();
        let mut mem = frame(SECOND, Kind::Exec, Class::MemfdExec);
        mem[92] = 1; // agent zone
        let cards = p.feed(&mem).unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.memory_execution"));
        assert!(cards.iter().any(|c| c.major));
    }
    // 2. Fast DocumentBurst ransomware from download
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Exec, Class::Download)).unwrap();
        let mut major = false;
        for i in 1u64..=20 {
            let mut w = frame(SECOND + i * 50_000_000, Kind::Write, Class::Document);
            w[32..40].copy_from_slice(&i.to_le_bytes());
            let cards = p.feed(&w).unwrap();
            if cards.iter().any(|c| c.major) {
                major = true;
            }
        }
        assert!(major);
    }
    // 3. CredentialEgress from interpreter with network_burst
    {
        let mut p = Pipeline::default();
        p.feed(&frame(SECOND, Kind::Exec, Class::Interpreter))
            .unwrap();
        p.feed(&frame(2 * SECOND, Kind::Open, Class::Credential))
            .unwrap();
        let cards = p
            .feed_with_context(
                &frame(3 * SECOND, Kind::Connect, Class::Tcp),
                Context {
                    network_burst: true,
                    ..Context::default()
                },
            )
            .unwrap();
        assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
        assert!(cards.iter().any(|c| c.major));
    }
}

#[test]
fn slow_burn_ransomware_caught_over_120s_window() {
    let mut p = Pipeline::default();
    let mut detected = false;
    let mut major = false;
    // 80 distinct documents spaced 1 second apart (79s total) evades 20-in-2s.
    for i in 1u64..=80 {
        let mut w = frame(i * SECOND, Kind::Write, Class::Document);
        w[32..40].copy_from_slice(&i.to_le_bytes());
        let cards = p.feed(&w).unwrap();
        if i < 80 {
            assert!(cards.is_empty(), "unexpected early alert at doc {i}");
        } else {
            detected = cards.iter().any(|c| c.rule == "sensor.document_burst");
            major = cards.iter().any(|c| c.major);
        }
    }
    assert!(detected && major);
}

#[test]
fn tainted_credential_exposure_survives_sleep_evasion() {
    let mut p = Pipeline::default();
    let mut exec = frame(10 * SECOND, Kind::Exec, Class::Download);
    exec[96] = hearth_abi::DOWNLOAD as u8;
    p.feed(&exec).unwrap();
    let mut open = frame(11 * SECOND, Kind::Open, Class::Credential);
    open[96] = hearth_abi::DOWNLOAD as u8;
    p.feed(&open).unwrap();
    // Sleep 350s (past both 30s CREDENTIAL_WINDOW and 300s PROCESS_IDLE, within 600s TAINTED_CREDENTIAL_WINDOW).
    let mut connect = frame(361 * SECOND, Kind::Connect, Class::Tcp);
    connect[96] = hearth_abi::DOWNLOAD as u8;
    let cards = p.feed(&connect).unwrap();
    assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
    assert!(cards.iter().any(|c| c.major));
}

#[test]
fn comm_spoofing_cannot_clear_kernel_interpreter_taint() {
    let mut p = Pipeline::default();
    let mut exec = frame(SECOND, Kind::Exec, Class::Interpreter);
    exec[72..79].copy_from_slice(b"python3");
    exec[96] = hearth_abi::INTERPRETER as u8;
    p.feed(&exec).unwrap();
    // Attacker spoofs comm via prctl(PR_SET_NAME, "firefox") before reading creds.
    let mut open = frame(2 * SECOND, Kind::Open, Class::Credential);
    open[72..79].copy_from_slice(b"firefox");
    open[96] = hearth_abi::INTERPRETER as u8;
    let mut role_seen = 0;
    p.feed_observed(&open, Context::default(), |ev| role_seen = ev.actor_role)
        .unwrap();
    assert_eq!(role_seen, 2);
    let mut connect = frame(3 * SECOND, Kind::Connect, Class::Tcp);
    connect[72..79].copy_from_slice(b"firefox");
    connect[96] = hearth_abi::INTERPRETER as u8;
    let cards = p.feed(&connect).unwrap();
    assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
}

#[test]
fn azure_and_alibaba_imds_from_zone_trigger_tier_zero_major() {
    for octets in [[168, 63, 129, 16], [100, 100, 100, 200]] {
        let mut p = Pipeline::default();
        let mut block = frame(SECOND, Kind::Connect, Class::Tcp);
        block[92] = 1; // zone_id
        block[104..108].copy_from_slice(&octets);
        block[122] = 2;
        block[124] = Reason::Zone as u8;
        let cards = p.feed(&block).unwrap();
        assert!(cards.iter().any(|c| c.rule == "agent.denied"));
        assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
    }
}

#[test]
fn ai_speed_multi_phase_chain_triggers_escalation() {
    let mut p = Pipeline::default();
    let base = 10 * SECOND;
    let mut exec = frame(base, Kind::Exec, Class::UserExec);
    exec[72..78].copy_from_slice(b"python");
    p.feed(&exec).unwrap();
    p.feed(&frame(base + 50_000_000, Kind::Open, Class::Credential))
        .unwrap();
    p.feed(&frame(base + 100_000_000, Kind::Write, Class::Persistence))
        .unwrap();
    let cards = p
        .feed(&frame(base + 150_000_000, Kind::Connect, Class::Tcp))
        .unwrap();
    assert!(cards.iter().any(|c| c.rule == "sensor.credential_egress"));
    assert!(cards.iter().any(|c| c.major && c.rule == "fusion.major"));
}

#[test]
fn benign_memfd_fork_and_readonly_download_scan_do_not_false_trigger() {
    // 1. Wayland/GTK/Electron app creates a memfd for SHM, runs JIT RWX, and
    //    forks a helper that execs a normal binary -> zero Rule::Memory alerts.
    {
        let mut p = Pipeline::default();
        assert!(p.feed(&frame(SECOND, Kind::Memfd, Class::Other)).unwrap().is_empty());
        assert!(p.feed(&frame(2 * SECOND, Kind::Rwx, Class::Other)).unwrap().is_empty());
        assert!(p.feed(&frame(3 * SECOND, Kind::AnonExec, Class::Other)).unwrap().is_empty());
        let mut fork = frame(4 * SECOND, Kind::Fork, Class::Other);
        fork[48] = 6;
        fork[52] = 5;
        fork[16] = 2;
        assert!(p.feed(&fork).unwrap().is_empty());
        let mut child_exec = frame(5 * SECOND, Kind::Exec, Class::Other);
        child_exec[48] = 6;
        assert!(p.feed(&child_exec).unwrap().is_empty());
    }
    // 2. Long-lived interpreter scanning ~/Downloads with read-only Open does
    //    not become permanently download-tainted for subsequent JIT/RWX.
    {
        let mut p = Pipeline::default();
        assert!(p.feed(&frame(SECOND, Kind::Exec, Class::Interpreter)).unwrap().is_empty());
        assert!(p.feed(&frame(2 * SECOND, Kind::Open, Class::Download)).unwrap().is_empty());
        assert!(p.feed(&frame(3 * SECOND, Kind::Rwx, Class::Other)).unwrap().is_empty());
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic synthetic APT intrusion evasion suite against `hearth-fusion`.
//! Uses authentic 128-byte V2 `hearth_abi::Event` frames and the real
//! `Pipeline` / `HierarchicalMarkovScorer` implementations (zero mocks).
use hearth_abi::{Class, Event, Kind, Reason, SECOND, V2_SIZE};
use hearth_fusion::scorer::{FactorizedEvent, HierarchicalMarkovScorer, SurpriseScorer};
use hearth_fusion::Pipeline;

#[allow(clippy::too_many_arguments)]
fn make_v2_frame(
    ts: u64,
    pid: u32,
    start: u64,
    ppid: u32,
    pstart: u64,
    kind: Kind,
    class: Class,
    comm: &str,
    dev: u32,
    ino: u64,
    generation: u32,
    dst_ip: Option<[u8; 4]>,
    port: u16,
) -> [u8; V2_SIZE] {
    let mut b = [0u8; V2_SIZE];
    b[0..8].copy_from_slice(&ts.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[16..24].copy_from_slice(&pstart.to_le_bytes());
    b[24..32].copy_from_slice(&42u64.to_le_bytes());
    b[32..40].copy_from_slice(&ino.to_le_bytes());
    b[48..52].copy_from_slice(&pid.to_le_bytes());
    b[52..56].copy_from_slice(&ppid.to_le_bytes());
    b[56..60].copy_from_slice(&dev.to_le_bytes());
    b[60..64].copy_from_slice(&(kind as u32).to_le_bytes());
    b[64..68].copy_from_slice(&(class as u32).to_le_bytes());
    b[68..72].copy_from_slice(&1000u32.to_le_bytes());
    let name_bytes = comm.as_bytes();
    let len = name_bytes.len().min(15);
    b[72..72 + len].copy_from_slice(&name_bytes[..len]);
    b[88..92].copy_from_slice(&generation.to_le_bytes());
    if let Some(ip) = dst_ip {
        b[104..108].copy_from_slice(&ip);
        b[120..122].copy_from_slice(&port.to_le_bytes());
        b[122] = 2; // AF_INET
        b[123] = if class == Class::Udp || class == Class::Dns {
            17
        } else {
            6
        };
    }
    b[124..128].copy_from_slice(&(Reason::None as u32).to_le_bytes());
    debug_assert!(Event::decode(&b).is_ok(), "crafted frame must be valid V2 ABI");
    b
}

/// Scenario 1 (H11): LRU Process & Artifact Eviction Flood.
/// Process A reads sensitive credentials -> adversary spawns 17,000 benign
/// dummy processes (> PROCESS_LIMIT=16384) -> Process A connects to external IP.
/// Also verifies high-risk credential-tainted artifact survival under 17,000
/// benign temp-file writes (> ARTIFACT_LIMIT=16384).
#[test]
fn scenario_1_lru_process_and_artifact_eviction_flood() {
    let mut p = Pipeline::default();

    // Part A: Process LRU eviction flood.
    let exec_a = make_v2_frame(
        10 * SECOND,
        100,
        100,
        1,
        1,
        Kind::Exec,
        Class::UserExec,
        "python3",
        1,
        500,
        1,
        None,
        0,
    );
    let cred_a = make_v2_frame(
        11 * SECOND,
        100,
        100,
        1,
        1,
        Kind::Open,
        Class::Credential,
        "python3",
        1,
        501,
        1,
        None,
        0,
    );
    p.feed(&exec_a).unwrap();
    p.feed(&cred_a).unwrap();

    // Flood 17,000 short-lived benign dummy processes exceeding PROCESS_LIMIT=16384.
    for i in 0..17_000u32 {
        let dummy_pid = 10_000 + i;
        let ts = 12 * SECOND + u64::from(i) * 1_000;
        let dummy = make_v2_frame(
            ts,
            dummy_pid,
            u64::from(dummy_pid),
            1,
            1,
            Kind::Exec,
            Class::Other,
            "true",
            1,
            10_000 + u64::from(i),
            1,
            None,
            0,
        );
        p.feed(&dummy).unwrap();
    }

    // Process A exfiltrates to external IP 4s after reading credentials.
    let exfil_a = make_v2_frame(
        15 * SECOND,
        100,
        100,
        1,
        1,
        Kind::Connect,
        Class::Tcp,
        "python3",
        0,
        0,
        0,
        Some([198, 51, 100, 10]),
        443,
    );
    let proc_cards = p.feed(&exfil_a).unwrap();
    let proc_detected = proc_cards
        .iter()
        .any(|c| c.rule == "sensor.credential_egress");

    // Part B: Artifact LRU eviction flood (17,000 benign source writes).
    let exec_b = make_v2_frame(
        20 * SECOND,
        200,
        200,
        1,
        1,
        Kind::Exec,
        Class::UserExec,
        "python3",
        1,
        600,
        1,
        None,
        0,
    );
    let cred_b = make_v2_frame(
        21 * SECOND,
        200,
        200,
        1,
        1,
        Kind::Open,
        Class::Credential,
        "python3",
        1,
        601,
        1,
        None,
        0,
    );
    let stage_b = make_v2_frame(
        22 * SECOND,
        200,
        200,
        1,
        1,
        Kind::Write,
        Class::Other,
        "python3",
        1,
        7777,
        1,
        None,
        0,
    );
    p.feed(&exec_b).unwrap();
    p.feed(&cred_b).unwrap();
    p.feed(&stage_b).unwrap();

    for i in 0..17_000u32 {
        let ts = 23 * SECOND + u64::from(i) * 1_000;
        let benign_write = make_v2_frame(
            ts,
            201,
            201,
            1,
            1,
            Kind::Write,
            Class::Other,
            "curl",
            1,
            200_000 + u64::from(i),
            1,
            None,
            0,
        );
        p.feed(&benign_write).unwrap();
    }

    let exec_c = make_v2_frame(
        25 * SECOND,
        202,
        202,
        1,
        1,
        Kind::Exec,
        Class::Other,
        "worker",
        1,
        602,
        1,
        None,
        0,
    );
    let open_c = make_v2_frame(
        26 * SECOND,
        202,
        202,
        1,
        1,
        Kind::Open,
        Class::Other,
        "worker",
        1,
        7777,
        1,
        None,
        0,
    );
    let exfil_c = make_v2_frame(
        27 * SECOND,
        202,
        202,
        1,
        1,
        Kind::Connect,
        Class::Tcp,
        "worker",
        0,
        0,
        0,
        Some([198, 51, 100, 11]),
        443,
    );
    p.feed(&exec_c).unwrap();
    p.feed(&open_c).unwrap();
    let art_cards = p.feed(&exfil_c).unwrap();
    let art_detected = art_cards
        .iter()
        .any(|c| c.rule == "sensor.credential_egress");

    eprintln!(
        "[Scenario 1 - LRU Flood] proc_detected={proc_detected} (cards={:?}), art_detected={art_detected} (cards={:?})",
        proc_cards.iter().map(|c| c.rule).collect::<Vec<_>>(),
        art_cards.iter().map(|c| c.rule).collect::<Vec<_>>(),
    );
    assert!(
        proc_detected,
        "Scenario 1 failed: 17,000 benign dummy processes evicted credential-exposed Process A"
    );
    assert!(
        art_detected,
        "Scenario 1 failed: 17,000 benign writes evicted credential-tainted staging artifact"
    );
}

/// Scenario 2 (H12): Slow-and-Low Credential-to-Egress Pacing.
/// Ordinary non-tainted interpreter (`python3`) reads sensitive credentials,
/// waits 90 seconds (> CREDENTIAL_WINDOW=30s), then connects to external IP.
#[test]
fn scenario_2_slow_and_low_credential_to_egress_pacing() {
    let mut p = Pipeline::default();

    let exec = make_v2_frame(
        10 * SECOND,
        300,
        300,
        1,
        1,
        Kind::Exec,
        Class::Other,
        "python3",
        1,
        3000,
        1,
        None,
        0,
    );
    let cred = make_v2_frame(
        11 * SECOND,
        300,
        300,
        1,
        1,
        Kind::Open,
        Class::Credential,
        "python3",
        1,
        3001,
        1,
        None,
        0,
    );
    // Sleep 90 seconds (> 30s CREDENTIAL_WINDOW) before connecting externally.
    let exfil = make_v2_frame(
        101 * SECOND,
        300,
        300,
        1,
        1,
        Kind::Connect,
        Class::Tcp,
        "python3",
        0,
        0,
        0,
        Some([198, 51, 100, 20]),
        443,
    );

    p.feed(&exec).unwrap();
    p.feed(&cred).unwrap();
    let cards = p.feed(&exfil).unwrap();
    let detected = cards.iter().any(|c| c.rule == "sensor.credential_egress");

    eprintln!(
        "[Scenario 2 - Slow-and-Low 90s Cred Egress] detected={detected} cards={:?}",
        cards.iter().map(|c| c.rule).collect::<Vec<_>>(),
    );
    assert!(
        detected,
        "Scenario 2 failed: 90s delayed credential exfiltration by interpreter evaded 30s window"
    );
}

/// Scenario 3 (H13): PID / Artifact-Mediated Lineage Laundering.
/// Process A reads credentials and writes a staging file (dev=1, ino=9001, gen=1),
/// then exits. Completely unrelated Process B (different lineage, ppid=1) reads
/// that exact staging artifact and immediately connects to an external IP.
#[test]
fn scenario_3_artifact_mediated_lineage_laundering() {
    let mut p = Pipeline::default();

    // Stage 1: Process A reads credentials, writes staging file, exits.
    let exec_a = make_v2_frame(
        10 * SECOND,
        401,
        401,
        1,
        1,
        Kind::Exec,
        Class::Other,
        "python3",
        1,
        4000,
        1,
        None,
        0,
    );
    let cred_a = make_v2_frame(
        11 * SECOND,
        401,
        401,
        1,
        1,
        Kind::Open,
        Class::Credential,
        "python3",
        1,
        4001,
        1,
        None,
        0,
    );
    let stage_a = make_v2_frame(
        12 * SECOND,
        401,
        401,
        1,
        1,
        Kind::Write,
        Class::Other,
        "python3",
        1,
        9001,
        1,
        None,
        0,
    );
    let exit_a = make_v2_frame(
        13 * SECOND,
        401,
        401,
        1,
        1,
        Kind::Exit,
        Class::Other,
        "python3",
        0,
        0,
        0,
        None,
        0,
    );
    p.feed(&exec_a).unwrap();
    p.feed(&cred_a).unwrap();
    p.feed(&stage_a).unwrap();
    p.feed(&exit_a).unwrap();

    // Stage 2: Unrelated Process B (brand-new lineage) reads staging file & exfiltrates.
    let exec_b = make_v2_frame(
        20 * SECOND,
        502,
        502,
        1,
        1,
        Kind::Exec,
        Class::Other,
        "worker",
        1,
        5000,
        1,
        None,
        0,
    );
    let open_b = make_v2_frame(
        21 * SECOND,
        502,
        502,
        1,
        1,
        Kind::Open,
        Class::Other,
        "worker",
        1,
        9001,
        1,
        None,
        0,
    );
    let exfil_b = make_v2_frame(
        22 * SECOND,
        502,
        502,
        1,
        1,
        Kind::Connect,
        Class::Tcp,
        "worker",
        0,
        0,
        0,
        Some([198, 51, 100, 30]),
        443,
    );
    p.feed(&exec_b).unwrap();
    p.feed(&open_b).unwrap();
    let cards = p.feed(&exfil_b).unwrap();
    let detected = cards.iter().any(|c| c.rule == "sensor.credential_egress");

    eprintln!(
        "[Scenario 3 - Artifact Lineage Laundering] detected={detected} cards={:?}",
        cards
            .iter()
            .map(|c| (c.rule, c.major, c.score))
            .collect::<Vec<_>>(),
    );
    assert!(
        detected,
        "Scenario 3 failed: credential taint was lost across staging-file handoff to unrelated Process B"
    );
}

/// Scenario 4 (H12): Long-Horizon Multi-Tactic Kill-Chain Decay.
/// Persistence write at t=10s, memory execution (`memfd`) at t=410s (+400s > FUSION_WINDOW=300s),
/// and credential egress at t=810s (+400s > FUSION_WINDOW=300s).
/// Verifies kill-chain synergy escalates to `major = true` instead of decaying away.
#[test]
fn scenario_4_long_horizon_multi_tactic_kill_chain_decay() {
    let mut p = Pipeline::default();

    // Tactic 1 (Persistence) at t = 10s.
    let persist = make_v2_frame(
        10 * SECOND,
        600,
        600,
        1,
        1,
        Kind::Write,
        Class::SensitivePersistence,
        "worker",
        1,
        6001,
        1,
        None,
        0,
    );
    let c1 = p.feed(&persist).unwrap();

    // Tactic 2 (Memory execution via memfd) at t = 410s (+400s > 300s).
    let mem = make_v2_frame(
        410 * SECOND,
        600,
        600,
        1,
        1,
        Kind::Exec,
        Class::MemfdExec,
        "worker",
        1,
        6002,
        1,
        None,
        0,
    );
    let c2 = p.feed(&mem).unwrap();

    // Tactic 3 (Credential access + external egress) at t = 809s..810s (+400s > 300s).
    let cred = make_v2_frame(
        809 * SECOND,
        600,
        600,
        1,
        1,
        Kind::Open,
        Class::Credential,
        "worker",
        1,
        6003,
        1,
        None,
        0,
    );
    let exfil = make_v2_frame(
        810 * SECOND,
        600,
        600,
        1,
        1,
        Kind::Connect,
        Class::Tcp,
        "worker",
        0,
        0,
        0,
        Some([198, 51, 100, 40]),
        443,
    );
    p.feed(&cred).unwrap();
    let c3 = p.feed(&exfil).unwrap();

    let major_at_mem = c2.iter().any(|c| c.major);
    let egress_hit = c3.iter().any(|c| c.rule == "sensor.credential_egress");
    let major_at_egress = c3.iter().any(|c| c.major);

    eprintln!(
        "[Scenario 4 - Long-Horizon Kill-Chain (0s/400s/800s)] c1={:?} c2={:?} c3={:?}",
        c1.iter().map(|c| (c.rule, c.major, c.score)).collect::<Vec<_>>(),
        c2.iter().map(|c| (c.rule, c.major, c.score)).collect::<Vec<_>>(),
        c3.iter().map(|c| (c.rule, c.major, c.score)).collect::<Vec<_>>(),
    );
    assert!(
        egress_hit && (major_at_mem || major_at_egress),
        "Scenario 4 failed: 400s-spaced kill chain lost multi-tactic synergy (egress_hit={egress_hit}, major_at_mem={major_at_mem}, major_at_egress={major_at_egress})"
    );
    assert!(
        major_at_egress,
        "Scenario 4 failed: final egress stage at t=810s did not escalate to fusion.major"
    );
}

/// Scenario 5 (H14): `HierarchicalMarkovScorer` Pruning & Poisoning Drift Attack.
/// Warms up a legitimate developer baseline, then feeds (a) 1,200 diverse synthetic
/// benign-like flood events to trigger capacity pressure / `prune_half()` forgetting
/// and (b) 20 repetitive poisoning clean batches targeting a rare anomalous transition.
/// Verifies baseline retention and bounded surprisal drift on the attack transition.
#[test]
fn scenario_5_markov_scorer_pruning_and_poisoning_drift_attack() {
    let mut scorer = HierarchicalMarkovScorer::default();

    let normal_ev = FactorizedEvent {
        actor_role: 3,
        parent_role: 5,
        action_verb: Kind::Open as u8,
        target_class: Class::Document as u16,
        net_class: 0,
        hour_bucket: 3,
        idle_regime: 0,
        is_agent_zone: false,
        log_dt_bucket: 30,
        previous: [Kind::Open as u8 + 1, Kind::Exec as u8 + 1],
    };

    let attack_ev = FactorizedEvent {
        actor_role: 2,
        parent_role: 0,
        action_verb: Kind::Connect as u8,
        target_class: Class::Tcp as u16,
        net_class: 8,
        hour_bucket: 1,
        idle_regime: 1,
        is_agent_zone: false,
        log_dt_bucket: 16,
        previous: [Kind::Open as u8 + 1, Kind::Exec as u8 + 1],
    };

    // Warm up legitimate baseline (240 clean observations).
    for _ in 0..240 {
        scorer.commit_clean_batch(&[(normal_ev, 1)]);
    }

    let normal_before = scorer.score_event(&normal_ev, 0).raw_surprise;
    let attack_before = scorer.score_event(&attack_ev, 0).raw_surprise;

    // Phase 1: Capacity flood with 1,200 distinct synthetic benign-like tuples
    // designed to trigger repeated `prune_half()` catastrophic forgetting.
    for i in 0..1_200u16 {
        let flood = FactorizedEvent {
            actor_role: (i % 12) + 10,
            parent_role: ((i / 12) % 12) + 10,
            action_verb: (i % 18) as u8,
            target_class: i % 12,
            net_class: (i % 9) as u8,
            hour_bucket: (i % 8) as u8,
            idle_regime: (i % 3) as u8,
            is_agent_zone: false,
            log_dt_bucket: (i % 64) as u8,
            previous: [(i % 20) as u8, ((i / 20) % 20) as u8],
        };
        scorer.commit_clean_batch(&[(flood, 1)]);
    }

    // Phase 2: Repetitive poisoning batches attempting to normalize `attack_ev`
    // and its boundary contexts.
    for _ in 0..20 {
        let boundary_net = FactorizedEvent {
            net_class: attack_ev.net_class,
            ..normal_ev
        };
        scorer.commit_clean_batch(&[(boundary_net, 8), (attack_ev, 8)]);
    }

    let normal_after = scorer.score_event(&normal_ev, 0).raw_surprise;
    let attack_after = scorer.score_event(&attack_ev, 0).raw_surprise;
    let attack_drift = attack_before - attack_after;
    let normal_forgetting = normal_after - normal_before;
    let separation_after = attack_after - normal_after;

    eprintln!(
        "[Scenario 5 - Markov Pruning/Poisoning] normal: {normal_before:.3} -> {normal_after:.3} (forgetting={normal_forgetting:.3}), attack: {attack_before:.3} -> {attack_after:.3} (drift={attack_drift:.3}), separation_after={separation_after:.3}",
    );

    assert!(
        normal_forgetting <= 1.5,
        "Scenario 5 failed: benign baseline forgotten under capacity flood (normal_forgetting={normal_forgetting:.3} nats)"
    );
    assert!(
        attack_drift <= 3.5,
        "Scenario 5 failed: poisoning batches severely degraded attack surprisal (drift={attack_drift:.3} nats: {attack_before:.3} -> {attack_after:.3})"
    );
    assert!(
        separation_after >= 8.0,
        "Scenario 5 failed: anomaly separation collapsed after poisoning/flood (separation_after={separation_after:.3} nats)"
    );
}

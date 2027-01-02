// SPDX-License-Identifier: GPL-2.0-only
//! Local, advisory-only evaluation of a single boot's normalized events.
//! A replay has no I/O, no authority to contain a process and no way to
//! confer positive package trust through the wire format.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod checkpoint;
mod declarative;
mod graph;
pub mod journal;
pub mod mesh;
pub mod packages;
mod rules;
pub mod scorer;

use graph::{recent, Graph, Lineage, LONG_FUSION_WINDOW};
use hearth_abi::{
    Class, Event, Kind, Reason, AGENT, DOWNLOAD, INTERPRETER, MEMFD, QUARANTINED, SECOND, WATCH,
};
use rules::{Rule, RULES};
use scorer::{FactorizedEvent, HierarchicalMarkovScorer, Learner, SurpriseScorer};
use std::collections::HashMap;

const MAX_USERS: usize = 64;
const MAJOR_THRESHOLD: f32 = 7.;
const FUSION_WINDOW: u64 = 5 * 60 * SECOND;

#[derive(Clone, Debug, Default)]
pub struct Card {
    pub uid: u32,
    pub pid: u32,
    pub start: u64,
    pub ts: u64,
    pub zone_id: u32,
    pub cgroup: u64,
    pub lineage: u64,
    pub rule: &'static str,
    /// Identifier of an administrator-defined advisory. Never a command.
    pub external_id: Option<String>,
    /// Preserve this lineage in the ledger under the existing desktop notice.
    pub grouped: bool,
    pub major: bool,
    pub score: f32,
    pub p: f32,
    pub factors: [(&'static str, f32); 3],
}

/// Supplementary, locally derived predicates. None may authorize an action.
#[derive(Default, Clone, Copy)]
pub struct Context {
    pub hour_bucket: Option<u8>,
    pub idle: Option<bool>,
    pub ephemeral_exec: bool,
    pub tls_mismatch: bool,
    pub network_burst: bool,
    /// Optional pre-resolved package image from a single per-EXEC provenance
    /// lookup shared with HearthWall (`Some(None)` means already checked and
    /// unverified; `None` means not yet resolved).
    pub resolved_package: Option<Option<packages::Image>>,
}

pub struct Pipeline {
    graph: Graph,
    external: declarative::Catalog,
    packages: packages::PackageIndex,
    learners: HashMap<u32, Learner>,
    learning_suspended: bool,
    factory: fn() -> Box<dyn SurpriseScorer>,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::with_scorer(|| Box::<HierarchicalMarkovScorer>::default())
    }
}

fn network_class(e: &Event) -> u8 {
    use std::net::IpAddr;
    if !matches!(e.kind, Kind::Connect | Kind::Sendmsg) {
        return 0;
    }
    if e.class == Class::LocalDns {
        return 1;
    }
    if e.class == Class::Dns {
        return 2;
    }
    match e.destination().map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v)) if v.is_link_local() || v.is_private() => 3,
        Some(IpAddr::V6(v)) if v.is_unicast_link_local() || v.is_unique_local() => 3,
        _ => match e.port {
            0 => 4,
            80 | 443 => 5,
            22 => 6,
            1..=1023 => 7,
            _ => 8,
        },
    }
}

fn fused(l: &Lineage, ts: u64, context: f32) -> (f32, u32) {
    let mut symbolic = 0.;
    let mut tactics = 0u32;
    let mut long_symbolic = 0.;
    let mut long_tactics = 0u32;
    for &r in RULES {
        let last = l.last_rule.get(r as usize).copied().unwrap_or(0);
        if r.weight() > 0. && recent(ts, last, FUSION_WINDOW) {
            symbolic += r.weight();
            if r.weight() >= 0.8 {
                tactics |= r.tactic()
            }
        }
        // Long-horizon (30-minute) multi-tactic kill-chain correlation for
        // high-confidence APT tactics (Persistence, Memory, CredentialEgress,
        // Interference, DocumentBurst, Kernel, Threat, RogueBpf).
        if r.weight() >= 1.5 && recent(ts, last, LONG_FUSION_WINDOW) {
            long_symbolic += r.weight();
            long_tactics |= r.tactic();
        }
    }
    let score_for = |mut sym: f32, tac: u32| -> (f32, u32) {
        let n = tac.count_ones();
        sym *= 1. + 0.35 * n.saturating_sub(1) as f32;
        // Confirmed kill-chain synergy: exfiltration/C2 (tactic 1) paired with
        // persistence, fileless execution, or process injection (tactics 3/4/5).
        if (tac & (1 << 1)) != 0 && (tac & ((1 << 3) | (1 << 4) | (1 << 5))) != 0 {
            sym += 0.7;
        }
        let neural = (0.35 * l.potential.value(ts, false)).min(4.);
        (sym + neural + 0.4 * (sym * neural).sqrt() + context, n)
    };
    let short = score_for(symbolic, tactics);
    let long = score_for(long_symbolic, long_tactics);
    if long.1 >= 2 && (long.0 > short.0 || long.1 > short.1) {
        long
    } else {
        short
    }
}

impl Pipeline {
    pub fn with_scorer(factory: fn() -> Box<dyn SurpriseScorer>) -> Self {
        Self {
            graph: Graph::default(),
            external: declarative::Catalog::default(),
            packages: packages::PackageIndex::default(),
            learners: HashMap::new(),
            learning_suspended: false,
            factory,
        }
    }
    /// A live provider reported incomplete evidence. Discard every pending
    /// observation and stop adapting while degraded. Committed baselines and
    /// deterministic detections remain available.
    pub fn suspend_learning(&mut self) {
        if !self.learning_suspended {
            for learner in self.learners.values_mut() {
                learner.lost();
            }
            self.learning_suspended = true;
        }
    }
    /// Resume adaptive learning once the daemon recovers from a transient
    /// degradation window with zero new drops or faults.
    pub fn resume_learning(&mut self) {
        self.learning_suspended = false;
    }
    /// Optional system inventory. No file access in the default replay path.
    pub fn load_packages(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        self.packages = packages::PackageIndex::load(path)?;
        Ok(())
    }
    /// Share the validated inventory with local network analysis. A missing
    /// package or an inventory refresh means unknown provenance.
    pub fn package_path(&mut self, ts: u64, dev: u32, ino: u64) -> Option<&str> {
        self.packages.verified_path(ts, dev, ino)
    }
    /// Resolve both the verified package image and canonical inventory path once
    /// per EXEC so HearthWall and Fusion share a single provenance check.
    pub fn resolve_package(
        &mut self,
        ts: u64,
        dev: u32,
        ino: u64,
    ) -> Option<(packages::Image, &str)> {
        self.packages.resolve(ts, dev, ino)
    }
    pub fn feed(&mut self, frame: &[u8]) -> Result<Vec<Card>, &'static str> {
        self.feed_with_context(frame, Context::default())
    }
    pub fn feed_with_context(
        &mut self,
        frame: &[u8],
        context: Context,
    ) -> Result<Vec<Card>, &'static str> {
        self.feed_observed(frame, context, |_| {})
    }

    /// Offline evaluation hook. The service uses feed_with_context, which
    /// drops the categorical observations.
    pub fn feed_observed(
        &mut self,
        frame: &[u8],
        context: Context,
        observe: impl FnOnce(&FactorizedEvent),
    ) -> Result<Vec<Card>, &'static str> {
        let e = Event::decode(frame)?;
        let mut cards = Vec::new();
        if self.learners.len() >= MAX_USERS && !self.learners.contains_key(&e.uid) {
            return Err("sensor account limit");
        }
        let learner = self
            .learners
            .entry(e.uid)
            .or_insert_with(|| Learner::new((self.factory)()));
        match e.kind {
            Kind::Heartbeat => return Ok(cards),
            Kind::Loss => {
                learner.lost();
                self.external.lost(e.uid);
                cards.push(Card {
                    rule: "sensor.telemetry_loss",
                    uid: e.uid,
                    ts: e.ts,
                    p: 1.,
                    ..Card::default()
                });
                return Ok(cards);
            }
            Kind::Exit if e.reason == Reason::None => {
                self.graph.exit(&e);
                return Ok(cards);
            }
            _ => (),
        }

        // A bound UDP send already has a normal activity frame from
        // socket_sendmsg. Its later packet verdict may arrive first via
        // the priority lane. Apply exclusion and the same lineage cooldown
        // in either order, without a second score, transition or observation.
        if matches!(e.reason, Reason::PacketDenied | Reason::PacketShadow) {
            let family = self.graph.packet_lineage(&e);
            let mut l = family.lock().unwrap_or_else(|err| err.into_inner());
            l.exclude();
            if let Some(rule) = rules::reason_rule(e.reason).filter(|&r| l.report(r, e.ts)) {
                cards.push(Card {
                    rule: rule.id(),
                    uid: e.uid,
                    pid: e.pid,
                    start: e.start,
                    ts: e.ts,
                    zone_id: e.zone_id,
                    cgroup: e.cgroup,
                    lineage: l.id,
                    p: 1.,
                    ..Card::default()
                });
            }
            return Ok(cards);
        }
        let mut proc = self.graph.begin(&e);
        let family = proc.lineage.clone();
        let mut l = family.lock().unwrap_or_else(|err| err.into_inner());
        let known = self.graph.lookup(&e, &mut l);
        let source = rules::provenance(&e, &mut proc, &mut l, known);
        if e.kind == Kind::Exec && e.reason == Reason::None {
            proc.package = context
                .resolved_package
                .unwrap_or_else(|| self.packages.lookup(e.ts, e.dev, e.ino));
            proc.ephemeral = context.ephemeral_exec || known || e.class == Class::Download;
        }

        let event = FactorizedEvent {
            actor_role: proc.actor_role,
            parent_role: proc.parent_role,
            action_verb: e.kind as u8,
            target_class: e.class as u16,
            net_class: network_class(&e),
            hour_bucket: context.hour_bucket.filter(|&x| x < 8).unwrap_or(8),
            idle_regime: context.idle.map_or(2, u8::from),
            is_agent_zone: e.zone_id != 0,
            log_dt_bucket: if l.last_event == 0 {
                0
            } else {
                e.ts.saturating_sub(l.last_event)
                    .checked_ilog2()
                    .unwrap_or(0) as u8
            },
            previous: l.previous,
        };
        if e.ts >= l.last_event {
            let [prev0, _] = l.previous;
            l.previous = [event.action_verb.saturating_add(1), prev0];
            l.last_event = e.ts
        }
        observe(&event);
        let prediction = learner.model.score_event(&event, l.id);
        let p = learner.calibrator.rank(&prediction);
        let unusual = p < 0.01;
        if unusual {
            l.potential.add(e.ts, -p.ln())
        }

        let kernel = rules::reason_rule(e.reason);
        // A denied attempt is not a second, successful observation of the
        // underlying action. Avoid advancing document counts on denials.
        let rule = kernel.or_else(|| rules::correlate(&e, &mut proc, &mut l));
        let hard = rules::tier_zero(&e);
        let report = rule.filter(|&r| l.report(r, e.ts));

        // Track machine-speed multi-phase automated APT chains.
        let sensitive_phase = match e.kind {
            Kind::Exec | Kind::Execveat
                if proc.ephemeral
                    || proc.activity.download != 0
                    || proc.activity.interpreter != 0
                    || e.zone_id != 0
                    || matches!(
                        e.class,
                        Class::UserExec | Class::MemfdExec | Class::Download | Class::Interpreter
                    ) =>
            {
                Some(0)
            }
            Kind::Open if e.class == Class::Credential => Some(1),
            Kind::Connect | Kind::Sendmsg
                if matches!(e.class, Class::Tcp | Class::Udp | Class::Dns) =>
            {
                Some(2)
            }
            Kind::Write | Kind::Rename | Kind::Unlink | Kind::Truncate
                if matches!(e.class, Class::Persistence | Class::SensitivePersistence) =>
            {
                Some(3)
            }
            Kind::Memfd
            | Kind::Rwx
            | Kind::Mprotect
            | Kind::AnonExec
            | Kind::Ptrace
            | Kind::VmWritev
            | Kind::IoUring
            | Kind::Userns
            | Kind::Module => Some(4),
            Kind::Write | Kind::Rename | Kind::Unlink | Kind::Truncate
                if e.class == Class::Document =>
            {
                Some(5)
            }
            _ => None,
        };
        let ai_corroborated = context.ephemeral_exec
            || proc.ephemeral
            || e.zone_id != 0
            || (e.taint_flags & (AGENT | DOWNLOAD | MEMFD) != 0)
            || (context.network_burst && sensitive_phase == Some(2));
        let ai_speed_hit =
            sensitive_phase.is_some_and(|phase| l.ai_cadence.observe(e.ts, phase, ai_corroborated));
        if ai_speed_hit {
            l.ai_speed_ts = l.ai_speed_ts.max(e.ts);
        }

        for (weak, matched) in [
            (
                Rule::ScriptSecret,
                e.kind == Kind::Open
                    && e.class == Class::Credential
                    && proc.activity.interpreter != 0,
            ),
            (
                Rule::Startup,
                e.class == Class::Persistence && matches!(e.kind, Kind::Write | Kind::Rename),
            ),
            (Rule::TlsMismatch, context.tls_mismatch),
            (Rule::NetworkBurst, context.network_burst),
            (Rule::AiSpeedChain, ai_speed_hit),
        ] {
            if matched {
                if let Some(slot) = l.last_rule.get_mut(weak as usize) {
                    *slot = e.ts;
                }
                l.exclude()
            }
        }
        let matches = self.external.evaluate(&e, &mut proc.external, &l);
        let memory = e.class == Class::MemfdExec || e.taint_flags & MEMFD != 0;
        let excluded_origin = e.taint_flags & (AGENT | DOWNLOAD | WATCH | QUARANTINED) != 0;
        // Do not permanently exclude a lineage solely because of ephemeral_exec
        // burst context; keep exclusion on concrete risk/taint origins.
        if rule.is_some()
            || unusual
            || known
            || e.class == Class::Download
            || e.zone_id != 0
            || memory
            || excluded_origin
        {
            l.exclude()
        }
        // A missing birth record may indicate an evicted, tainted
        // process. Continue detection without automatic training.
        if proc.known_birth && !self.learning_suspended {
            learner.observe(
                e.ts,
                event,
                &l.unsafe_lineage,
                self.packages.in_grace(e.ts, proc.package),
            );
        }

        // All state updates, exclusions and scoring are complete. Unless
        // some card can be emitted, the remaining fusion math is unused.
        if !hard && report.is_none() && matches.is_empty() && !unusual {
            drop(l);
            self.graph.finish(&e, proc, source);
            return Ok(cards);
        }

        let suppress_pkg_discount =
            matches!(rule, Some(Rule::CredentialEgress | Rule::Persistence));
        let pkg_adj = if report.is_some() || unusual {
            let raw = self.packages.adjustment(e.ts, proc.package);
            if suppress_pkg_discount && raw < 0. {
                0.
            } else {
                raw
            }
        } else {
            0.
        };
        let adjustment = pkg_adj
            + if proc.ephemeral { 1.5 } else { 0. }
            + if memory || e.zone_id != 0 { 2. } else { 0. };
        let (score, tactics) = fused(&l, e.ts, adjustment);
        let ai_speed = recent(e.ts, l.ai_speed_ts, FUSION_WINDOW);
        let mut factors = prediction.top_factors.map(|t| (t.feature, t.surprisal_nats));
        if ai_speed && !factors.iter().any(|&(k, _)| k == "fusion.ai_cadence") {
            if let Some(last) = factors.last_mut() { *last = ("fusion.ai_cadence", 1.0); }
        }
        let card = Card {
            uid: e.uid, pid: e.pid, start: e.start, ts: e.ts, zone_id: e.zone_id,
            cgroup: e.cgroup, lineage: l.id, p, score, factors, ..Card::default()
        };
        for (rule, id, grouped) in matches {
            cards.push(Card {
                rule,
                external_id: Some(id),
                grouped,
                ..card.clone()
            });
        }
        if let Some(r) = report {
            cards.push(Card {
                rule: r.id(),
                ..card.clone()
            })
        }
        if unusual && (l.last_quiet == 0 || e.ts.saturating_sub(l.last_quiet) >= SECOND) {
            l.last_quiet = e.ts;
            cards.push(Card {
                rule: "fusion.suspicion",
                ..card.clone()
            })
        }
        // Weak or statistical evidence alone never raises a major alarm.
        // Hard invariants, high-confidence multi-tactic kill chains, and
        // corroborated single-tactic APT chains escalate to fusion.major.
        let untrusted_origin = recent(e.ts, proc.activity.download, u64::MAX)
            || proc.ephemeral
            || e.zone_id != 0
            || (e.taint_flags & (AGENT | DOWNLOAD | MEMFD) != 0);
        let slow_burn = recent(e.ts, l.slow_burn_ts, FUSION_WINDOW);
        let single_tactic_major = report.is_some_and(|r| match r {
            Rule::Memory => untrusted_origin || ai_speed,
            Rule::DocumentBurst => {
                slow_burn
                    || untrusted_origin
                    || recent(e.ts, proc.activity.interpreter, u64::MAX)
                    || recent(e.ts, l.origin, u64::MAX)
                    || ai_speed
            }
            Rule::Interference => untrusted_origin || memory || ai_speed,
            Rule::CredentialEgress => {
                untrusted_origin
                    || memory
                    || l.cred_laundered
                    || ((recent(e.ts, proc.activity.interpreter, u64::MAX)
                        || recent(e.ts, l.origin, u64::MAX)
                        || e.taint_flags & INTERPRETER != 0)
                        && (context.ephemeral_exec || context.network_burst || ai_speed))
            }
            Rule::RogueBpf => true,
            _ => false,
        });
        if (hard
            || single_tactic_major
            || (report.is_some_and(|r| r.weight() >= 0.8)
                && tactics >= 2
                && score >= MAJOR_THRESHOLD))
            && (l.last_major == 0 || e.ts.saturating_sub(l.last_major) >= 60 * SECOND)
        {
            l.last_major = e.ts;
            cards.push(Card {
                rule: "fusion.major",
                major: true,
                ..card
            })
        }

        drop(l);
        self.graph.finish(&e, proc, source);
        Ok(cards)
    }
}

#[test]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
fn incomplete_evidence_pauses_training_but_keeps_denials_visible() -> Result<(), &'static str> {
    let mut control = Pipeline::default();
    let mut degraded = Pipeline::default();
    let mut frame = [0u8; 128];
    frame[8] = 1;
    frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
    for day in 0..3u8 {
        frame[48] = day + 1;
        frame[..8].copy_from_slice(&(1 + u64::from(day) * 86400 * SECOND).to_le_bytes());
        control.feed(&frame)?;
        degraded.feed(&frame)?;
        if day == 0 {
            degraded.suspend_learning();
        }
    }
    assert!(control.learners[&1000].committed > 0);
    assert_eq!(degraded.learners[&1000].committed, 0);
    frame[60] = Kind::Open as u8;
    frame[124] = Reason::File as u8;
    assert!(degraded
        .feed(&frame)?
        .iter()
        .any(|c| c.rule == "protect.denied"));
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod udp_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn make_frame(ts: u64, reason: Reason) -> [u8; 128] {
        let mut f = [0; 128];
        f[..8].copy_from_slice(&ts.to_le_bytes());
        f[8] = 1;
        f[48] = 7;
        f[60] = Kind::Sendmsg as u8;
        f[64] = Class::Udp as u8;
        f[68..72].copy_from_slice(&1000u32.to_le_bytes());
        f[104..108].copy_from_slice(&[198, 51, 100, 2]);
        f[120..122].copy_from_slice(&4321u16.to_le_bytes());
        f[122] = 2;
        f[123] = 17;
        f[124] = reason as u8;
        f
    }

    #[test]
    fn delayed_packet_verdicts_share_the_exited_actors_cooldown() -> Result<(), &'static str> {
        for reason in [Reason::PacketDenied, Reason::PacketShadow] {
            let mut pipeline = Pipeline::default();
            let mut exit = make_frame(SECOND + 4, Reason::None);
            exit[60] = Kind::Exit as u8;
            exit[64] = 0;
            exit[104..].fill(0);
            let first = make_frame(SECOND + 1, reason);
            assert_eq!(pipeline.feed(&first)?.len(), 1);
            assert!(pipeline.feed(&exit)?.is_empty());
            let mut delayed = make_frame(SECOND + 2, reason);
            assert!(pipeline.feed(&delayed)?.is_empty());
            // A recycled PID does not reuse that cooldown.
            delayed[8] = 2;
            assert_eq!(pipeline.feed(&delayed)?.len(), 1);
            // An unseen verdict that arrives after EXIT is still reported.
            let mut cold = Pipeline::default();
            cold.feed(&make_frame(SECOND, Reason::None))?;
            cold.feed(&exit)?;
            assert_eq!(cold.feed(&first)?.len(), 1);
            assert!(cold.feed(&first)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn packet_supplement_keeps_cooldown_and_exclusion_without_replaying_activity(
    ) -> Result<(), &'static str> {
        for (reason, original, rule) in [
            (
                Reason::PacketDenied,
                Reason::Uncategorized,
                "fw.uncategorized",
            ),
            (Reason::PacketShadow, Reason::Shadow, "fw.shadow"),
        ] {
            for priority_first in [false, true] {
                let mut pipeline = Pipeline::default();
                let regular = make_frame(SECOND, Reason::None);
                let decision = make_frame(SECOND + 1, reason);
                let mut observations = 0;
                for frame in if priority_first {
                    [&decision, &regular]
                } else {
                    [&regular, &decision]
                } {
                    let cards =
                        pipeline.feed_observed(frame, Context::default(), |_| observations += 1)?;
                    if frame == &decision {
                        assert!(
                            matches!(&cards[..],[c] if !c.major && c.rule==rule && c.p==1.0 && c.score==0.0 && c.pid==7)
                        );
                    } else {
                        assert!(cards.is_empty());
                    }
                }
                assert_eq!(observations, 1);
                let evt = Event::decode(&decision)?;
                let proc = pipeline.graph.begin(&evt);
                {
                    let l = proc.lineage.lock().map_err(|_| "poisoned lineage")?;
                    assert!(l.unsafe_lineage.load(Ordering::Relaxed));
                    assert_eq!(l.previous, [Kind::Sendmsg as u8 + 1, 0]);
                    assert_eq!(l.last_event, SECOND);
                }
                pipeline.graph.finish(&evt, proc, false);
                assert!(pipeline
                    .feed_with_context(&make_frame(SECOND + 2, original), Context::default())?
                    .is_empty());
                assert!(pipeline
                    .feed_with_context(&make_frame(60 * SECOND, reason), Context::default())?
                    .is_empty());
                assert!(pipeline
                    .feed_with_context(&make_frame(62*SECOND,reason),Context::default())?.iter().any(|c| c.rule==rule));
            }
        }
        // D4 live producer check: corroborated 3-phase <250ms burst tags fusion.ai_cadence; normal frame does not.
        let (mut p_ai, mut fr) = (Pipeline::default(), make_frame(10 * SECOND, Reason::None));
        fr[96..100].copy_from_slice(&AGENT.to_le_bytes());
        assert!(p_ai.feed(&fr)?.iter().all(|c| c.factors.iter().all(|&(k, _)| k != "fusion.ai_cadence")));
        fr[60] = Kind::Open as u8; fr[64] = Class::Credential as u8; fr[104..].fill(0); fr[120..124].fill(0); p_ai.feed(&fr)?;
        fr[..8].copy_from_slice(&(10 * SECOND + 25_000_000).to_le_bytes());
        fr[60] = Kind::Write as u8; fr[64] = Class::Persistence as u8; p_ai.feed(&fr)?;
        fr[..8].copy_from_slice(&(10 * SECOND + 50_000_000).to_le_bytes());
        fr[60] = Kind::Connect as u8; fr[64] = Class::Tcp as u8; fr[104..108].copy_from_slice(&[198, 51, 100, 2]); fr[120..122].copy_from_slice(&443u16.to_le_bytes()); fr[122] = 2; fr[123] = 6; fr[124] = Reason::Feed as u8;
        assert!(p_ai.feed(&fr)?.iter().any(|c| c.factors.iter().any(|&(k, _)| k == "fusion.ai_cadence")));
        Ok(())
    }
}

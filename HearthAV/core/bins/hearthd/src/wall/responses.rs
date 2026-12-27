// SPDX-License-Identifier: GPL-2.0-only
//! Track only confirmed actions. The live kernel map is authoritative for
//! enforcing ownership and expiry. A released rule has a short cooldown.
use super::*;
use hearth_abi::WallTarget;

const MAX_RESPONSES: usize = 4096;
const PAGE: usize = 64;

#[derive(Default)]
pub(super) struct Responses(BTreeMap<u64, Entry>);

struct Entry {
    uid: u32,
    pid: u32,
    until: Duration,
    level: Level,
    released: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Plan {
    pub(super) target: WallTarget,
    pub(super) action: WallAction,
    pub(super) ttl: Duration,
}

impl Responses {
    pub(super) fn expire(&mut self, boot: Duration) {
        self.0.retain(|_, v| v.until > boot);
    }

    pub(super) fn plan(
        &self,
        d: &Decision,
        mode: WallMode,
        ts: u64,
        boot: Duration,
    ) -> Option<Plan> {
        let target = d.target?;
        if !matches!(mode, WallMode::Autonomous | WallMode::Strict)
            || !hearth_abi::is_user_uid(d.uid)
            || d.pid <= 1
            || d.cgroup == 0
            || d.start == 0
            || !recent(d.ts, ts)
            || target.uid != d.uid
            || target.start != d.start
            || target.cookie != d.cookie
            || d.cookie == 0
            || d.level > d.proposed
            || d.level < Level::Throttle
        {
            return None;
        }
        if let Some(entry) = self.0.get(&d.cookie) {
            if entry.until > boot && (entry.released || entry.level >= d.level.min(Level::Sever)) {
                return None;
            }
        } else if self.0.len() >= MAX_RESPONSES {
            return None;
        }
        let (action, seconds) = match d.level {
            Level::Throttle => (WallAction::Throttle, 30),
            Level::Sever | Level::Freeze => (WallAction::Deny, 120),
            _ => return None,
        };
        Some(Plan {
            target,
            action,
            ttl: Duration::from_secs(seconds),
        })
    }

    pub(super) fn installed(&mut self, d: &Decision, plan: Plan, boot: Duration) {
        self.0.insert(
            d.cookie,
            Entry {
                uid: d.uid,
                pid: d.pid,
                until: boot.saturating_add(plan.ttl),
                level: d.level.min(Level::Sever),
                released: false,
            },
        );
    }

    pub(super) fn released(&mut self, cookie: u64) {
        if let Some(rule) = self.0.get_mut(&cookie) {
            rule.released = true;
        }
    }

    pub(super) fn page(&self, boot: Duration, after: u64) -> (Vec<Value>, bool) {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut active = self
            .0
            .range((Excluded(after), Unbounded))
            .filter(|(_, entry)| !entry.released && entry.until > boot);
        let rows = active
            .by_ref()
            .take(PAGE)
            .map(|(&cookie, e)| {
                json!({
                    "cookie":cookie,"uid":e.uid,"pid":e.pid,
                    "action": if e.level == Level::Throttle {"throttle"} else {"deny"},
                    "remaining_ms": e.until.saturating_sub(boot).as_millis().min(120_000) as u64
                })
            })
            .collect();
        (rows, active.next().is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decision(level: Level) -> Decision {
        Decision {
            uid: 1000,
            pid: 70,
            start: 92,
            ts: 5 * SECOND,
            cgroup: 1,
            lineage: 0,
            zone_id: 0,
            taint_flags: 0,
            cookie: 8,
            target: Some(WallTarget {
                uid: 1000,
                start: 92,
                cookie: 8,
                remote: std::net::Ipv4Addr::new(203, 0, 113, 1).into(),
                port: 80,
                protocol: 6,
            }),
            level,
            proposed: level,
            rule: "wall.cloud_metadata",
            factors: vec![],
            score: 90,
        }
    }
    #[test]
    fn act_only_on_current_complete_sender_and_peer_evidence() {
        let actions = Responses::default();
        let mut d = decision(Level::Sever);
        let plan = |d: &Decision, mode, ts| actions.plan(d, mode, ts, Duration::ZERO);
        let live = WallMode::Autonomous;
        assert!(plan(&d, live, d.ts).is_some());
        assert!(plan(&d, WallMode::Shadow, d.ts).is_none());
        assert!(plan(&d, WallMode::Off, d.ts).is_none());
        assert!(plan(&d, live, d.ts - 1).is_none());
        assert!(plan(&d, live, d.ts + 2 * SECOND).is_some());
        assert!(plan(&d, live, d.ts + 2 * SECOND + 1).is_none());
        d.cookie += 1;
        assert!(plan(&d, live, d.ts).is_none());
        d.cookie -= 1;
        d.uid += 1;
        assert!(plan(&d, live, d.ts).is_none());
        d.uid -= 1;
        d.start += 1;
        assert!(plan(&d, live, d.ts).is_none());
        d.start -= 1;
        d.target = None;
        assert!(plan(&d, live, d.ts).is_none());
    }
    #[test]
    fn release_and_expiry_are_exact_and_never_prolonged_by_repeat_warnings() -> Result<()> {
        let mut actions = Responses::default();
        let now = Duration::from_secs(5);
        let live = WallMode::Autonomous;
        for level in [Level::Throttle, Level::Sever] {
            let d = decision(level);
            let plan = actions.plan(&d, live, d.ts, now).ok_or("missing action")?;
            actions.installed(&d, plan, now);
            assert!(actions.plan(&d, live, d.ts, now).is_none());
        }
        let d = decision(Level::Throttle);
        assert!(actions.plan(&d, live, d.ts, now).is_none());
        let (rows, more) = actions.page(now, 0);
        assert!(!more);
        assert_eq!(
            rows,
            [json!({"cookie":8,"uid":1000,"pid":70,"action":"deny","remaining_ms":120_000})]
        );
        assert!(actions.page(now, 8).0.is_empty());
        actions.released(8);
        assert!(actions.page(now, 0).0.is_empty());
        assert!(actions.plan(&d, live, d.ts, now).is_none());
        actions.expire(now + Duration::from_secs(120));
        assert!(actions.0.is_empty());
        Ok(())
    }

    #[test]
    fn systemd_homed_uid_60513_flows_through_abi_engine_and_responses_plan() -> Result<()> {
        let uid = 60513u32;
        assert!(hearth_abi::is_user_uid(uid));
        let ts = 10 * SECOND;
        let mut frame = [0u8; 128];
        if let Some(s) = frame.get_mut(0..8) {
            s.copy_from_slice(&ts.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(8..16) {
            s.copy_from_slice(&33u64.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(24..32) {
            s.copy_from_slice(&4u64.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(32..40) {
            s.copy_from_slice(&55u64.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(48..52) {
            s.copy_from_slice(&66u32.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(56..60) {
            s.copy_from_slice(&7u32.to_le_bytes());
        }
        if let Some(b) = frame.get_mut(60) {
            *b = hearth_abi::Kind::Exec as u8;
        }
        if let Some(b) = frame.get_mut(64) {
            *b = hearth_abi::Class::MemfdExec as u8;
        }
        if let Some(s) = frame.get_mut(68..72) {
            s.copy_from_slice(&uid.to_le_bytes());
        }
        if let Some(s) = frame.get_mut(72..77) {
            s.copy_from_slice(b"memfd");
        }
        let exec = hearth_abi::Event::parse(&frame)?;
        let mut engine = Engine::new(Mode::Autonomous);
        engine.event(&exec);
        let sample = WallSample {
            ts: ts + SECOND,
            pid: 66,
            uid,
            start: 33,
            cgroup: 4,
            cookie: 888,
            lineage: 33 ^ (66u64 << 32),
            dev: 7,
            ino: 55,
            generation: 0,
            taint_flags: hearth_abi::MEMFD,
            zone_id: 0,
            remote: std::net::Ipv4Addr::new(169, 254, 169, 254).into(),
            local: std::net::Ipv4Addr::new(10, 0, 0, 5).into(),
            port: 80,
            local_port: 50001,
            protocol: 6,
            seq: 0,
            ingress: false,
            tcp_flags: 2,
            payload_len: 0,
            payload: Vec::new(),
        };
        engine.sample(&sample);
        let dec = engine.pop().ok_or("expected Sever decision for uid 60513")?;
        assert_eq!(dec.level, Level::Sever);
        let plan = Responses::default()
            .plan(&dec, WallMode::Autonomous, ts + SECOND, Duration::from_secs(10))
            .ok_or("expected WallAction::Deny plan for uid 60513")?;
        assert_eq!(plan.action, WallAction::Deny);
        assert_eq!(plan.target.uid, uid);
        Ok(())
    }
}

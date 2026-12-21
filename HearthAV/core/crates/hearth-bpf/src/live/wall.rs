// SPDX-License-Identifier: GPL-2.0-only
//! Optional HearthWall probes share the existing native link inventory.
//! The daemon remains the single writer for all configuration and policy.
use super::{bad, clock, map, put, read, wall_interfaces::Interfaces, Plane, ZERO};
use hearth_abi::{WallSample, WallTarget};
use libbpf_rs::{MapCore, MapFlags, Object, RingBuffer, RingBufferBuilder};
use std::{
    collections::BTreeMap,
    io::{Error, ErrorKind, Result},
    net::IpAddr,
    os::fd::BorrowedFd,
    sync::mpsc::{sync_channel, Receiver},
    time::Duration,
};

const BATCH: usize = 32;
const LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum WallMode {
    #[default]
    Off,
    Shadow,
    Autonomous,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WallAction {
    Throttle = 2,
    Deny = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WallStats {
    pub sampled: u64,
    pub dropped: u64,
    pub denied: u64,
    pub throttled: u64,
    /// Transport headers the kernel could not parse.
    pub malformed: u64,
    /// Invalid private wire records or records outside this enrollment.
    pub rejected: u64,
    pub unattributed: u64,
    pub shared: u64,
    pub established: u64,
    pub retransmits: u64,
    pub refused_family: u64,
    /// Unexpired response rules. A socket may already have closed.
    pub active: usize,
    pub xdp_available: bool,
    pub xdp_interfaces: usize,
    /// Number of attached devices using generic (SKB) XDP.
    pub xdp_generic: usize,
    pub xdp_skipped: usize,
    pub xdp_observed: u64,
    pub xdp_anomalies: u64,
    pub xdp_dropped: u64,
    pub xdp_replies: u64,
    pub neighbor_conflicts: u64,
}

pub(super) struct Wall {
    ring: RingBuffer<'static>,
    pub(super) interfaces: Interfaces,
    pub(super) actor_probe: super::wall_actor::ActorProbe,
    receiver: Receiver<Option<WallSample>>,
    pub(super) mode: WallMode,
    revision: u32,
    valid_after: u64,
    rejected: u64,
    rules: BTreeMap<u64, (WallTarget, WallAction, u64)>,
}

impl Wall {
    pub(super) fn open(obj: &Object) -> Result<Self> {
        let (tx, receiver) = sync_channel(BATCH);
        let source = map(obj, "hw_samples")?;
        let mut builder = RingBufferBuilder::new();
        builder
            .add(&source, move |bytes| {
                if tx.try_send(WallSample::decode(bytes).ok()).is_err() {
                    return -libc::ENOBUFS;
                }
                0
            })
            .map_err(Error::other)?;
        Ok(Self {
            ring: builder.build().map_err(Error::other)?,
            receiver,
            mode: WallMode::Off,
            interfaces: Interfaces::new(obj),
            actor_probe: super::wall_actor::ActorProbe::default(),
            revision: 0,
            valid_after: 0,
            rejected: 0,
            rules: BTreeMap::new(),
        })
    }

    pub(super) fn set_mode(&mut self, obj: &Object, mode: WallMode) -> Result<()> {
        if self.mode == mode {
            return Ok(());
        }
        let revision = (self.revision & !3)
            .checked_add(4)
            .ok_or_else(|| bad("wall revision overflow"))?
            | mode as u32;
        // Updating this one word invalidates every old rule synchronously.
        put(obj, "hw_config", &ZERO, &revision.to_ne_bytes())?;
        self.mode = mode;
        // Interface coverage is supplementary. A device driver failure
        // never disables the LSM, process controls or packet sample path.
        let _ = self.interfaces.refresh(obj, mode);
        self.revision = revision;
        self.valid_after = u64::MAX;
        self.valid_after = clock(libc::CLOCK_MONOTONIC)?;
        let entries = map(obj, "hw_rules")?;
        self.rules.retain(|cookie, (_, _, expiry)| {
            *expiry = 0;
            entries.delete(&cookie.to_ne_bytes()).is_err()
        });
        Ok(())
    }

    fn expire(&mut self, obj: &Object, now: u64) -> Result<()> {
        let entries = map(obj, "hw_rules")?;
        self.rules.retain(|cookie, (_, _, expiry)| {
            *expiry > now || entries.delete(&cookie.to_ne_bytes()).is_err()
        });
        Ok(())
    }
}

impl Plane {
    /// Optional LSM generation. A failed activation drops only the
    /// candidate's links, leaving any previous generation intact.
    pub fn load_wall(uids: &[u32], guarded: bool, firewall: bool, mode: WallMode) -> Result<Self> {
        Self::start(uids, true, guarded, firewall, Some(mode))
    }

    pub fn configure_wall(&mut self, mode: WallMode) -> Result<()> {
        match &mut self.wall {
            Some(wall) => wall.set_mode(&self.obj, mode),
            None if mode == WallMode::Off => Ok(()),
            None => Err(bad("HearthWall requires a wall-enabled LSM generation")),
        }
    }

    pub fn wall_fd(&self) -> Option<BorrowedFd<'_>> {
        let wall = self.wall.as_ref().filter(|w| w.mode != WallMode::Off)?;
        // SAFETY: the libbpf ring owns this epoll fd for the borrow's lifetime.
        Some(unsafe { BorrowedFd::borrow_raw(wall.ring.epoll_fd()) })
    }

    pub fn drain_wall(&mut self) -> Result<Vec<WallSample>> {
        let Some(wall) = &mut self.wall else {
            return Ok(Vec::new());
        };
        let rc = wall.ring.consume_raw_n(BATCH);
        let events = validated_batch(
            &wall.receiver,
            |uid| self.users.contains_key(&uid),
            wall.valid_after,
            wall.mode,
            &mut wall.rejected,
        );
        if rc < 0 {
            return Err(Error::from_raw_os_error(rc.saturating_neg()));
        }
        events
    }
}

// Drain the entire synchronous callback queue even on a bad record. A
// partial batch could leave the daemon acting on incomplete evidence.
// Old records crossing a rollout boundary are expected and only skipped.
fn validated_batch(
    receiver: &Receiver<Option<WallSample>>,
    enrolled: impl Fn(u32) -> bool,
    valid_after: u64,
    mode: WallMode,
    rejected: &mut u64,
) -> Result<Vec<WallSample>> {
    let mut events = Vec::new();
    let mut invalid = 0;
    for sample in receiver.try_iter() {
        match sample {
            Some(s) if enrolled(s.uid) => {
                if s.ts >= valid_after && mode != WallMode::Off {
                    events.push(s);
                }
            }
            _ => invalid += 1,
        }
    }
    if invalid != 0 {
        *rejected = rejected.saturating_add(invalid);
        return Err(bad("invalid private wall sample batch"));
    }
    Ok(events)
}

fn target_bytes(t: WallTarget) -> Result<[u8; 32]> {
    if t.cookie == 0
        || t.start == 0
        || !(1000..60000).contains(&t.uid)
        || t.port == 0
        || !matches!(t.protocol, 6 | 17)
        || t.remote.is_unspecified()
        || t.remote.is_loopback()
        || t.remote.is_multicast()
        || t.remote != t.remote.to_canonical()
        || matches!(t.remote,IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(bad("invalid wall response target"));
    }
    let mut key = [0; 32];
    key[..8].copy_from_slice(&t.cookie.to_ne_bytes());
    match t.remote {
        IpAddr::V4(addr) => {
            key[8..12].copy_from_slice(&addr.octets());
            key[27] = 2;
        }
        IpAddr::V6(addr) => {
            key[8..24].copy_from_slice(&addr.octets());
            key[27] = 10;
        }
    }
    key[24..26].copy_from_slice(&t.port.to_ne_bytes());
    key[26] = t.protocol;
    Ok(key)
}

fn deadline(now: u64, ttl: Duration) -> Result<u64> {
    if ttl.is_zero() || ttl > Duration::from_secs(300) {
        return Err(bad("invalid wall restriction duration"));
    }
    now.checked_add(ttl.as_nanos() as u64)
        .ok_or_else(|| bad("wall deadline overflow"))
}

fn owned(flow: &[u8], t: WallTarget, rev: u32) -> bool {
    flow.len() == 88
        && flow.get(72..80) == Some(t.start.to_ne_bytes().as_slice())
        && flow.get(80..84) == Some(rev.to_ne_bytes().as_slice())
        && flow.get(84..88) == Some(t.uid.to_ne_bytes().as_slice())
}

fn sum_wall_counters(per_cpu: &[Vec<u8>]) -> Result<[u64; 15]> {
    if per_cpu.is_empty() {
        return Err(bad("invalid wall counters"));
    }
    let mut totals = [0u64; 15];
    for cpu in per_cpu {
        let (chunks, []) = cpu.as_chunks::<8>() else {
            return Err(bad("invalid wall counters"));
        };
        if chunks.len() != totals.len() {
            return Err(bad("invalid wall counters"));
        }
        for (total, raw) in totals.iter_mut().zip(chunks) {
            *total = total.saturating_add(u64::from_ne_bytes(*raw));
        }
    }
    Ok(totals)
}

impl Plane {
    pub fn wall_stats(&self) -> Result<WallStats> {
        let Some(wall) = &self.wall else {
            return Ok(WallStats::default());
        };
        let per_cpu = map(&self.obj, "hw_counters")?
            .lookup_percpu(&ZERO, MapFlags::ANY)
            .map_err(Error::other)?
            .ok_or_else(|| bad("missing wall counters"))?;
        let [sampled, dropped, denied, throttled, malformed, unattributed, xdp_observed, xdp_anomalies, xdp_dropped, shared, established, retransmits, refused_family, neighbor_conflicts, xdp_replies] =
            sum_wall_counters(&per_cpu)?;
        let now = clock(libc::CLOCK_BOOTTIME)?;
        Ok(WallStats {
            sampled,
            dropped,
            denied,
            throttled,
            malformed,
            rejected: wall.rejected,
            unattributed,
            shared,
            established,
            retransmits,
            refused_family,
            active: wall.rules.values().filter(|(_, _, end)| *end > now).count(),
            xdp_available: wall.interfaces.available,
            xdp_interfaces: wall.interfaces.count(),
            xdp_generic: wall.interfaces.generic(),
            xdp_skipped: wall.interfaces.skipped,
            xdp_observed,
            xdp_anomalies,
            xdp_dropped,
            neighbor_conflicts,
            xdp_replies,
        })
    }

    /// Never broaden a policy from a single observed peer to the whole
    /// socket, UID or cgroup. Re-check ownership in the live packet map
    /// before publishing. The kernel also checks it on each use.
    pub fn wall_restrict(
        &mut self,
        target: WallTarget,
        action: WallAction,
        ttl: Duration,
    ) -> Result<()> {
        let wall = self
            .wall
            .as_mut()
            .filter(|w| matches!(w.mode, WallMode::Autonomous | WallMode::Strict))
            .ok_or_else(|| bad("wall enforcement is inactive"))?;
        let now = clock(libc::CLOCK_BOOTTIME)?;
        let mut expires = deadline(now, ttl)?;
        let key = target_bytes(target)?;
        if !self.users.contains_key(&target.uid)
            || !owned(&read(&self.obj, "hw_flows", &key)?, target, wall.revision)
        {
            return Err(bad("unverified wall flow"));
        }
        if wall.rules.len() >= LIMIT {
            wall.expire(&self.obj, now)?;
        }
        match wall.rules.get(&target.cookie) {
            Some((existing, previous, end)) if *end > now => {
                if *existing != target {
                    return Err(bad("another wall peer is active"));
                }
                if *previous == WallAction::Deny && action == WallAction::Throttle {
                    return Err(Error::new(
                        ErrorKind::AlreadyExists,
                        "stronger wall restriction active",
                    ));
                }
                if action == *previous {
                    expires = expires.max(*end);
                }
            }
            None if wall.rules.len() >= LIMIT => return Err(bad("wall response limit")),
            _ => {}
        }
        let mut rule = [0; 48];
        rule[..8].copy_from_slice(&expires.to_ne_bytes());
        rule[8..16].copy_from_slice(&target.start.to_ne_bytes());
        rule[16..20].copy_from_slice(&target.uid.to_ne_bytes());
        rule[20..24].copy_from_slice(&wall.revision.to_ne_bytes());
        rule[24..44].copy_from_slice(&key[8..28]);
        rule[44..].copy_from_slice(&(action as u32).to_ne_bytes());
        put(&self.obj, "hw_rules", &target.cookie.to_ne_bytes(), &rule)?;
        wall.rules.insert(target.cookie, (target, action, expires));
        Ok(())
    }

    /// A successful call removes one live, unexpired rule.
    pub fn wall_release(&mut self, cookie: u64) -> Result<()> {
        let wall = self.wall.as_mut().ok_or_else(|| bad("wall unavailable"))?;
        let now = clock(libc::CLOCK_BOOTTIME)?;
        if wall
            .rules
            .get(&cookie)
            .is_none_or(|(_, _, end)| *end <= now)
        {
            return Err(Error::new(
                ErrorKind::NotFound,
                "no active wall restriction",
            ));
        }
        map(&self.obj, "hw_rules")?
            .delete(&cookie.to_ne_bytes())
            .map_err(Error::other)?;
        wall.rules.remove(&cookie);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> WallTarget {
        WallTarget {
            cookie: 0x123456789abcdef0,
            start: 99887766,
            uid: 1234,
            remote: "203.0.113.9".parse().unwrap(),
            port: 443,
            protocol: 6,
        }
    }

    #[test]
    fn bad_private_records_reject_the_whole_batch_and_drain_the_queue() {
        let sample = |uid: u32, ts: u64| {
            let mut wire = [0; hearth_abi::WALL_HEADER];
            wire[..8].copy_from_slice(&ts.to_le_bytes());
            wire[8] = 1;
            wire[24] = 1;
            wire[56..60].copy_from_slice(&uid.to_le_bytes());
            wire[60] = 1;
            wire[72..76].copy_from_slice(&[192, 0, 2, 10]);
            wire[88..92].copy_from_slice(&[192, 0, 2, 11]);
            wire[104] = 53;
            wire[106] = 42;
            wire[108] = 17;
            wire[111] = 2;
            wire[122] = 1;
            WallSample::decode(&wire).unwrap()
        };
        let (tx, rx) = sync_channel(BATCH);
        let collect =
            |mode, rejected: &mut u64| validated_batch(&rx, |uid| uid == 1000, 10, mode, rejected);
        let mut rejected = 0;
        let good = sample(1000, 10);
        for bad in [WallSample::decode(&[]).ok(), Some(sample(1001, 10))] {
            tx.send(Some(good.clone())).unwrap();
            tx.send(bad).unwrap();
            tx.send(Some(good.clone())).unwrap();
            assert!(collect(WallMode::Autonomous, &mut rejected).is_err());
            assert!(rx.try_recv().is_err());
        }
        assert_eq!(rejected, 2);
        tx.send(Some(sample(1000, 9))).unwrap();
        tx.send(Some(good.clone())).unwrap();
        assert_eq!(
            collect(WallMode::Shadow, &mut rejected).unwrap(),
            vec![good.clone()]
        );
        tx.send(Some(good)).unwrap();
        assert!(collect(WallMode::Off, &mut rejected).unwrap().is_empty());
        assert_eq!(rejected, 2);
        rejected = u64::MAX;
        tx.send(None).unwrap();
        assert!(collect(WallMode::Strict, &mut rejected).is_err());
        assert_eq!(rejected, u64::MAX);
    }

    #[test]
    fn exact_target_endian_and_scope() {
        let t = target();
        let key = target_bytes(t).unwrap();
        assert_eq!(key[..8], t.cookie.to_ne_bytes());
        assert_eq!(&key[8..12], &[203, 0, 113, 9]);
        assert_eq!(key[12..24], [0; 12]);
        assert_eq!(key[24..26], 443u16.to_ne_bytes());
        assert_eq!(key[26..], [6, 2, 0, 0, 0, 0]);
        let v6 = WallTarget {
            remote: "2001:db8::8".parse().unwrap(),
            protocol: 17,
            ..t
        };
        let key = target_bytes(v6).unwrap();
        assert_eq!(
            key[8..24],
            "2001:db8::8"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(key[26..], [17, 10, 0, 0, 0, 0]);
        for remote in [
            "::",
            "127.3.4.5",
            "::1",
            "0.0.0.0",
            "::ffff:203.0.113.9",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert!(target_bytes(WallTarget {
                remote: remote.parse().unwrap(),
                ..t
            })
            .is_err());
        }
        for invalid in [
            WallTarget { uid: 0, ..t },
            WallTarget { uid: 60000, ..t },
            WallTarget { start: 0, ..t },
            WallTarget { protocol: 1, ..t },
            WallTarget { cookie: 0, ..t },
            WallTarget { port: 0, ..t },
        ] {
            assert!(target_bytes(invalid).is_err());
        }
    }

    #[test]
    fn reject_identity_and_generation_drift() {
        let t = target();
        let mut flow = [0; 88];
        flow[72..80].copy_from_slice(&t.start.to_ne_bytes());
        flow[80..84].copy_from_slice(&17u32.to_ne_bytes());
        flow[84..].copy_from_slice(&t.uid.to_ne_bytes());
        assert!(owned(&flow, t, 17));
        assert!(!owned(&flow, t, 18));
        assert!(!owned(&flow, WallTarget { uid: 1235, ..t }, 17));
        assert!(!owned(
            &flow,
            WallTarget {
                start: 99887767,
                ..t
            },
            17
        ));
        for n in 0..88 {
            assert!(!owned(&flow[..n], t, 17));
        }
    }

    #[test]
    fn short_bounded_restrictions_only() {
        assert_eq!(deadline(10, Duration::from_nanos(1)).unwrap(), 11);
        assert_eq!(
            deadline(10, Duration::from_secs(300)).unwrap(),
            300_000_000_010
        );
        assert!(deadline(10, Duration::ZERO).is_err());
        assert!(deadline(10, Duration::from_secs(301)).is_err());
        assert!(deadline(u64::MAX, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn percpu_wall_counters_sum_across_cpus() {
        let encode = |vals: [u64; 15]| -> Vec<u8> {
            vals.into_iter().flat_map(u64::to_ne_bytes).collect()
        };
        let c0 = encode([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let c1 = encode([10, 0, 2, 0, 1, 0, 3, 1, 2, 0, 4, 1, 0, 2, 5]);
        assert_eq!(
            sum_wall_counters(&[c0, c1]).unwrap(),
            [11, 2, 5, 4, 6, 6, 10, 9, 11, 10, 15, 13, 13, 16, 20]
        );
        assert!(sum_wall_counters(&[]).is_err());
        assert!(sum_wall_counters(&[vec![0u8; 8]]).is_err());
    }
}

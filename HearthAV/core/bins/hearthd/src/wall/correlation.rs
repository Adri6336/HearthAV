// SPDX-License-Identifier: GPL-2.0-only
//! Reconcile asynchronous observations without granting any authority to an
//! address, PID or file name. Every match here is advisory.
use hearth_abi::{Event, Kind, Reason, WallSample, SECOND};
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
};

/// FIFO replacement. Repeated observations of one key never grow the queue.
struct Cache<K, V, const N: usize> {
    entries: BTreeMap<K, V>,
    order: VecDeque<K>,
}
impl<K, V, const N: usize> Default for Cache<K, V, N> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
}
impl<K: Copy + Ord, V: Default, const N: usize> Cache<K, V, N> {
    fn entry(&mut self, key: K, evicted: &mut u64) -> &mut V {
        if !self.entries.contains_key(&key) {
            if self.order.len() >= N {
                if let Some(first) = self.order.pop_front() {
                    self.entries.remove(&first);
                    *evicted = evicted.saturating_add(1);
                }
            }
            self.order.push_back(key);
        }
        self.entries.entry(key).or_default()
    }
}

// Neither the existing LSM event nor a packet alone proves the intent of a
// connection. Compare the first egress payload per process and destination
// within a window. Transport retransmits and replies are not new requests.
type Peer = (u32, u32, u64, IpAddr, u16, u8);
#[derive(Default)]
struct Seen {
    requests: [u64; 8],
    packet: u64,
    waiting: bool,
}

// A gate record has no authenticated task start time. Only join it to a
// successful exec of the exact image within the short execution window.
type File = (u32, u32, u32, u64);
type Task = (u32, u32, u64);
#[derive(Default)]
struct Image {
    reviewed: u64,
    executed: u64,
    start: u64,
}
#[derive(Default)]
struct Activity {
    exec: u64,
    reviewed: bool,
    warning: u64,
    exit: u64,
    published: bool,
}

#[derive(Default)]
pub(super) struct Correlation {
    peers: Cache<Peer, Seen, 4096>,
    images: Cache<File, Image, 1024>,
    tasks: Cache<Task, Activity, 4096>,
    pub(super) matched: u64,
    pub(super) unmatched: u64,
    pub(super) evicted: u64,
    pub(super) joined: u64,
}

impl Seen {
    fn confirms(&self, ts: u64) -> bool {
        self.requests
            .iter()
            .any(|&at| at != 0 && at <= ts && ts - at <= 5 * SECOND)
    }

    fn observe(&mut self, ts: u64) -> bool {
        self.requests.rotate_right(1);
        if let Some(first) = self.requests.first_mut() {
            *first = ts;
        }
        if self.waiting && self.confirms(self.packet) {
            self.waiting = false;
            return true;
        }
        false
    }
}

// The supervisor timestamps the permission request before allowing it. An
// observation newer than an exec belongs to a different launch, even if the
// PID and inode happen to be reused by an exec of the very same image.
fn reviewed_before(review: u64, exec: u64) -> bool {
    review != 0 && review <= exec && exec - review <= SECOND
}

impl Correlation {
    pub(super) fn event(&mut self, e: &Event) {
        if !matches!(e.reason, Reason::None | Reason::Shadow) {
            return;
        }
        match e.kind {
            Kind::Connect | Kind::Sendmsg if e.port > 0 && matches!(e.protocol, 6 | 17) => {
                let Some(peer) = e.destination() else { return };
                let peer = peer.to_canonical();
                if peer.is_loopback() || peer.is_unspecified() {
                    return;
                }
                let key = (e.uid, e.pid, e.start, peer, e.port, e.protocol);
                let record = self.peers.entry(key, &mut self.evicted);
                if record.observe(e.ts) {
                    self.matched = self.matched.saturating_add(1);
                }
            }
            Kind::Exec if e.ino != 0 && e.reason == Reason::None => {
                let entry = self
                    .images
                    .entry((e.uid, e.pid, e.dev, e.ino), &mut self.evicted);
                if e.ts < entry.executed {
                    return;
                }
                entry.executed = e.ts;
                entry.start = e.start;
                let state = self.tasks.entry((e.uid, e.pid, e.start), &mut self.evicted);
                if e.ts < state.exec {
                    return;
                }
                *state = Activity {
                    exec: e.ts,
                    reviewed: reviewed_before(entry.reviewed, e.ts),
                    ..Default::default()
                };
                if entry.reviewed <= e.ts {
                    entry.reviewed = 0;
                }
            }
            Kind::Exit => {
                if let Some(task) = self.tasks.entries.get_mut(&(e.uid, e.pid, e.start)) {
                    // Queued decisions are popped after the process batch.
                    // Accept events from before exit regardless of drain order.
                    if e.ts >= task.exec {
                        task.exit = e.ts;
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn packet(&mut self, p: &WallSample) {
        let remote = p.remote.to_canonical();
        if p.ingress || remote.is_loopback() || remote.is_unspecified() || p.payload_len == 0 {
            return;
        }
        let key = (p.uid, p.pid, p.start, remote, p.port, p.protocol);
        let record = self.peers.entry(key, &mut self.evicted);
        if record.packet != 0 && p.ts.saturating_sub(record.packet) <= 5 * SECOND {
            if record.waiting && p.ts >= record.packet && record.confirms(p.ts) {
                record.waiting = false;
                self.matched = self.matched.saturating_add(1);
            }
            return;
        }
        if record.waiting {
            self.unmatched = self.unmatched.saturating_add(1);
        }
        record.packet = p.ts;
        record.waiting = !record.confirms(p.ts);
        if !record.waiting {
            self.matched = self.matched.saturating_add(1);
        }
    }

    pub(super) fn checkpoint(&mut self, now: u64) {
        for record in self.peers.entries.values_mut() {
            if record.waiting && now.saturating_sub(record.packet) > 5 * SECOND {
                self.unmatched = self.unmatched.saturating_add(1);
                record.waiting = false;
            }
        }
    }

    pub(super) fn pending(&self) -> usize {
        self.peers.entries.values().filter(|r| r.waiting).count()
    }

    fn publish_if_joined(&mut self, key: Task) -> bool {
        let Some(task) = self.tasks.entries.get_mut(&key) else {
            return false;
        };
        if task.published
            || !task.reviewed
            || task.warning < task.exec
            || (task.exit != 0 && task.warning > task.exit)
            || task.warning - task.exec > 60 * SECOND
        {
            return false;
        }
        task.published = true;
        self.joined = self.joined.saturating_add(1);
        true
    }

    pub(super) fn review(&mut self, uid: u32, pid: u32, dev: u32, ino: u64, ts: u64) -> bool {
        if pid <= 1 || ino == 0 || ts == 0 {
            return false;
        }
        let image = self.images.entry((uid, pid, dev, ino), &mut self.evicted);
        if !reviewed_before(ts, image.executed) {
            if ts > image.executed {
                image.reviewed = image.reviewed.max(ts);
            }
            return false;
        }
        let key = (uid, pid, image.start);
        if let Some(task) = self.tasks.entries.get_mut(&key) {
            if task.exec == image.executed {
                task.reviewed = true;
                return self.publish_if_joined(key);
            }
        }
        false
    }

    pub(super) fn warning(&mut self, uid: u32, pid: u32, start: u64, ts: u64) -> bool {
        let key = (uid, pid, start);
        if let Some(task) = self.tasks.entries.get_mut(&key) {
            if (task.warning == 0 || ts < task.warning)
                && ts >= task.exec
                && (task.exit == 0 || ts <= task.exit)
            {
                task.warning = ts;
            }
        }
        self.publish_if_joined(key)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn fixture() -> Result<Event, &'static str> {
        let mut b = [0; 128];
        b[..8].copy_from_slice(&(2 * SECOND).to_le_bytes());
        b[8] = 4;
        b[48] = 9;
        b[56] = 2;
        b[32] = 11;
        b[60] = Kind::Exec as u8;
        b[68..72].copy_from_slice(&1000u32.to_le_bytes());
        Event::parse(&b)
    }

    #[test]
    fn either_delivery_order_joins_once() -> Result<(), &'static str> {
        let e = fixture()?;
        for late in [false, true] {
            let mut c = Correlation::default();
            if !late {
                assert!(!c.review(e.uid, e.pid, e.dev, e.ino, e.ts - 10));
            }
            c.event(&e);
            assert!(!c.warning(e.uid, e.pid, e.start + 1, e.ts + 1));
            assert_eq!(c.warning(e.uid, e.pid, e.start, e.ts + 1), !late);
            if late {
                assert!(c.review(e.uid, e.pid, e.dev, e.ino, e.ts - 10));
            }
            assert!(!c.warning(e.uid, e.pid, e.start, e.ts + 2));
            assert_eq!(c.joined, 1);
        }
        Ok(())
    }

    #[test]
    fn new_image_or_different_identity_never_inherits_a_review() -> Result<(), &'static str> {
        let mut e = fixture()?;
        let mut c = Correlation::default();
        c.event(&e);
        for row in [
            (e.uid + 1, e.pid, e.dev, e.ino, e.ts),
            (e.uid, e.pid + 1, e.dev, e.ino, e.ts),
            (e.uid, e.pid, e.dev + 1, e.ino, e.ts),
            (e.uid, e.pid, e.dev, e.ino + 1, e.ts),
            (e.uid, e.pid, e.dev, e.ino, e.ts - SECOND - 1),
        ] {
            assert!(!c.review(row.0, row.1, row.2, row.3, row.4));
        }
        assert!(!c.warning(e.uid, e.pid, e.start, e.ts + 5));
        e.ts += 50;
        e.ino = 100;
        c.event(&e);
        assert!(!c.review(e.uid, e.pid, e.dev, e.ino - 89, e.ts - 51));
        assert!(!c.warning(e.uid, e.pid, e.start, e.ts + 5));
        Ok(())
    }

    #[test]
    fn a_later_review_cannot_be_attributed_to_an_earlier_launch() -> Result<(), &'static str> {
        let mut e = fixture()?;
        let mut c = Correlation::default();
        c.event(&e);
        assert!(!c.warning(e.uid, e.pid, e.start, e.ts + 1));
        assert!(!c.review(e.uid, e.pid, e.dev, e.ino, e.ts + 2));
        assert_eq!(c.joined, 0);
        e.ts += 3;
        c.event(&e);
        e.kind = Kind::Exit;
        e.ts += 3;
        c.event(&e);
        assert!(!c.warning(e.uid, e.pid, e.start, e.ts + 1));
        assert!(c.warning(e.uid, e.pid, e.start, e.ts - 1));
        assert_eq!(c.joined, 1);
        Ok(())
    }

    #[test]
    fn nearby_sends_do_not_overwrite_an_earlier_confirmation() {
        let mut peer = Seen::default();
        assert!(!peer.observe(SECOND));
        assert!(!peer.observe(2 * SECOND));
        assert!(peer.confirms(SECOND + 1));
        assert!(!peer.confirms(SECOND - 1));
        peer.packet = 8 * SECOND;
        peer.waiting = true;
        assert!(!peer.observe(9 * SECOND));
        assert!(peer.observe(8 * SECOND - 1));
        assert!(!peer.observe(8 * SECOND - 2));
    }

    #[test]
    fn bounded_eviction_and_timeout() {
        let mut c = Correlation::default();
        for n in 0..10000 {
            let key = (1000, n, 10, IpAddr::from([192, 0, 2, 3]), 443, 6);
            let p = c.peers.entry(key, &mut c.evicted);
            p.packet = 2;
            p.waiting = true;
        }
        assert_eq!(c.peers.order.len(), 4096);
        assert_eq!(c.evicted, 5904);
        c.checkpoint(5 * SECOND);
        assert_eq!(c.pending(), 4096);
        c.checkpoint(6 * SECOND);
        c.checkpoint(7 * SECOND);
        assert_eq!((c.unmatched, c.pending()), (4096, 0));
    }
}

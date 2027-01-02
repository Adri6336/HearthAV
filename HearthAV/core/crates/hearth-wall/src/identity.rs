// SPDX-License-Identifier: GPL-2.0-only
//! Join process events to sockets by the full process incarnation. Preserve
//! evidence across fork/exec, but never promote a process based on its name.
use crate::{recent, scope::Role, slots::Slots, Stats};
use hearth_abi::{
    Class, Event, Kind, Reason, WallSample, AGENT, DOWNLOAD, INTERPRETER, MEMFD, SECOND,
    WALL_CREDENTIALS, WALL_FD_RECEIVED, WALL_IO_WORKER,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Task {
    pub uid: u32,
    pub pid: u32,
    pub start: u64,
}

impl Task {
    pub fn from_event(e: &Event) -> Self {
        Self {
            uid: e.uid,
            pid: e.pid,
            start: e.start,
        }
    }

    fn lineage(self) -> u64 {
        self.start ^ (u64::from(self.pid) << 32)
    }
}

/// A lineage alone is neither a trusted isolation boundary nor a globally
/// unique identifier. Always include the account and cgroup in the key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Family {
    pub uid: u32,
    pub lineage: u64,
    pub cgroup: u64,
    pub zone: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Image {
    dev: u32,
    ino: u64,
    generation: u32,
}

impl Image {
    fn from_event(e: &Event) -> Self {
        Self {
            dev: e.dev,
            ino: e.ino,
            generation: e.generation,
        }
    }
}

/// Current executable incarnation, including the time of the last observed
/// exec. A process can exec the same inode twice without changing its PID.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Subject {
    task: Task,
    cgroup: u64,
    zone: u32,
    image: Image,
    since: u64,
}

impl Subject {
    pub fn for_sample(a: Actor, s: &WallSample) -> Self {
        Self {
            task: a.task,
            cgroup: s.cgroup,
            zone: s.zone_id,
            image: Image {
                dev: s.dev,
                ino: s.ino,
                generation: s.generation,
            },
            since: a.image_since,
        }
    }
}

const LINEAGE_CRED_WINDOW: u64 = 60 * SECOND;

#[derive(Clone, Copy)]
pub(super) struct Actor {
    pub task: Task,
    pub family: Family,
    pub role: Role,
    pub flags: u32,
    pub zone: u32,
    pub credential: bool,
    pub persisted: bool,
    pub injection: bool,
    /// Require a confirmed exec and a matching current image before acting
    /// on an alert derived from a packet. Missing history is advisory.
    pub attributed: bool,
    pub direct_sensitive: bool,
    /// Bounded 60s causal credential-read taint preserved across `fork`/`execve`.
    pub lineage_credential: bool,
    pub mesh_egress_scrutiny: bool,
    pub mesh_egress_hold: bool,
    pub watch_ioc: bool,
    pub flood_backpressure: bool,
    image_since: u64,
}

impl Actor {
    pub fn risky(self) -> bool {
        self.flags & (DOWNLOAD | MEMFD) != 0 || self.injection
    }

    pub fn effective_role(self) -> Role {
        if self.risky() && !matches!(self.role, Role::Offline | Role::Loopback | Role::LanService) {
            Role::Unknown
        } else {
            self.role
        }
    }

    #[cfg(test)]
    pub fn test_actor(role: Role) -> Self {
        Self {
            task: Task {
                uid: 1000,
                pid: 42,
                start: 100,
            },
            family: Family {
                uid: 1000,
                lineage: 100 ^ (42u64 << 32),
                cgroup: 4,
                zone: 0,
            },
            role,
            flags: 0,
            zone: 0,
            credential: false,
            persisted: false,
            injection: false,
            attributed: true,
            direct_sensitive: false,
            lineage_credential: false,
            mesh_egress_scrutiny: false,
            mesh_egress_hold: false,
            watch_ioc: false,
            flood_backpressure: false,
            image_since: SECOND,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Process {
    seen: u64,
    lineage: u64,
    image: Option<Image>,
    image_since: u64,
    exec_cgroup: u64,
    role: Role,
    flags: u32,
    credential: u64,
    lineage_cred: u64,
    persisted: u64,
    injection: u64,
}

impl Process {
    fn actor(self, task: Task, cgroup: u64, zone: u32, flags: u32, ts: u64) -> Actor {
        let credential = recent(ts, self.credential, 10 * 60 * SECOND);
        let persisted = recent(ts, self.persisted, 30 * 60 * SECOND);
        let lineage_credential = self.image_since != 0
            && recent(ts, self.lineage_cred, LINEAGE_CRED_WINDOW)
            && !self.role.protected()
            && self.role != Role::Browser;
        Actor {
            task,
            family: Family {
                uid: task.uid,
                cgroup,
                zone,
                lineage: self.lineage,
            },
            role: self.role,
            zone,
            flags: self.flags | flags,
            credential,
            persisted,
            injection: recent(ts, self.injection, 5 * 60 * SECOND),
            attributed: false,
            direct_sensitive: self.image_since != 0
                && ((credential && self.credential >= self.image_since)
                    || (persisted && self.persisted >= self.image_since)),
            lineage_credential,
            mesh_egress_scrutiny: false,
            mesh_egress_hold: false,
            watch_ioc: false,
            flood_backpressure: false,
            image_since: self.image_since,
        }
    }
}

#[derive(Default)]
pub(super) struct Identity {
    tasks: Slots<Task, Process, 16_384>,
    /// A positive inventory match applies to exactly the next exec event.
    verified: Option<(Task, u64, Image, Role)>,
}

impl Identity {
    pub fn verify(&mut self, e: &Event, path: &str) {
        self.verified =
            (e.kind == Kind::Exec && e.reason == Reason::None && e.ino != 0).then(|| {
                (
                    Task::from_event(e),
                    e.ts,
                    Image::from_event(e),
                    Role::verified(path),
                )
            });
    }

    pub fn event(&mut self, e: &Event, stats: &mut Stats) -> Option<Actor> {
        let verified = self.verified.take();
        let task = Task::from_event(e);
        if e.kind == Kind::Exit && e.reason == Reason::None {
            self.tasks.remove(&task);
            return None;
        }
        // Denial and packet supplements can arrive before the related
        // telemetry. A denied exec must never replace the active image.
        if e.reason != Reason::None
            && !(e.reason == Reason::Shadow && matches!(e.kind, Kind::Connect | Kind::Sendmsg))
        {
            return None;
        }
        let parent = if matches!(e.kind, Kind::Fork | Kind::Exec) && e.ppid > 0 && e.pstart > 0 {
            self.tasks
                .get(&Task {
                    uid: e.uid,
                    pid: e.ppid,
                    start: e.pstart,
                })
                .copied()
                .filter(|p| recent(e.ts, p.seen, 7200 * SECOND))
        } else {
            None
        };

        let mut inserted_from_parent = false;
        let p = self.tasks.entry(task, &mut stats.state_evictions, || {
            parent
                .map(|mut p| {
                    inserted_from_parent = true;
                    // Carry family context and package exemptions across forks.
                    // Preserve image attribution and direct_sensitive when a forked child
                    // stays in the same UID and cgroup so fork() without exec() cannot
                    // strip HearthWall enforcement; clear attribution on cgroup migration.
                    if e.kind != Kind::Fork || p.exec_cgroup == 0 || p.exec_cgroup != e.cgroup {
                        p.image_since = 0;
                        p.exec_cgroup = 0;
                    }
                    if e.kind != Kind::Fork {
                        p.lineage_cred = 0;
                    }
                    p
                })
                .unwrap_or(Process {
                    lineage: task.lineage(),
                    ..Process::default()
                })
        })?;
        if e.ts < p.seen {
            return None;
        }
        p.seen = e.ts;
        p.flags |= e.taint_flags;
        match (e.kind, e.class) {
            (Kind::Exec, class) => {
                let prev_role = p.role;
                let image = Image::from_event(e);
                p.role = verified
                    .filter(|(key, ts, exe, _)| *key == task && *ts == e.ts && *exe == image)
                    .map_or(Role::Unknown, |(_, _, _, role)| role);
                p.image = (image.ino != 0).then_some(image);
                p.image_since = e.ts;
                p.exec_cgroup = e.cgroup;
                // Preserve a bounded 60s causal credential-read taint across execve()
                // within the same UID (excluding protected roles and browsers).
                let self_cred = if !inserted_from_parent && !prev_role.protected() {
                    p.credential
                } else {
                    0
                };
                let parent_cred = parent
                    .filter(|par| {
                        !par.role.protected()
                            && recent(e.ts, par.credential, LINEAGE_CRED_WINDOW)
                    })
                    .map_or(0, |par| par.credential);
                let causal_cred = self_cred.max(parent_cred);
                if parent_cred > p.credential {
                    p.credential = parent_cred;
                }
                p.lineage_cred = if !p.role.protected()
                    && p.role != Role::Browser
                    && recent(e.ts, causal_cred, LINEAGE_CRED_WINDOW)
                {
                    causal_cred
                } else {
                    0
                };
                p.flags &= !INTERPRETER;
                p.flags |= match class {
                    Class::MemfdExec => MEMFD,
                    Class::Download => DOWNLOAD,
                    Class::Interpreter => INTERPRETER,
                    _ => e.taint_flags & INTERPRETER,
                };
                if class == Class::MemfdExec {
                    p.injection = e.ts;
                }
            }
            (Kind::Open, Class::Credential) => p.credential = e.ts,
            (
                Kind::Write | Kind::Rename | Kind::Truncate,
                Class::Persistence | Class::SensitivePersistence,
            ) => p.persisted = e.ts,
            // JIT runtimes (browsers, Electron/VS Code, Node, JVM, Mesa, Python ctypes)
            // invoke mmap(ANON|EXEC) and mprotect(RWX) continuously; do not strip their
            // verified Role on ordinary JIT activity. Reserve `injection` for genuine
            // cross-process tampering or memory-backed execution.
            (Kind::Ptrace | Kind::VmWritev, _) | (Kind::Execveat, Class::MemfdExec) => {
                p.injection = e.ts;
            }
            (Kind::Connect | Kind::Sendmsg, _) => {
                return Some(p.actor(task, e.cgroup, e.zone_id, e.taint_flags, e.ts))
            }
            _ => {}
        }
        None
    }

    pub fn subject(&self, e: &Event) -> Option<Subject> {
        if e.kind != Kind::Sendmsg || e.reason != Reason::None || e.cgroup == 0 {
            return None;
        }
        let task = Task::from_event(e);
        let p = self.tasks.get(&task)?;
        if p.seen != e.ts || p.image_since > e.ts || p.role.protected() {
            return None;
        }
        Some(Subject {
            task,
            cgroup: e.cgroup,
            zone: e.zone_id,
            image: p.image?,
            since: p.image_since,
        })
    }

    pub fn sample(&self, s: &WallSample) -> Actor {
        let task = Task {
            uid: s.uid,
            pid: s.pid,
            start: s.start,
        };
        let image = Image {
            dev: s.dev,
            ino: s.ino,
            generation: s.generation,
        };
        // The telemetry and packet rings can be drained in either order.
        // A later send may already have refreshed the process. Never use a
        // future exec, taint, or credential observation for an older packet.
        let process = self
            .tasks
            .get(&task)
            .copied()
            .filter(|p| {
                s.ts >= p.image_since
                    && s.ts.abs_diff(p.seen) <= 7200 * SECOND
                    && p.image == Some(image)
            })
            .map(|mut p| {
                if s.ts < p.seen {
                    p.flags = 0
                }
                p
            });
        let mut actor =
            process
                .unwrap_or_default()
                .actor(task, s.cgroup, s.zone_id, s.taint_flags, s.ts);
        actor.family.lineage = if s.lineage == 0 {
            task.lineage()
        } else {
            s.lineage
        };
        // A credential boundary change disqualifies direct enforcement.
        // Attacker-triggerable SCM_RIGHTS receipt or io_uring worker flags must
        // NEVER downgrade enforcement on actors already carrying high-confidence
        // risk taints (MEMFD, AGENT, DOWNLOAD).
        let high_risk = s.taint_flags & (MEMFD | AGENT | DOWNLOAD) != 0
            || process.is_some_and(|p| p.flags & (MEMFD | AGENT | DOWNLOAD) != 0);
        let disq = if high_risk {
            WALL_CREDENTIALS
        } else {
            WALL_CREDENTIALS | WALL_IO_WORKER | WALL_FD_RECEIVED
        };
        actor.attributed = s.taint_flags & disq == 0
            && process.is_some_and(|p| p.image_since != 0 && p.exec_cgroup == s.cgroup)
            && s.cgroup != 0
            && s.pid > 1
            && s.ino != 0;
        actor
    }

    pub fn clear(&mut self) {
        self.verified = None;
        self.tasks.clear();
    }

    pub fn lineage_of(&self, e: &Event) -> u64 {
        let task = Task::from_event(e);
        if let Some(p) = self.tasks.get(&task) {
            if p.lineage != 0 {
                return p.lineage;
            }
        }
        task.lineage()
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.tasks.bytes()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn mk_event(ts: u64, pid: u32, start: u64, ppid: u32, pstart: u64, ino: u64, kind: Kind, class: Class) -> Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[16..24].copy_from_slice(&pstart.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&ino.to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[52..56].copy_from_slice(&ppid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&1000u32.to_le_bytes());
        b[72..76].copy_from_slice(b"proc");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            b[104..108].copy_from_slice(&[198, 51, 100, 10]);
            b[120..122].copy_from_slice(&443u16.to_le_bytes());
            b[122] = 2;
            b[123] = 6;
        }
        Event::parse(&b).unwrap()
    }

    fn mk_sample(ts: u64, pid: u32, start: u64, ino: u64) -> WallSample {
        WallSample {
            ts,
            start,
            cgroup: 4,
            cookie: 9,
            lineage: start ^ (u64::from(pid) << 32),
            ino,
            dev: 7,
            generation: 0,
            uid: 1000,
            pid,
            taint_flags: 0,
            zone_id: 0,
            remote: Ipv4Addr::new(198, 51, 100, 10).into(),
            local: Ipv4Addr::new(10, 0, 0, 5).into(),
            port: 443,
            local_port: 50001,
            protocol: 6,
            seq: 1,
            ingress: false,
            tcp_flags: 0x18,
            payload_len: 512,
            payload: Vec::new(),
        }
    }

    #[test]
    fn lineage_credential_survives_execve_and_fork_within_60s() {
        // 1. Same-PID: open credential -> execve(/usr/bin/curl) retains lineage_credential
        //    while keeping direct_sensitive false for the new image; expires after 60s.
        let mut id = Identity::default();
        let mut stats = Stats::default();
        let sh = mk_event(SECOND, 10, 100, 1, 1, 10, Kind::Exec, Class::Other);
        id.verify(&sh, "/usr/bin/bash");
        id.event(&sh, &mut stats);
        let cred = mk_event(2 * SECOND, 10, 100, 1, 1, 10, Kind::Open, Class::Credential);
        id.event(&cred, &mut stats);
        let curl = mk_event(3 * SECOND, 10, 100, 1, 1, 20, Kind::Exec, Class::Other);
        id.verify(&curl, "/usr/bin/curl");
        id.event(&curl, &mut stats);

        let a_fresh = id.sample(&mk_sample(4 * SECOND, 10, 100, 20));
        assert!(a_fresh.attributed);
        assert!(a_fresh.credential);
        assert!(!a_fresh.direct_sensitive);
        assert!(a_fresh.lineage_credential);
        assert_eq!(a_fresh.role, Role::Package);

        let a_edge = id.sample(&mk_sample(62 * SECOND, 10, 100, 20));
        assert!(a_edge.lineage_credential);
        let a_expired = id.sample(&mk_sample(63 * SECOND, 10, 100, 20));
        assert!(!a_expired.lineage_credential);

        // 2. Parent reads credential -> fork -> child execve(/usr/bin/curl) inherits taint.
        let fork = mk_event(4 * SECOND, 11, 110, 10, 100, 20, Kind::Fork, Class::Other);
        id.event(&fork, &mut stats);
        let child_curl = mk_event(5 * SECOND, 11, 110, 10, 100, 30, Kind::Exec, Class::Other);
        id.verify(&child_curl, "/usr/bin/curl");
        id.event(&child_curl, &mut stats);
        let a_child = id.sample(&mk_sample(6 * SECOND, 11, 110, 30));
        assert!(a_child.lineage_credential);
        assert!(!a_child.direct_sensitive);

        // 3. Fork happens first -> parent reads credential -> child execve(/usr/bin/curl).
        let mut id2 = Identity::default();
        let p2 = mk_event(SECOND, 20, 200, 1, 1, 10, Kind::Exec, Class::Other);
        id2.verify(&p2, "/usr/bin/bash");
        id2.event(&p2, &mut stats);
        let f2 = mk_event(2 * SECOND, 21, 210, 20, 200, 10, Kind::Fork, Class::Other);
        id2.event(&f2, &mut stats);
        let c2 = mk_event(3 * SECOND, 20, 200, 1, 1, 10, Kind::Open, Class::Credential);
        id2.event(&c2, &mut stats);
        let ex2 = mk_event(4 * SECOND, 21, 210, 20, 200, 30, Kind::Exec, Class::Other);
        id2.verify(&ex2, "/usr/bin/curl");
        id2.event(&ex2, &mut stats);
        let a_post_fork = id2.sample(&mk_sample(5 * SECOND, 21, 210, 30));
        assert!(a_post_fork.credential);
        assert!(a_post_fork.lineage_credential);

        // 4. Missed fork: child execve(/usr/bin/curl) directly from credential-tainted parent.
        let ex_missed = mk_event(4 * SECOND, 22, 220, 20, 200, 30, Kind::Exec, Class::Other);
        id2.verify(&ex_missed, "/usr/bin/curl");
        id2.event(&ex_missed, &mut stats);
        let a_missed = id2.sample(&mk_sample(5 * SECOND, 22, 220, 30));
        assert!(a_missed.lineage_credential);

        // 5. Same-UID cgroup migration across execve() preserves 60s lineage_credential taint.
        let mut mig = mk_event(5 * SECOND, 23, 230, 20, 200, 30, Kind::Exec, Class::Other);
        mig.cgroup = 99;
        id2.verify(&mig, "/usr/bin/curl");
        id2.event(&mig, &mut stats);
        let mut mig_s = mk_sample(6 * SECOND, 23, 230, 30);
        mig_s.cgroup = 99;
        assert!(id2.sample(&mig_s).lineage_credential);
    }

    #[test]
    fn lineage_credential_excludes_ssh_management_and_browser_execs() {
        let mut stats = Stats::default();
        for target_path in [
            "/usr/bin/ssh",
            "/usr/bin/sudo",
            "/usr/lib/firefox/firefox",
        ] {
            let mut id = Identity::default();
            let sh = mk_event(SECOND, 10, 100, 1, 1, 10, Kind::Exec, Class::Other);
            id.verify(&sh, "/usr/bin/bash");
            id.event(&sh, &mut stats);
            let cred = mk_event(2 * SECOND, 10, 100, 1, 1, 10, Kind::Open, Class::Credential);
            id.event(&cred, &mut stats);
            let next = mk_event(3 * SECOND, 10, 100, 1, 1, 20, Kind::Exec, Class::Other);
            id.verify(&next, target_path);
            id.event(&next, &mut stats);
            let a = id.sample(&mk_sample(4 * SECOND, 10, 100, 20));
            assert!(!a.lineage_credential, "{target_path}");
        }

        // Protected parent (/usr/bin/ssh) reading keys does not taint child ProxyCommand exec.
        let mut id = Identity::default();
        let ssh = mk_event(SECOND, 30, 300, 1, 1, 10, Kind::Exec, Class::Other);
        id.verify(&ssh, "/usr/bin/ssh");
        id.event(&ssh, &mut stats);
        let cred = mk_event(2 * SECOND, 30, 300, 1, 1, 10, Kind::Open, Class::Credential);
        id.event(&cred, &mut stats);
        let fork = mk_event(3 * SECOND, 31, 310, 30, 300, 10, Kind::Fork, Class::Other);
        id.event(&fork, &mut stats);
        let proxy = mk_event(4 * SECOND, 31, 310, 30, 300, 20, Kind::Exec, Class::Other);
        id.verify(&proxy, "/usr/bin/curl");
        id.event(&proxy, &mut stats);
        let a_proxy = id.sample(&mk_sample(5 * SECOND, 31, 310, 20));
        assert!(!a_proxy.lineage_credential);
    }
}

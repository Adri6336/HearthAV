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
    persisted: u64,
    injection: u64,
}

impl Process {
    fn actor(self, task: Task, cgroup: u64, zone: u32, flags: u32, ts: u64) -> Actor {
        let credential = recent(ts, self.credential, 10 * 60 * SECOND);
        let persisted = recent(ts, self.persisted, 30 * 60 * SECOND);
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

        let p = self.tasks.entry(task, &mut stats.state_evictions, || {
            parent
                .map(|mut p| {
                    // Carry family context and package exemptions across forks.
                    // Preserve image attribution and direct_sensitive when a forked child
                    // stays in the same UID and cgroup so fork() without exec() cannot
                    // strip HearthWall enforcement; clear attribution on cgroup migration.
                    if e.kind != Kind::Fork || p.exec_cgroup == 0 || p.exec_cgroup != e.cgroup {
                        p.image_since = 0;
                        p.exec_cgroup = 0;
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
                let image = Image::from_event(e);
                p.role = verified
                    .filter(|(key, ts, exe, _)| *key == task && *ts == e.ts && *exe == image)
                    .map_or(Role::Unknown, |(_, _, _, role)| role);
                p.image = (image.ino != 0).then_some(image);
                p.image_since = e.ts;
                p.exec_cgroup = e.cgroup;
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

// SPDX-License-Identifier: GPL-2.0-only
//! One nonblocking poll loop owns all permission responses. The deadline
//! starts on receipt, including time waiting behind an earlier scan.
use super::*;
use hearth_ipc::gate::Evidence;
use scope::{Group, Request, Stamp};
use std::{
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
            process::CommandExt,
        },
    },
    process::{Child, Stdio},
};

const WORKER: &str = "/usr/lib/hearthav-core/hearth-scan-worker";
const MAX_PENDING: usize = 32;
const FAST: Duration = Duration::from_millis(5);
// Allow single-threaded worker headroom for larger binaries without constant timeouts.
const LIMIT: Duration = Duration::from_millis(250);

pub(super) fn nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: these are newly created sockets, with no other status flags.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn notify_socket() -> io::Result<UnixDatagram> {
    let path = std::env::var_os("NOTIFY_SOCKET").ok_or(io::Error::other("missing supervisor"))?;
    let sock = UnixDatagram::unbound()?;
    if let Some(name) = path.as_bytes().strip_prefix(b"@") {
        sock.connect_addr(&SocketAddr::from_abstract_name(name)?)?;
    } else {
        sock.connect(path)?;
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

struct Worker {
    child: Child,
    fd: OwnedFd,
    warm: bool,
    busy: Option<(u64, Instant)>,
    accepted: u64,
}

impl Worker {
    fn launch() -> io::Result<Self> {
        let (fd, child) = ipc::gate::channel()?;
        nonblocking(&fd)?;
        let mut command = std::process::Command::new(WORKER);
        command
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .current_dir("/")
            .arg("--gate")
            .stdin(Stdio::from(child))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = std::process::id();
        // SAFETY: only direct Linux syscalls between fork and exec. The
        // scanner inherits neither bootstrap caps nor permission groups,
        // supervisor notifications, or the daemon's control socket.
        unsafe {
            command.pre_exec(move || {
                let cap_header = [0x2008_0522u32, 0];
                let cap_empty = [0u32; 6];
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(
                        libc::SYS_capset,
                        cap_header.as_ptr(),
                        cap_empty.as_ptr(),
                    ) != 0
                    || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        Ok(Self {
            child: command.spawn()?,
            fd,
            warm: false,
            busy: None,
            accepted: 0,
        })
    }

    fn submit(&mut self, seq: u64, fd: &OwnedFd) -> io::Result<()> {
        let scan = ipc::gate::Scan {
            seq,
            accepted: std::mem::take(&mut self.accepted),
        };
        ipc::send(&self.fd, &scan.encode(), Some(fd))?;
        self.busy = Some((seq, Instant::now()));
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<(u64, Evidence)>> {
        let (bytes, _) = ipc::receive(&self.fd, false)?;
        if !self.warm && self.busy.is_none() && bytes == ipc::gate::READY {
            // Validate the real descriptor path before announcing coverage.
            // Use the installed, read-only unit as a startup control. Reserve
            // sequence zero so this can never answer an execution request.
            use std::os::unix::fs::OpenOptionsExt;
            let control = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open("/usr/lib/systemd/system/hearth-gate.service")?;
            let meta = control.metadata()?;
            if !meta.is_file()
                || meta.uid() != 0
                || meta.mode() & 0o022 != 0
                || meta.len() == 0
                || meta.len() > 32 * 1024
            {
                return Err("invalid gate unit".into());
            }
            self.submit(0, &OwnedFd::from(control))?;
            return Ok(None);
        }
        let (seq, _) = self.busy.take().ok_or("unexpected gate response")?;
        let result = Evidence::decode(seq, &bytes).ok_or("wrong gate response")?;
        if seq == 0 {
            if self.warm || result != Evidence::Clear {
                return Err("gate descriptor control failed".into());
            }
            self.warm = true;
            return Ok(None);
        }
        Ok(Some((seq, result)))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        // Never wait for a stuck scanner with outstanding permission FDs.
        let _ = self.child.try_wait();
    }
}

struct Pending {
    seq: u64,
    index: usize,
    event: Review,
    stamp: Stamp,
    request: Request,
}

struct Watch {
    parent: OwnedFd,
    groups: Vec<Group>,
    policy: policy::Policy,
    lost_findings: BTreeSet<u32>,
    metrics: Snapshot,
    queue: VecDeque<Pending>,
    serial: u64,
    publish_drops: u64,
}

impl Watch {
    fn count(&mut self, uid: u32) -> &mut Counters {
        self.metrics.counters.entry(uid).or_default()
    }

    /// Returns `Ok(true)` if the execution was inside the group's enrolled roots
    /// (queued, excluded, or incomplete), or `Ok(false)` if a mount/filesystem-scoped
    /// event lay outside enrolled roots and was immediately fast-allowed (`FAN_ALLOW`).
    fn accept(&mut self, index: usize, request: Request) -> Result<bool> {
        let group = self.groups.get(index).ok_or("invalid gate group")?;
        let uid = group.uid;
        if group.mount_scoped {
            match request.in_roots(&group.roots, &group.root_devs) {
                Ok(true) => {}
                Ok(false) => {
                    request.answer(group, false)?;
                    return Ok(false);
                }
                Err(_) => {
                    request.answer(group, false)?;
                    self.count(uid).incomplete += 1;
                    return Ok(true);
                }
            }
        }
        let (stamp, pid) = match (Stamp::read(&request.file), request.actor(uid)) {
            (Ok(stamp), Ok(Some(pid))) if stamp.uid == uid => (stamp, pid),
            (Ok(_), Ok(_)) => {
                // Never submit a root/system-owned file or another account's
                // request to the scanner. PID 1 and set-ID callers bypass too.
                request.answer(group, false)?;
                self.count(uid).excluded += 1;
                return Ok(true);
            }
            _ => {
                request.answer(group, false)?;
                self.count(uid).incomplete += 1;
                return Ok(true);
            }
        };
        // Do NOT skip >16 MiB executables with FAN_ALLOW + excluded (V2-039):
        // submit the FD to hearth-scan-worker which handles head+tail sampling.
        if !self.metrics.warm || self.queue.len() >= MAX_PENDING {
            request.answer(group, false)?;
            if self.metrics.warm {
                self.count(uid).overflows += 1;
            }
            self.count(uid).incomplete += 1;
            return Ok(true);
        }
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or("gate sequence exhausted")?;
        self.queue.push_back(Pending {
            seq: self.serial,
            index,
            event: Review {
                uid,
                pid,
                dev: stamp.dev,
                ino: stamp.ino,
                ts_ns: now(),
            },
            stamp,
            request,
        });
        Ok(true)
    }

    fn telemetry_for(&self, uid: u32) -> bool {
        self.metrics.telemetry && !self.lost_findings.contains(&uid)
    }

    fn report(&mut self, event: Review, tier: u8, denied: bool) -> Result<()> {
        let finding = Message::Finding {
            event,
            tier,
            denied,
        };
        if let Err(error) = ipc::send(&self.parent, &serde_json::to_vec(&finding)?, None) {
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error.into());
            }
            // A fresh daemon heartbeat cannot restore a lost local audit.
            // Demote subsequent heuristics for this account and generation.
            self.lost_findings.insert(event.uid);
            self.count(event.uid).overflows += 1;
        }
        Ok(())
    }

    fn finish(&mut self, item: Pending, result: Option<Evidence>) -> Result<u64> {
        let Pending {
            seq,
            index,
            event,
            stamp,
            request,
        } = item;
        let group = self.groups.get(index).ok_or("missing permission group")?;
        let uid = event.uid;
        // Never downgrade positive detections (Evidence::High / TestSignature) to
        // Evidence::Incomplete on post-scan ctime/mtime/mode changes (V2-039 TOCTOU);
        // only invalidate non-positive verdicts (such as Evidence::Clear) and skip caching.
        let positive = matches!(
            result,
            Some(Evidence::High { .. } | Evidence::TestSignature)
        );
        let in_time = request.opened.elapsed() < LIMIT;
        let actor_ok = request.actor(uid).is_ok_and(|pid| pid == Some(event.pid));
        let stamp_unchanged = Stamp::read(&request.file).is_ok_and(|s| s == stamp);
        let valid = result.is_some()
            && in_time
            && actor_ok
            && event.ts_ns != 0
            && (positive || stamp_unchanged);
        let evidence = result.filter(|_| valid).unwrap_or(Evidence::Incomplete);
        // The task can exit while the worker is scanning. Do not publish a
        // reversal ID, consume a burst slot or confirm cache state until
        // the kernel has accepted this exact permission reply.
        let mut trial = (group.mode == Mode::Enforce && matches!(evidence, Evidence::High { .. }))
            .then(|| self.policy.clone());
        let healthy = self.telemetry_for(uid);
        let decision = trial
            .as_mut()
            .unwrap_or(&mut self.policy)
            .decide(event, group.mode, healthy, evidence);
        let elapsed = request.opened.elapsed();
        let delivered = request.answer(group, decision.deny && elapsed < LIMIT)?;
        if !delivered || elapsed >= LIMIT || evidence == Evidence::Incomplete {
            let m = self.count(uid);
            m.incomplete += 1;
            m.timeouts += u64::from(elapsed >= LIMIT);
            return Ok(0);
        }
        if let Some(policy) = trial {
            self.policy = policy;
        }
        let m = self.count(uid);
        m.checked += 1;
        m.hits += u64::from(evidence == Evidence::Cached);
        m.fast += u64::from(elapsed <= FAST);
        m.demoted += u64::from(decision.demoted);
        if decision.tier >= 2 {
            m.denied += u64::from(decision.deny);
            m.reviews += u64::from(!decision.deny);
            self.report(event, decision.tier, decision.deny)?;
        }
        Ok(if evidence == Evidence::Clear && stamp_unchanged {
            seq
        } else {
            0
        })
    }

    fn degrade_uid(&mut self, uid: u32, monitor: &mut scope::Monitor) {
        monitor.drop_uid(uid);
        // Release any queued permission waits for this UID before closing its group.
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if item.event.uid == uid {
                if let Some(group) = self.groups.get(item.index) {
                    let _ = item.request.answer(group, false);
                }
                self.count(uid).incomplete += 1;
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
        for group in &mut self.groups {
            if group.uid == uid {
                group.fd = None;
            }
        }
        self.lost_findings.insert(uid);
        self.metrics.degraded_uids.insert(uid);
        self.count(uid).overflows += 1;
    }

    fn complete(&mut self, seq: u64, evidence: Evidence) -> Result<u64> {
        // Timed-out scans may still reply. Never apply a stale response
        // to a different queued execution.
        if self.queue.front().is_some_and(|item| item.seq == seq) {
            if let Some(item) = self.queue.pop_front() {
                return self.finish(item, Some(evidence));
            }
        }
        Ok(0)
    }

    fn expire(&mut self) -> Result<()> {
        while self
            .queue
            .front()
            .is_some_and(|x| x.request.opened.elapsed() >= LIMIT)
        {
            if let Some(item) = self.queue.pop_front() {
                self.finish(item, None)?;
            }
        }
        Ok(())
    }

    fn publish(&mut self) -> Result<()> {
        self.metrics.recent = self.policy.recent(now());
        let data = serde_json::to_vec(&Message::Status(self.metrics.clone()))?;
        if let Err(err) = ipc::send(&self.parent, &data, None) {
            if err.kind() == io::ErrorKind::WouldBlock {
                // Supervisor socket buffer is temporarily full; drop this status
                // snapshot and track backpressure rather than aborting watch::run().
                self.publish_drops = self.publish_drops.saturating_add(1);
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }
}

fn watch(fd: &OwnedFd) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

fn ready(p: &libc::pollfd) -> bool {
    p.revents != 0
}

fn check_control(control: &libc::pollfd) -> Result<()> {
    // Linux may report POLLIN and POLLHUP together. Even a well-formed
    // heartbeat still in the queue cannot vouch for a disconnected peer.
    if control.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err("gate supervisor disconnected".into());
    }
    Ok(())
}

pub(super) fn run(parent: OwnedFd, cfg: Config, healthy: bool) -> Result<()> {
    nonblocking(&parent).map_err(|e| format!("HearthGate control socket: {e}"))?;
    let notify = notify_socket().map_err(|e| format!("HearthGate watchdog: {e}"))?;
    let counters = cfg
        .scopes
        .keys()
        .map(|&uid| (uid, Counters::default()))
        .collect();
    // Launch the confined worker BEFORE installing FAN_MARK_FILESYSTEM/FAN_MARK_MOUNT
    // so execve("/usr/lib/hearthav-core/hearth-scan-worker") can never deadlock when
    // /home resides on the root filesystem. Worker::launch() drops all capabilities
    // and sets PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE=0 in pre_exec.
    let mut worker = Worker::launch().map_err(|e| format!("HearthGate worker launch: {e}"))?;
    let (mut monitor, groups, startup_degraded) =
        scope::prepare(&cfg).map_err(|e| format!("HearthGate directory enrollment: {e}"))?;
    let mut state = Watch {
        parent,
        groups,
        policy: policy::Policy::default(),
        lost_findings: startup_degraded.clone(),
        metrics: Snapshot {
            counters,
            telemetry: healthy,
            degraded_uids: startup_degraded.clone(),
            ..Default::default()
        },
        queue: VecDeque::new(),
        serial: 0,
        publish_drops: 0,
    };
    for uid in startup_degraded {
        state.count(uid).overflows += 1;
    }
    let mut last_pulse = Instant::now();
    let mut last_publish = Instant::now();
    let mut fds = Vec::with_capacity(3 + state.groups.len());
    let mut active_indices = Vec::with_capacity(state.groups.len());
    state.publish()?;
    loop {
        state.expire()?;
        if last_pulse.elapsed() >= STALE
            || worker
                .busy
                .is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(2))
        {
            return Err("gate supervisor or scanner unavailable".into());
        }
        if last_publish.elapsed() >= PERIOD {
            state.publish()?;
            notify.send(b"WATCHDOG=1")?;
            last_publish = Instant::now();
        }
        if worker.warm && worker.busy.is_none() {
            if let Some(item) = state.queue.front() {
                let fd = OwnedFd::from(item.request.file.try_clone()?);
                worker.submit(item.seq, &fd)?;
            }
        }
        let mut timeout = PERIOD.saturating_sub(last_publish.elapsed());
        if let Some(item) = state.queue.front() {
            timeout = timeout.min(LIMIT.saturating_sub(item.request.opened.elapsed()));
        }
        fds.clear();
        active_indices.clear();
        fds.extend([
            watch(monitor.fd()),
            watch(&state.parent),
            watch(&worker.fd),
        ]);
        for (idx, g) in state.groups.iter().enumerate() {
            if let Some(fd) = g.fd.as_ref() {
                fds.push(watch(fd));
                active_indices.push(idx);
            }
        }
        // SAFETY: poll updates only revents of the live fd array.
        if unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as _,
                timeout.as_nanos().div_ceil(1_000_000) as i32,
            )
        } < 0
        {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        let [scope_ready, control, scan, events @ ..] = fds.as_slice() else {
            return Err("invalid poll roster".into());
        };
        check_control(control)?;
        if ready(scope_ready) {
            let bad_uids = scope::stable(&mut monitor)?;
            if !bad_uids.is_empty() {
                for uid in bad_uids {
                    state.degrade_uid(uid, &mut monitor);
                }
                state.publish()?;
                last_publish = Instant::now();
            }
        }
        if ready(control) {
            let (bytes, _) = ipc::receive(&state.parent, false)?;
            match serde_json::from_slice(&bytes)? {
                Command::Pulse(healthy) => {
                    last_pulse = Instant::now();
                    if state.metrics.telemetry != healthy {
                        state.metrics.telemetry = healthy;
                        state.publish()?;
                    }
                }
                Command::Reverse(id) => {
                    state.policy.reverse(id, now());
                    state.publish()?;
                }
            }
        }
        state.expire()?;
        if ready(scan) {
            if let Some((seq, evidence)) = worker
                .receive()
                .map_err(|e| format!("HearthGate worker reply: {e}"))?
            {
                worker.accepted = state.complete(seq, evidence)?;
            } else if worker.warm {
                state.metrics.warm = true;
                state.publish()?;
                notify.send(b"READY=1\nSTATUS=HearthGate active")?;
                last_publish = Instant::now();
            }
        }
        for (pos, event) in events.iter().enumerate() {
            if ready(event) {
                let Some(&index) = active_indices.get(pos) else {
                    continue;
                };
                // Drain consecutive out-of-scope mount/filesystem events quickly so
                // system binary executions on shared mounts are answered in <5 us
                // without waiting for extra poll iterations.
                for _ in 0..32 {
                    state.expire()?;
                    let Some(item) = state
                        .groups
                        .get(index)
                        .ok_or("missing gate group")?
                        .read()?
                    else {
                        break;
                    };
                    if state.accept(index, item)? {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(seq: u64, opened: Instant) -> Result<Pending> {
        let file = fs::File::open(std::env::current_exe()?)?;
        let stamp = Stamp::read(&file)?;
        Ok(Pending {
            seq,
            index: 0,
            event: Review {
                uid: 1200,
                pid: 42,
                dev: stamp.dev,
                ino: stamp.ino,
                ts_ns: now(),
            },
            stamp,
            request: Request {
                file,
                opened,
                tid: 1,
            },
        })
    }

    fn fixture() -> Result<(Watch, OwnedFd, OwnedFd)> {
        let (parent, other) = ipc::gate::channel()?;
        nonblocking(&parent)?;
        let (fd, replies) = ipc::gate::channel()?;
        let group = Group {
            uid: 1200,
            mode: Mode::Enforce,
            fd: Some(fd),
            mount_scoped: false,
            roots: Vec::new(),
            root_devs: Vec::new(),
        };
        let state = Watch {
            parent,
            groups: vec![group],
            policy: policy::Policy::default(),
            lost_findings: BTreeSet::new(),
            metrics: Snapshot {
                telemetry: true,
                ..Default::default()
            },
            queue: VecDeque::new(),
            serial: 0,
            publish_drops: 0,
        };
        Ok((state, other, replies))
    }

    #[test]
    fn a_queued_healthy_pulse_cannot_outlive_its_sender() -> Result<()> {
        let (host, gate) = ipc::gate::channel()?;
        ipc::send(&host, &serde_json::to_vec(&Command::Pulse(true))?, None)?;
        drop(host);
        let mut control = watch(&gate);
        // SAFETY: poll updates one initialized descriptor.
        assert_eq!(unsafe { libc::poll(&mut control, 1, 0) }, 1);
        assert_ne!(control.revents & libc::POLLIN, 0);
        assert!(check_control(&control).is_err());
        Ok(())
    }

    #[test]
    fn dropped_findings_demote_heuristics_for_one_account_until_restart() -> Result<()> {
        let (mut state, _unread, _replies) = fixture()?;
        let event = pending(1, Instant::now())?.event;
        // Leave the peer unread and fill the real nonblocking socket.
        // Stop as soon as the first report would block.
        assert!(state.telemetry_for(event.uid));
        for _ in 0..8192 {
            state.report(event, 2, false)?;
            if !state.telemetry_for(event.uid) {
                break;
            }
        }
        assert_eq!(state.count(event.uid).overflows, 1);
        state.metrics.telemetry = false;
        assert!(!state.telemetry_for(1201));
        state.metrics.telemetry = true;
        assert!(state.telemetry_for(1201));
        let healthy = state.telemetry_for(event.uid);
        assert!(!healthy);
        for dual in [false, true] {
            let high = Evidence::High {
                rule: [1; 32],
                content: [2; 32],
                dual,
            };
            assert!(
                state
                    .policy
                    .decide(event, Mode::Enforce, healthy, high)
                    .demoted
            );
        }
        assert!(
            state
                .policy
                .decide(event, Mode::Enforce, healthy, Evidence::TestSignature)
                .deny
        );
        Ok(())
    }

    #[test]
    fn hung_scanner_releases_every_waiter_and_late_results_do_not_transfer() -> Result<()> {
        let (mut state, _other, replies) = fixture()?;
        for seq in 1..=MAX_PENDING {
            state
                .queue
                .push_back(pending(seq as u64, Instant::now() - LIMIT)?);
        }
        state.expire()?;
        assert_eq!(state.count(1200).timeouts, MAX_PENDING as u64);
        assert_eq!(state.count(1200).incomplete, MAX_PENDING as u64);
        assert_eq!(state.count(1200).denied, 0);
        assert!(state.queue.is_empty());
        state.queue.push_back(pending(100, Instant::now())?);
        assert_eq!(state.complete(1, Evidence::TestSignature)?, 0);
        assert_eq!(state.queue.len(), 1);
        // The second event cannot be attributed to an enrolled caller.
        assert_eq!(state.complete(100, Evidence::TestSignature)?, 0);
        assert_eq!(state.count(1200).denied, 0);
        assert_eq!(state.count(1200).incomplete, (MAX_PENDING + 1) as u64);
        nonblocking(&replies)?;
        for _ in 0..=MAX_PENDING {
            let (bytes, _) = ipc::receive(&replies, false)?;
            assert_eq!(
                bytes.get(4..),
                Some(libc::FAN_ALLOW.to_ne_bytes().as_slice())
            );
        }
        Ok(())
    }

    #[test]
    fn v2_039_post_scan_stamp_change_keeps_positive_deny_and_invalidates_clear() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        // SAFETY: Linux UID/PID queries have no preconditions.
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        if !hearth_abi::is_user_uid(uid) || pid <= 1 {
            return Ok(());
        }
        let path = std::env::temp_dir().join(format!("hearth-gate-toctou-{pid}-{}", now()));
        fs::write(&path, b"payload")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        let (parent, _other) = ipc::gate::channel()?;
        nonblocking(&parent)?;
        let (fd, replies) = ipc::gate::channel()?;
        nonblocking(&replies)?;
        let mut state = Watch {
            parent,
            groups: vec![Group {
                uid,
                mode: Mode::Enforce,
                fd: Some(fd),
                mount_scoped: false,
                roots: Vec::new(),
                root_devs: Vec::new(),
            }],
            policy: policy::Policy::default(),
            lost_findings: BTreeSet::new(),
            metrics: Snapshot {
                warm: true,
                telemetry: true,
                ..Default::default()
            },
            queue: VecDeque::new(),
            serial: 0,
            publish_drops: 0,
        };

        let mk_pending = |seq: u64, f: fs::File, stamp: Stamp| Pending {
            seq,
            index: 0,
            event: Review {
                uid,
                pid,
                dev: stamp.dev,
                ino: stamp.ino,
                ts_ns: now(),
            },
            stamp,
            request: Request {
                file: f,
                opened: Instant::now(),
                tid: pid as i32,
            },
        };

        // 1. Mid-scan chmod must NOT downgrade Evidence::High -> FAN_ALLOW.
        let f1 = fs::File::open(&path)?;
        let s1 = Stamp::read(&f1)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        state.queue.push_back(mk_pending(1, f1, s1));
        let high = Evidence::High {
            rule: [7; 32],
            content: [9; 32],
            dual: true,
        };
        assert_eq!(state.complete(1, high)?, 0);
        let (bytes, _) = ipc::receive(&replies, false)?;
        assert_eq!(
            bytes.get(4..),
            Some(libc::FAN_DENY.to_ne_bytes().as_slice()),
            "positive verdict must still FAN_DENY even after chmod/ctime change"
        );
        assert_eq!(state.count(uid).denied, 1);

        // 2. Mid-scan chmod MUST invalidate Evidence::Clear (no caching!).
        let f2 = fs::File::open(&path)?;
        let s2 = Stamp::read(&f2)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        state.queue.push_back(mk_pending(2, f2, s2));
        assert_eq!(
            state.complete(2, Evidence::Clear)?,
            0,
            "modified file must never be cached as Clear"
        );
        let (bytes2, _) = ipc::receive(&replies, false)?;
        assert_eq!(
            bytes2.get(4..),
            Some(libc::FAN_ALLOW.to_ne_bytes().as_slice())
        );
        assert_eq!(state.count(uid).incomplete, 1);

        // 3. >16 MiB file is accepted into the scan queue (not excluded with FAN_ALLOW).
        let big = std::env::temp_dir().join(format!("hearth-gate-big-{pid}-{}", now()));
        let f_big = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&big)?;
        f_big.set_len(17 * 1024 * 1024)?;
        let f_big_ro = fs::File::open(&big)?;
        state.accept(
            0,
            Request {
                file: f_big_ro,
                opened: Instant::now(),
                tid: pid as i32,
            },
        )?;
        assert_eq!(state.queue.len(), 1, ">16 MiB file must be queued for worker");
        assert_eq!(state.count(uid).excluded, 0);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&big);
        Ok(())
    }

    #[test]
    fn rv_b_07_and_08_mount_scoped_filters_post_startup_subdirs_and_degrade_marks_snapshot()
    -> Result<()> {
        // SAFETY: Linux UID/PID queries have no preconditions.
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        if !hearth_abi::is_user_uid(uid) || pid <= 1 {
            return Ok(());
        }
        let base = std::env::temp_dir().join(format!("hearth-gate-rvb07-{pid}-{}", now()));
        let watched_root = base.join("Downloads");
        let sibling_dir = base.join("Downloads2");
        let deep_post_startup = watched_root.join("new1/new2/new3/new4/new5");
        fs::create_dir_all(&watched_root)?;
        fs::create_dir_all(&sibling_dir)?;

        let (parent, _other) = ipc::gate::channel()?;
        nonblocking(&parent)?;
        let (fd, replies) = ipc::gate::channel()?;
        nonblocking(&replies)?;

        let canonical_root = fs::canonicalize(&watched_root)?
            .to_string_lossy()
            .into_owned();
        let mut state = Watch {
            parent,
            groups: vec![Group {
                uid,
                mode: Mode::Enforce,
                fd: Some(fd),
                mount_scoped: true,
                roots: vec![canonical_root],
                root_devs: Vec::new(),
            }],
            policy: policy::Policy::default(),
            lost_findings: BTreeSet::new(),
            metrics: Snapshot {
                warm: true,
                telemetry: true,
                ..Default::default()
            },
            queue: VecDeque::new(),
            serial: 0,
            publish_drops: 0,
        };

        // Create deeply nested subdirectory AFTER Watch startup!
        fs::create_dir_all(&deep_post_startup)?;
        let inside_file = deep_post_startup.join("drop.bin");
        let sibling_file = sibling_dir.join("benign.bin");
        fs::write(&inside_file, b"#!/bin/sh\necho hi\n")?;
        fs::write(&sibling_file, b"#!/bin/sh\necho ok\n")?;

        // 1. Out-of-scope sibling prefix is fast-allowed without queueing or incrementing excluded.
        let handled_outside = state.accept(
            0,
            Request {
                file: fs::File::open(&sibling_file)?,
                opened: Instant::now(),
                tid: pid as i32,
            },
        )?;
        assert!(!handled_outside);
        assert!(state.queue.is_empty());
        assert_eq!(state.count(uid).excluded, 0);
        let (reply_out, _) = ipc::receive(&replies, false)?;
        assert_eq!(
            reply_out.get(4..),
            Some(libc::FAN_ALLOW.to_ne_bytes().as_slice())
        );

        // 2. Post-startup 5-level nested subdirectory file IS caught and queued for scanning!
        let handled_inside = state.accept(
            0,
            Request {
                file: fs::File::open(&inside_file)?,
                opened: Instant::now(),
                tid: pid as i32,
            },
        )?;
        assert!(handled_inside);
        assert_eq!(state.queue.len(), 1);

        // 3. RV-B-08: degrade_uid permanently marks uid in Snapshot.degraded_uids,
        //    releases queued waits, and closes group.fd.
        let mut monitor = scope::test_empty_monitor()?;
        state.degrade_uid(uid, &mut monitor);
        assert!(state.metrics.degraded_uids.contains(&uid));
        assert!(state.groups.first().is_some_and(|g| g.fd.is_none()));
        assert!(state.queue.is_empty());
        let (reply_rel, _) = ipc::receive(&replies, false)?;
        assert_eq!(
            reply_rel.get(4..),
            Some(libc::FAN_ALLOW.to_ne_bytes().as_slice())
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn h4_publish_handles_would_block_without_aborting() -> Result<()> {
        let (mut state, _other, _replies) = fixture()?;
        let mut saw_drop = false;
        for _ in 0..4096 {
            let before = state.publish_drops;
            // MUST return Ok(()) even when the nonblocking SEQPACKET socketpair fills up.
            state.publish()?;
            if state.publish_drops > before {
                saw_drop = true;
                break;
            }
        }
        assert!(saw_drop, "expected publish() to hit WouldBlock and record a drop");
        assert!(state.publish_drops >= 1);
        Ok(())
    }
}

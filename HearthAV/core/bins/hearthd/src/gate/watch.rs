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
const MAX_SCAN_BYTES: u64 = 16 * 1024 * 1024;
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
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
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
}

impl Watch {
    fn count(&mut self, uid: u32) -> &mut Counters {
        self.metrics.counters.entry(uid).or_default()
    }

    fn accept(&mut self, index: usize, request: Request) -> Result<()> {
        let group = self.groups.get(index).ok_or("invalid gate group")?;
        let uid = group.uid;
        let (stamp, pid) = match (Stamp::read(&request.file), request.actor(uid)) {
            (Ok(stamp), Ok(Some(pid))) if stamp.uid == uid => (stamp, pid),
            (Ok(_), Ok(_)) => {
                // Never submit a root/system-owned file or another account's
                // request to the scanner. PID 1 and set-ID callers bypass too.
                request.answer(group, false)?;
                self.count(uid).excluded += 1;
                return Ok(());
            }
            _ => {
                request.answer(group, false)?;
                self.count(uid).incomplete += 1;
                return Ok(());
            }
        };
        if stamp.size > MAX_SCAN_BYTES {
            // Files above the 16 MiB scanner budget are intentionally excluded
            // rather than recorded as fatal incomplete scan errors.
            request.answer(group, false)?;
            self.count(uid).excluded += 1;
            return Ok(());
        }
        if !self.metrics.warm || self.queue.len() >= MAX_PENDING {
            request.answer(group, false)?;
            if self.metrics.warm {
                self.count(uid).overflows += 1;
            }
            self.count(uid).incomplete += 1;
            return Ok(());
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
        Ok(())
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
        // Any missing, mutable or late observation is incomplete, even if
        // the worker found a match. Never cache a timeout as a clean scan.
        let unchanged = result.is_some()
            && request.opened.elapsed() < LIMIT
            && Stamp::read(&request.file).is_ok_and(|s| s == stamp)
            && request.actor(uid).is_ok_and(|pid| pid == Some(event.pid));
        let evidence = result
            .filter(|_| unchanged && event.ts_ns != 0)
            .unwrap_or(Evidence::Incomplete);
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
        Ok(if evidence == Evidence::Clear { seq } else { 0 })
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
        ipc::send(&self.parent, &data, None)?;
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
        .accounts
        .keys()
        .map(|&uid| (uid, Counters::default()))
        .collect();
    let (monitor, groups) =
        scope::prepare(&cfg).map_err(|e| format!("HearthGate directory enrollment: {e}"))?;
    let mut state = Watch {
        parent,
        groups,
        policy: policy::Policy::default(),
        lost_findings: BTreeSet::new(),
        metrics: Snapshot {
            counters,
            telemetry: healthy,
            ..Default::default()
        },
        queue: VecDeque::new(),
        serial: 0,
    };
    let mut worker = Worker::launch().map_err(|e| format!("HearthGate worker launch: {e}"))?;
    let mut last_pulse = Instant::now();
    let mut last_publish = Instant::now();
    let mut fds = Vec::with_capacity(3 + state.groups.len());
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
        fds.extend([
            watch(monitor.fd()),
            watch(&state.parent),
            watch(&worker.fd),
        ]);
        fds.extend(state.groups.iter().map(|g| watch(&g.fd)));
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
            scope::stable(&monitor)?;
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
        for (index, event) in events.iter().enumerate() {
            if ready(event) {
                state.expire()?;
                if let Some(item) = state
                    .groups
                    .get(index)
                    .ok_or("missing gate group")?
                    .read()?
                {
                    state.accept(index, item)?;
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
            fd,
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
}

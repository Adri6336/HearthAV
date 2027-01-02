// SPDX-License-Identifier: GPL-2.0-only
//! One writer owns all live state. Desktop peers cannot issue control commands.
use super::*;
#[path = "analysis.rs"]
mod analysis;
#[path = "applications.rs"]
mod applications;
#[path = "defenses.rs"]
mod defenses;
#[path = "delivery.rs"]
mod delivery;
#[path = "gate.rs"]
mod gate;
#[path = "managed.rs"]
mod managed;
#[path = "mesh_orch.rs"]
mod mesh_orch;
#[path = "readiness.rs"]
mod readiness;
#[path = "wall.rs"]
mod wall;
#[path = "zones.rs"]
mod zones;
use applications::Applications;
use hearth_bpf::Plane;
use hearth_ipc::{self as ipc, Listener, ROOT, STATE};
use hearth_ledger::Ledger;
use hearth_netlink::Firewall;
use hearth_policy::{Policy, Profile};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zones::Zone;

/// Strict allowlist of privileged HearthAV service binaries eligible for
/// kernel `protected_pids` signal/ptrace protection. World-invocable CLI
/// binaries (`hearth-ctl`, `hearth-sandbox`) are deliberately excluded so
/// unprivileged users cannot exhaust the 32-slot map.
fn is_trusted_sibling_service(path: &str) -> bool {
    matches!(
        path,
        "/usr/lib/hearthav-core/hearthd"
            | "/usr/lib/hearthav-core/hearth-scan-worker"
            | "/usr/lib/hearthav-core/hearth-feedd"
            | "/usr/lib/hearthav-core/hearth-gate"
            | "/usr/lib/hearthav-core/hearth-recovery"
            | "/usr/lib/hearthav-core/hearth-desk"
            | "/usr/lib/hearthav/hearth-engine"
            | "/usr/lib/hearthav/hearth-shield"
            | "/usr/lib/hearthav/hearthav"
    )
}

fn is_eligible_sibling_exec(uid: u32, path: &str) -> bool {
    uid < 1000 && is_trusted_sibling_service(path)
}

struct TelemetrySaturation {
    uid: u32,
    pid: u32,
    ts: u64,
    lineage: u64,
}

fn telemetry_saturation_frame(frame: &[u8; 128]) -> Option<TelemetrySaturation> {
    let u32_at = |off: usize| -> Option<u32> {
        let bytes: [u8; 4] = frame.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    };
    let u64_at = |off: usize| -> Option<u64> {
        let bytes: [u8; 8] = frame.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    };
    let kind = u32_at(60)?;
    let reason = u32_at(124)?;
    if kind != hearth_abi::Kind::Loss as u32 || reason != hearth_abi::Reason::SelfDefense as u32 {
        return None;
    }
    let ts = u64_at(0)?;
    let start = u64_at(8)?;
    let ino = u64_at(32)?;
    let pid = u32_at(48)?;
    let uid = u32_at(68)?;
    if ts == 0 || !hearth_abi::is_user_uid(uid) {
        return None;
    }
    // UID-scoped bucket saturation emits pid == 0, ino == 0, start == 0 so
    // userspace Space-Saving FloodAttributor identifies the true heavy hitters
    // rather than framing an innocent task.
    let lineage = if pid == 0 {
        if ino != 0 || start != 0 {
            return None;
        }
        0
    } else {
        if start == 0 || pid > i32::MAX as u32 {
            return None;
        }
        if ino != 0 {
            ino
        } else {
            start ^ (u64::from(pid) << 32)
        }
    };
    Some(TelemetrySaturation {
        uid,
        pid,
        ts,
        lineage,
    })
}

/// Dispatch all 8 `hearth_fusion::mesh::CueKind` variants into `HearthWall`,
/// `Pipeline`, and desktop monitor notices without discarding any cue (QS-1C).
fn apply_mesh_cues(
    wall: &mut wall::Wall,
    pipeline: &mut Pipeline,
    mut push_desktop: impl FnMut(Option<u32>, &str, u32),
    uid: Option<u32>,
    lineage: u64,
    verdict: &hearth_fusion::mesh::MeshVerdict,
    now_ns: u64,
) -> usize {
    use hearth_fusion::mesh::CueKind;
    let mut dispatched = 0usize;
    if verdict.learning_frozen {
        pipeline.suspend_learning();
    }
    for cue in &verdict.cues {
        let cue_ts = if cue.ts_ns > 0 { cue.ts_ns } else { now_ns };
        let cue_lineage = if cue.target_lineage != 0 {
            cue.target_lineage
        } else {
            lineage
        };
        match cue.kind {
            CueKind::WallEgressScrutiny => {
                if let Some(id) = uid {
                    wall.apply_mesh_scrutiny(id, cue.target_pid, cue_lineage, cue_ts);
                }
                dispatched += 1;
            }
            CueKind::WallEgressHold => {
                if let Some(id) = uid {
                    wall.apply_mesh_egress_hold(id, cue.target_pid, cue_lineage, cue_ts);
                }
                dispatched += 1;
            }
            CueKind::WallWatchIoc => {
                if let Some(id) = uid {
                    wall.apply_mesh_watch_ioc_for_uid(id, cue.target_peer, cue_ts);
                } else {
                    wall.apply_mesh_watch_ioc(cue.target_peer, cue_ts);
                }
                dispatched += 1;
            }
            CueKind::FreezeLearners => {
                pipeline.suspend_learning();
                dispatched += 1;
            }
            CueKind::MemInspect
            | CueKind::ProbeScan
            | CueKind::DeepProbe
            | CueKind::ImmunePreShadow
            | CueKind::DeceptionArmLure => {
                push_desktop(uid, cue.kind.as_str(), cue.target_pid);
                dispatched += 1;
            }
        }
    }
    dispatched
}

fn transition_deadline(start: u64, end: u64, t: u64) -> Result<u64> {
    if t < start || end.saturating_sub(t) < 2 || end.saturating_sub(start) > 120 {
        return Err("expired transition".into());
    }
    Ok(end.checked_mul(1_000_000_000).ok_or("invalid deadline")?)
}

fn missing_tasks(
    tasks: Vec<u32>,
    visible: bool,
    exists: impl Fn(u32) -> io::Result<bool>,
) -> Option<BTreeSet<u32>> {
    if !visible {
        return None;
    }
    let mut missing = BTreeSet::new();
    for pid in tasks {
        if !exists(pid).ok()? {
            missing.insert(pid);
        }
    }
    Some(missing)
}

/// Only consecutive comparable samples can indicate a persistent discrepancy.
fn repeated_missing(previous: &mut BTreeSet<u32>, sample: Option<BTreeSet<u32>>) -> Option<usize> {
    let count = sample
        .as_ref()
        .map(|ids| ids.intersection(previous).count());
    *previous = sample.unwrap_or_default();
    count
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}
fn now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is also the Python desktop's freshness reference.
    // SAFETY: ts is writable and initialized by the kernel on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0
        || ts.tv_sec < 0
        || ts.tv_nsec < 0
    {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

struct PrivilegedAudit {
    uid: u32,
    pid: u32,
    start: u64,
    ts: u64,
    kind: &'static str,
}

fn privileged_audit_frame(frame: &[u8; 128]) -> Option<PrivilegedAudit> {
    let event = hearth_abi::Event::parse_privileged(frame).ok()?;
    if event.reason != hearth_abi::Reason::None {
        return None;
    }
    let kind = match (event.kind, event.class) {
        (hearth_abi::Kind::Exec, hearth_abi::Class::MemfdExec) => "memfd_exec",
        (hearth_abi::Kind::Exec, hearth_abi::Class::UserExec) => "volatile_exec",
        (hearth_abi::Kind::Memfd, hearth_abi::Class::Other) => "memfd_create",
        (hearth_abi::Kind::Ptrace, hearth_abi::Class::Other) => "ptrace",
        (hearth_abi::Kind::VmWritev, hearth_abi::Class::Other) => "process_vm_writev",
        (hearth_abi::Kind::IoUring, hearth_abi::Class::Other) => "io_uring_setup",
        (hearth_abi::Kind::Module, hearth_abi::Class::Other) => "kernel_module",
        _ => return None,
    };
    Some(PrivilegedAudit {
        uid: event.uid,
        pid: event.pid,
        start: event.start,
        ts: event.ts,
        kind,
    })
}

struct TokenBucket {
    tokens: u32,
    last_refill: Instant,
    suppressed: u64,
}

/// Per-UID token bucket bounding synchronous SQLITE_SYNC_FULL ledger writes so
/// a forked-lineage denial storm cannot stall the daemon past WatchdogSec.
struct LedgerLimiter {
    buckets: BTreeMap<u32, TokenBucket>,
    evicted: u64,
}

impl LedgerLimiter {
    const BURST: u32 = 32;
    const REFILL_PER_SEC: u32 = 16;
    const MAX_BUCKETS: usize = 128;

    fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            evicted: 0,
        }
    }

    // Flush independently of the next event, including accounts gone quiet.
    fn flush(&mut self, mut record: impl FnMut(Option<u32>, u64)) {
        if self.evicted != 0 {
            record(None, std::mem::take(&mut self.evicted));
        }
        for (&uid, bucket) in &mut self.buckets {
            if bucket.suppressed != 0 {
                record(Some(uid), std::mem::take(&mut bucket.suppressed));
            }
        }
    }

    fn allow(&mut self, uid: u32, at: Instant) -> (bool, u64) {
        if !self.buckets.contains_key(&uid) && self.buckets.len() >= Self::MAX_BUCKETS {
            let oldest = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_refill)
                .map(|(&k, _)| k);
            if let Some(k) = oldest {
                if let Some(bucket) = self.buckets.remove(&k) {
                    self.evicted = self.evicted.saturating_add(bucket.suppressed);
                }
            }
        }
        let bucket = self.buckets.entry(uid).or_insert(TokenBucket {
            tokens: Self::BURST,
            last_refill: at,
            suppressed: 0,
        });
        let elapsed_ms = at.saturating_duration_since(bucket.last_refill).as_millis();
        let added = ((elapsed_ms.saturating_mul(u128::from(Self::REFILL_PER_SEC))) / 1000)
            .min(u128::from(Self::BURST)) as u32;
        if added > 0 {
            bucket.tokens = bucket.tokens.saturating_add(added).min(Self::BURST);
            bucket.last_refill = at;
        }
        if bucket.tokens > 0 {
            bucket.tokens -= 1;
            let flushed = std::mem::take(&mut bucket.suppressed);
            (true, flushed)
        } else {
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            (false, 0)
        }
    }
}

/// Bounded per-process and per-UID short-lived execution and network-burst
/// tracker feeding `hearth_fusion::Context` predicates for AI-speed APTs.
#[derive(Default)]
struct BehaviorTracker {
    fork_ts: BTreeMap<(u32, u64), u64>,
    active_execs: BTreeMap<(u32, u64), (u32, u64, u64)>,
    short_lived_by_parent: BTreeMap<(u32, u64), VecDeque<u64>>,
    execs_by_uid: BTreeMap<u32, VecDeque<u64>>,
    net_by_proc: BTreeMap<(u32, u64), VecDeque<u64>>,
    net_by_uid: BTreeMap<u32, VecDeque<u64>>,
}

impl BehaviorTracker {
    const SHORT_LIFETIME_NS: u64 = 2_000_000_000;
    const EPHEMERAL_WINDOW_NS: u64 = 10_000_000_000;
    const RAPID_EXEC_WINDOW_NS: u64 = 5_000_000_000;
    const FORK_TO_EXEC_NS: u64 = 50_000_000;
    const NET_BURST_WINDOW_NS: u64 = 5_000_000_000;
    const SHORT_CHILDREN_THRESHOLD: usize = 15;
    const RAPID_UID_EXEC_THRESHOLD: usize = 24;
    const PROC_NET_BURST_THRESHOLD: usize = 60;
    const UID_NET_BURST_THRESHOLD: usize = 120;
    const MAX_ACTIVE_EXECS: usize = 2048;
    const MAX_TRACKED_PROCS: usize = 512;
    const MAX_TRACKED_UIDS: usize = 64;
    const MAX_QUEUE_LEN: usize = 256;

    fn prune_window(queue: &mut VecDeque<u64>, now: u64, window: u64) {
        while queue
            .front()
            .is_some_and(|&t| now.saturating_sub(t) > window)
        {
            queue.pop_front();
        }
    }

    fn record_timestamp(queue: &mut VecDeque<u64>, now: u64, window: u64) -> usize {
        Self::prune_window(queue, now, window);
        if queue.len() >= Self::MAX_QUEUE_LEN {
            queue.pop_front();
        }
        queue.push_back(now);
        queue.len()
    }

    fn observe(&mut self, frame: &[u8; 128]) -> (bool, bool) {
        use hearth_abi::{Event, Kind, Reason};
        // Use the same validation as the fusion pipeline before mutating
        // any context shared with subsequent observations.
        let Ok(Event {
            ts,
            start,
            pstart,
            pid,
            ppid,
            kind,
            uid,
            reason,
            ..
        }) = Event::decode(frame)
        else {
            return (false, false);
        };
        // Packet verdicts supplement a send already counted on the socket
        // path. The priority ring may deliver either record first.
        if matches!(reason, Reason::PacketDenied | Reason::PacketShadow) || ts == 0 || pid == 0 {
            return (false, false);
        }

        let mut ephemeral_exec = false;
        let mut network_burst = false;

        match kind {
            Kind::Fork if reason == Reason::None => {
                if !self.fork_ts.contains_key(&(pid, start))
                    && self.fork_ts.len() >= Self::MAX_ACTIVE_EXECS
                {
                    self.fork_ts.pop_first();
                }
                self.fork_ts.insert((pid, start), ts);
            }
            Kind::Exec if reason == Reason::None => {
                let fast_fork_exec = self
                    .fork_ts
                    .remove(&(pid, start))
                    .is_some_and(|ft| ts.saturating_sub(ft) <= Self::FORK_TO_EXEC_NS);
                if !self.active_execs.contains_key(&(pid, start))
                    && self.active_execs.len() >= Self::MAX_ACTIVE_EXECS
                {
                    self.active_execs.pop_first();
                }
                self.active_execs.insert((pid, start), (ppid, pstart, ts));

                if let Some(exits) = self.short_lived_by_parent.get_mut(&(ppid, pstart)) {
                    Self::prune_window(exits, ts, Self::EPHEMERAL_WINDOW_NS);
                    if exits.len() >= Self::SHORT_CHILDREN_THRESHOLD {
                        ephemeral_exec = true;
                    }
                }

                if !self.execs_by_uid.contains_key(&uid)
                    && self.execs_by_uid.len() >= Self::MAX_TRACKED_UIDS
                {
                    self.execs_by_uid.pop_first();
                }
                let uid_execs = self.execs_by_uid.entry(uid).or_default();
                let count = Self::record_timestamp(uid_execs, ts, Self::RAPID_EXEC_WINDOW_NS);
                if (count >= Self::RAPID_UID_EXEC_THRESHOLD && fast_fork_exec)
                    || count >= Self::RAPID_UID_EXEC_THRESHOLD * 2
                {
                    ephemeral_exec = true;
                }
            }
            Kind::Exit if reason == Reason::None => {
                self.fork_ts.remove(&(pid, start));
                if let Some((parent_pid, parent_start, exec_ts)) =
                    self.active_execs.remove(&(pid, start))
                {
                    if ts.saturating_sub(exec_ts) <= Self::SHORT_LIFETIME_NS {
                        if !self
                            .short_lived_by_parent
                            .contains_key(&(parent_pid, parent_start))
                            && self.short_lived_by_parent.len() >= Self::MAX_TRACKED_PROCS
                        {
                            self.short_lived_by_parent.pop_first();
                        }
                        let exits = self
                            .short_lived_by_parent
                            .entry((parent_pid, parent_start))
                            .or_default();
                        Self::record_timestamp(exits, ts, Self::EPHEMERAL_WINDOW_NS);
                    }
                }
                self.net_by_proc.remove(&(pid, start));
            }
            Kind::Connect | Kind::Sendmsg => {
                if !self.net_by_proc.contains_key(&(pid, start))
                    && self.net_by_proc.len() >= Self::MAX_TRACKED_PROCS
                {
                    self.net_by_proc.pop_first();
                }
                let proc_net = self.net_by_proc.entry((pid, start)).or_default();
                if Self::record_timestamp(proc_net, ts, Self::NET_BURST_WINDOW_NS)
                    >= Self::PROC_NET_BURST_THRESHOLD
                {
                    network_burst = true;
                }
                if kind == Kind::Connect {
                    if !self.net_by_uid.contains_key(&uid)
                        && self.net_by_uid.len() >= Self::MAX_TRACKED_UIDS
                    {
                        self.net_by_uid.pop_first();
                    }
                    let uid_net = self.net_by_uid.entry(uid).or_default();
                    if Self::record_timestamp(uid_net, ts, Self::NET_BURST_WINDOW_NS)
                        >= Self::UID_NET_BURST_THRESHOLD
                    {
                        network_burst = true;
                    }
                }
            }
            _ => (),
        }

        (ephemeral_exec, network_burst)
    }
}
fn config(name: &str) -> Result<Option<String>> {
    config_limit(name, 4096)
}
fn config_limit(name: &str, limit: u64) -> Result<Option<String>> {
    let path = Path::new("/etc/hearthd").join(name);
    Ok(root_text(&path, limit, false)?.map(|s| s.trim().to_owned()))
}
fn root_text(path: &Path, limit: u64, fresh: bool) -> Result<Option<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let m = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => r?,
    };
    ipc::check_dir(path.parent().ok_or("missing parent")?, 0)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > limit {
        return Err("untrusted configuration".into());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let pinned = file.metadata()?;
    if pinned.ino() != m.ino()
        || pinned.dev() != m.dev()
        || pinned.nlink() != 1
        || !pinned.is_file()
        || pinned.uid() != 0
        || pinned.mode() & 0o022 != 0
    {
        return Err("untrusted configuration".into());
    }
    let mut content = String::new();
    if Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_string(&mut content)? as u64
        > limit
    {
        return Err("oversize configuration".into());
    }
    if fresh
        && (pinned.mode() & 0o7777 != 0o644
            || pinned.modified()?.elapsed()? > Duration::from_secs(30))
    {
        return Err("watchdog approval missing or expired".into());
    }
    Ok(Some(content))
}
fn enroll(raw: &str) -> Result<Vec<u32>> {
    let mut uids = Vec::new();
    for token in raw.split_whitespace() {
        let uid = token.parse::<u32>()?;
        if !(1000..65534).contains(&uid)
            || uid.to_string() != token
            || uids.contains(&uid)
            || uids.len() >= 64
        {
            return Err("invalid enrollment".into());
        }
        uids.push(uid);
    }
    if uids.is_empty() {
        return Err("empty enrollment".into());
    }
    Ok(uids)
}
struct Desktop {
    reports: delivery::Reports,
    listener: Listener,
    extended: Listener,
    v3: Listener,
    wall_cues: Listener,
    notices: defenses::Notices,
    apps: Listener,
    serial: u64,
    shadow_count: u64,
    latest: Option<Value>,
    rows: VecDeque<(u64, String, u32, u64)>,
    urgent_push: bool,
}
impl Desktop {
    fn push(&mut self, rule: &str, pid: u32) {
        if rule.starts_with("cue.") || rule.starts_with("mesh.r3_") || rule.starts_with("mesh.r4_") {
            self.urgent_push = true;
        }
        if defenses::separate(rule) {
            self.notices.push(rule, pid, now());
            return;
        }
        if matches!(rule, "fw.shadow" | "fusion.suspicion") {
            return;
        }
        if self.rows.len() >= 256 {
            if let Some((serial, rule, ..)) = self.rows.pop_front() {
                self.reports.evict(serial, &rule);
            }
        }
        self.serial += 1;
        self.reports.publish(rule);
        self.rows
            .push_back((self.serial, rule.to_owned(), pid, now()));
    }
}
const DEGRADED_RECOVERY: Duration = Duration::from_secs(120);

struct Host {
    wall: wall::Wall,
    gate: gate::Gate,
    delivery: delivery::Queue,
    managed: Option<String>,
    degraded: bool,
    degraded_at: Option<Instant>,
    ledger_degraded: bool,
    plane: Option<Plane>,
    file_policies: BTreeSet<u32>,
    apps: Applications,
    zones: BTreeMap<u32, Zone>,
    firewall: Option<Firewall>,
    ledger: Ledger,
    clients: BTreeMap<u32, Desktop>,
    pending: Option<String>,
    syncing: bool,
    staged: Option<Vec<u8>>,
    shadow_until: Option<Instant>,
    gen: u64,
    retained: bool,
    apps_warned: bool,
    coverage: &'static str,
    protected_siblings: BTreeMap<u32, u64>,
    mesh_quarantines: mesh_orch::MeshQuarantines,
}
impl Host {
    fn register_sibling_pid(&mut self, pid: u32, start_boottime: u64) {
        if pid <= 1 || start_boottime == 0 || self.protected_siblings.len() >= 32 {
            return;
        }
        if self.protected_siblings.get(&pid) == Some(&start_boottime) {
            return;
        }
        if let Some(plane) = self.plane.as_ref() {
            if plane.protect_sibling_pid(pid, start_boottime).is_ok() {
                self.protected_siblings.insert(pid, start_boottime);
            }
        }
    }

    fn unregister_sibling_pid(&mut self, pid: u32, start_boottime: u64) {
        let should_remove = self
            .protected_siblings
            .get(&pid)
            .is_some_and(|&s| start_boottime == 0 || s == start_boottime);
        if !should_remove {
            return;
        }
        self.protected_siblings.remove(&pid);
        if let Some(plane) = self.plane.as_ref() {
            let _ = plane.unprotect_sibling_pid(pid);
        }
    }

    fn sync_protected_siblings(&mut self) {
        use std::os::unix::fs::OpenOptionsExt;
        if self.coverage != "lsm" {
            return;
        }
        // Obtain exact kernel nanosecond start_boottime + real UID via private
        // BPF task iterator (`audit_task_starts`). Never round to 10 ms /proc ticks!
        let Ok(live_tasks) = self
            .plane
            .as_ref()
            .ok_or_else(|| io::Error::other("no plane"))
            .and_then(Plane::task_start_boottimes)
        else {
            return;
        };
        let self_pid = std::process::id();
        for (pid, (start_ns, uid)) in live_tasks {
            if self.protected_siblings.len() >= 32 {
                break;
            }
            if pid <= 1 || pid == self_pid || uid >= 1000 {
                continue;
            }
            // Open /proc/{pid}/exe directly via O_PATH and match its exact inode
            // (dev, ino) against the canonical host root-owned service binary so
            // unprivileged userns+mntns bind mounts cannot spoof a sibling path.
            let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) else {
                continue;
            };
            let Some(exe_str) = exe_link.to_str() else {
                continue;
            };
            if exe_str.ends_with(" (deleted)") || !is_eligible_sibling_exec(uid, exe_str) {
                continue;
            }
            let Ok(proc_exe) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open(format!("/proc/{pid}/exe"))
            else {
                continue;
            };
            let (Ok(proc_st), Ok(host_st)) = (proc_exe.metadata(), fs::metadata(exe_str)) else {
                continue;
            };
            if host_st.uid() != 0
                || (host_st.mode() & 0o022) != 0
                || !host_st.is_file()
                || proc_st.dev() != host_st.dev()
                || proc_st.ino() != host_st.ino()
            {
                continue;
            }
            self.register_sibling_pid(pid, start_ns);
        }
    }
    // Enter degraded mode and record the fault timestamp so health can recover
    // after DEGRADED_RECOVERY elapses with zero new drops or faults.
    pub(super) fn mark_degraded(&mut self) {
        self.degraded = true;
        self.degraded_at = Some(Instant::now());
        self.signal_gate_health();
    }
    fn maybe_recover_degraded(
        &mut self,
        pipeline: &mut Pipeline,
        mesh: &mut hearth_fusion::mesh::MeshEngine,
    ) -> Result<()> {
        if !self.degraded {
            return Ok(());
        }
        if self
            .degraded_at
            .is_none_or(|at| at.elapsed() < DEGRADED_RECOVERY)
        {
            return Ok(());
        }
        if self.ledger_degraded {
            if self.ledger.verify().is_err() {
                self.degraded_at = Some(Instant::now());
                return Ok(());
            }
            self.ledger_degraded = false;
        }
        self.degraded = false;
        self.degraded_at = None;
        mesh.resume_learning();
        if !mesh.learning_frozen() {
            pipeline.resume_learning();
        }
        self.signal_gate_health();
        self.sync_wall()?;
        Ok(())
    }
    fn degrade_ledger(&mut self) {
        self.mark_degraded();
        if !self.ledger_degraded {
            self.ledger_degraded = true;
            for d in self.clients.values_mut() {
                d.push("coverage.ledger", 0);
            }
        }
    }
    fn record_ledger(&mut self, action: &str, body: Value) -> bool {
        if self.ledger.add(action, body).is_err() {
            self.degrade_ledger();
            false
        } else {
            true
        }
    }
    fn record_ledger_limited(
        &mut self,
        limiter: &mut LedgerLimiter,
        uid: u32,
        action: &str,
        body: Value,
    ) -> bool {
        let (allowed, suppressed) = limiter.allow(uid, Instant::now());
        if !allowed {
            return false;
        }
        let mut wrote = false;
        if suppressed > 0 {
            wrote |= self.record_ledger(
                "coverage.rate_limited",
                json!({"uid": uid, "suppressed": suppressed}),
            );
        }
        wrote | self.record_ledger(action, body)
    }
    fn notice(&mut self, rule: &str) -> Result<()> {
        if matches!(
            rule,
            "coverage.invalid_frame"
                | "coverage.udp_reporting"
                | "coverage.journal"
                | "coverage.rules"
                | "coverage.cross_view"
                | "coverage.learning"
                | "coverage.ledger"
                | "fw.tamper"
        ) {
            self.mark_degraded();
        }
        for d in self.clients.values_mut() {
            d.push(rule, 0)
        }
        self.record_ledger(rule, json!({}));
        Ok(())
    }
    fn revision(&self) -> String {
        self.source()
            .map(|p| digest(&p.render()))
            .unwrap_or_else(|| digest("off"))
    }
    fn edit(&mut self, doc: &str) -> Result<String> {
        let current = self.source().cloned().unwrap_or_default();
        self.apply(current.with_settings(&Policy::parse(doc)?)?)
    }
    fn policy(&self) -> Option<&Policy> {
        self.firewall.as_ref().and_then(Firewall::current)
    }
    fn source(&self) -> Option<&Policy> {
        self.firewall.as_ref().and_then(Firewall::source)
    }
    fn sync_plane(&mut self) -> Result<()> {
        self.syncing = true;
        let policy = self.policy().cloned().unwrap_or_default();
        if let Some(plane) = self.plane.as_mut() {
            plane.replace_policy(&policy)?;
        }
        self.apps
            .refresh(self.plane.as_mut(), self.firewall.as_ref(), true)?;
        self.sync_wall()?;
        self.syncing = false;
        Ok(())
    }
    fn apply(&mut self, candidate: Policy) -> Result<String> {
        if self.pending.is_some() {
            return Err("a change is already pending".into());
        }
        if self.firewall.is_none() {
            return Err("firewall control is disabled".into());
        }
        if self.policy().is_some_and(|p| p.profile().log_only()) {
            return Err("end the preview first".into());
        }
        if candidate.profile().log_only() && self.coverage != "lsm" {
            return Err("preview requires LSM monitoring".into());
        }
        hearth_netlink::check_capacity(&candidate)?;
        let source = candidate.render();
        let settings = candidate.settings()?.render();
        if settings.len() > 96 * 1024 {
            return Err("policy exceeds local revision limit".into());
        }
        let id = format!(
            "{:x}",
            Sha256::new()
                .chain_update(now().to_le_bytes())
                .chain_update(source.as_bytes())
                .finalize()
        );
        self.ledger
            .add("fw.revision", json!({"id":id,"settings":settings,"digest":digest(&source),"inbound":candidate.inbound().len(),"outbound":candidate.outbound().len()}))?;
        self.firewall
            .as_mut()
            .ok_or("firewall control is disabled")?
            .apply(&candidate)?;
        if candidate.profile().log_only() {
            for client in self.clients.values_mut() {
                client.shadow_count = 0;
            }
        }
        self.pending = Some(id.clone());
        if let Err(e) = self.sync_plane() {
            self.rollback()?;
            return Err(e);
        }
        Ok(format!("pending {id}"))
    }
    fn rollback(&mut self) -> Result<()> {
        self.firewall.as_mut().ok_or("no firewall")?.rollback()?;
        self.pending = None;
        self.shadow_until = None;
        self.sync_plane()?;
        self.notice("fw.rollback")
    }
    fn admin(&mut self, data: &[u8]) -> Result<String> {
        let raw = std::str::from_utf8(data)?;
        if raw == "gate-status" {
            return self.gate.status();
        }
        if raw == "delivery" {
            return self.delivery_summary();
        }
        if let Some(roster) = raw.strip_prefix("managed-trial ") {
            self.managed_trial(roster)?;
            return Ok("ready".into());
        }
        if let Some(request) = raw.strip_prefix("managed-ready ") {
            self.managed_ready(request)?;
            return Ok("ready".into());
        }
        if self.managed.is_some() && !managed::allowed(raw) {
            return Err("managed policy requires a reviewed generation change".into());
        }
        if raw.starts_with("wall-") {
            return self.wall_admin(raw);
        }
        if let Some(arg) = raw.strip_prefix("mesh-release ") {
            let lin = arg.trim().parse::<u64>()?;
            if lin == 0 || !self.mesh_quarantines.contains(lin) {
                return Err("unknown mesh quarantine lineage".into());
            }
            if let Some(plane) = self.plane.as_mut() {
                plane.quarantine_lineage(lin, false)?;
            }
            self.mesh_quarantines.release(lin);
            self.record_ledger("mesh.quarantine_released", json!({"lineage": lin}));
            return Ok("released".into());
        }
        if let Some(id) = raw.strip_prefix("gate-reverse ") {
            let result = self.gate.reverse(id)?;
            self.record_ledger("gate.reversal_queued", json!({"id":id}));
            return Ok(result);
        }
        if let Some(args) = raw.strip_prefix("zone-ready ") {
            self.check_admission()?;
            if !self.retained || self.coverage != "lsm" || self.syncing {
                return Err("requires retained kernel protection".into());
            }
            let (zone, inode) = args.split_once(' ').ok_or("expected zone and inode")?;
            let id = zone.parse::<u32>()?;
            let cg = inode.parse::<u64>()?;
            if id.to_string() != zone || cg.to_string() != inode {
                return Err("invalid zone or inode".into());
            }
            self.zones
                .get(&id)
                .ok_or("unknown zone")?
                .ready_for(self.plane.as_ref().ok_or("no kernel coverage")?, cg)?;
            return Ok("ready".into());
        }
        if let Some(args) = raw.strip_prefix("job-bind ") {
            self.check_admission()?;
            if !self.retained || self.coverage != "lsm" || self.syncing {
                return Err("requires retained kernel protection".into());
            }
            let fields = args.split(' ').collect::<Vec<_>>();
            let [uid, inode, pid] = fields.as_slice() else {
                return Err("invalid admission".into());
            };
            let uid: u32 = uid.parse()?;
            let (&id, zone) = self
                .zones
                .iter_mut()
                .find(|(_, z)| z.service_for(uid))
                .ok_or("unknown service")?;
            zone.bind(
                self.plane.as_mut().ok_or("no kernel coverage")?,
                inode.parse()?,
                pid.parse()?,
            )?;
            self.ledger
                .add("agent.bound", json!({"uid":uid,"zone":id}))?;
            return Ok("bound".into());
        }
        if raw == "settings" {
            if self.pending.is_some() || self.firewall.is_none() {
                return Err("settings unavailable".into());
            }
            let current = self.source().cloned().unwrap_or_default();
            let text = current.settings()?.render();
            if text.len() > 60000 {
                return Err("settings exceed editor limit".into());
            }
            return Ok(format!("{}\n{text}", self.revision()));
        }
        if let Some(command) = raw.strip_prefix("app ") {
            if self.pending.is_some() {
                return Err("wait for confirmation".into());
            }
            let (action, token) = command.split_once(' ').ok_or("missing app decision")?;
            return self.apps.decide(
                action,
                token,
                self.plane.as_mut().ok_or("requires kernel monitoring")?,
                self.firewall.as_ref(),
                &mut self.ledger,
            );
        }
        if let Some(update) = raw.strip_prefix("edit ") {
            let (expected, doc) = update.split_once('\n').ok_or("invalid draft")?;
            if expected != self.revision() {
                return Err("settings changed".into());
            }
            return self.edit(doc);
        }
        if let Some(doc) = raw.strip_prefix("apply\n") {
            return self.edit(doc);
        }
        if let Some(profile) = raw.strip_prefix("profile ") {
            let requested = match profile {
                "balanced" => Profile::Balanced,
                "public" => Profile::Public,
                "server" => Profile::Server,
                "strict" => Profile::Strict,
                "lockdown" => Profile::Lockdown,
                "shadow" => Profile::Shadow,
                _ => return Err("invalid profile".into()),
            };
            return self.apply(
                self.source()
                    .cloned()
                    .unwrap_or_default()
                    .with_profile(requested)?,
            );
        }
        if raw == "end-preview"
            && self.pending.is_none()
            && self.policy().is_some_and(|p| p.profile().log_only())
        {
            self.rollback()?;
            return Ok("restored".into());
        }
        if let Some(id) = raw.strip_prefix("release ") {
            let zone = id.parse::<u32>()?;
            let group = self.zones.get_mut(&zone).ok_or("unknown zone")?;
            let paused = group.paused();
            let uid = group.release(self.plane.as_mut().ok_or("no kernel coverage")?)?;
            if paused && !self.zones.values().any(|z| z.uid() == uid && z.paused()) {
                self.ledger
                    .add("coverage.zone_ready", json!({"uid":uid,"zone":zone}))?;
                if let Some(client) = self.clients.get_mut(&uid) {
                    client.push("coverage.zone_ready", 0);
                }
            }
            self.ledger
                .add("agent.released", json!({"uid":uid,"zone":zone}))?;
            return Ok("released".into());
        }
        if raw == "transition" {
            if config("kernel")?.as_deref() != Some("guarded") {
                return Ok("guard inactive".into());
            }
            let hearth_trust::Transition {
                before,
                after,
                start,
                end,
            } = hearth_trust::published()?;
            self.ledger.add(
                "protect.transition",
                json!({"before":before,"after":after,"end":end}),
            )?;
            self.plane
                .as_mut()
                .ok_or("no kernel provider")?
                .transition_until(transition_deadline(start, end, hearth_trust::seconds()?)?)?;
            return Ok("transition".into());
        }
        if let Some(peer) = raw.strip_prefix("terminate ") {
            let addr = peer.parse::<std::net::IpAddr>()?;
            let fw = self.firewall.as_ref().ok_or("firewall inactive")?;
            if self.pending.is_some() || self.plane.is_none() {
                return Err("requires confirmed policy and kernel coverage".into());
            }
            let count = fw.terminate_blocked(addr)?;
            self.ledger.add("fw.terminated", json!({"count":count}))?;
            return Ok(format!("closed {count}"));
        }
        if raw == "use-feed" {
            let config = config("feed")?.ok_or("missing feed configuration")?;
            let mirror = hearth_feed::Mirror::parse(&config)?;
            let (feed, expires) = mirror.snapshot(
                self.staged.as_deref().ok_or("no staged feed")?,
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            )?;
            let old = self.source().cloned().unwrap_or_default();
            let candidate = old.with_feed(mirror.kind == "c2", &feed, expires)?;
            return self.apply(candidate);
        }
        let (verb, id) = raw.split_once(' ').ok_or("invalid request")?;
        if self.pending.as_deref() != Some(id) {
            return Err("revision expired".into());
        }
        match verb {
            "confirm" => {
                let fw = self.firewall.as_mut().ok_or("firewall control disabled")?;
                if let Err(error) = fw.confirm() {
                    if !fw.pending() {
                        self.pending = None;
                        self.sync_plane()?;
                    }
                    return Err(error.into());
                }
                self.pending = None;
                self.shadow_until = self
                    .policy()
                    .is_some_and(|p| p.profile() == Profile::Shadow)
                    .then(|| Instant::now() + Duration::from_secs(86400));
                self.apps
                    .refresh(self.plane.as_mut(), self.firewall.as_ref(), true)?;
                self.sync_wall()?;
                self.ledger.add("fw.confirmed", json!({"id":id}))?;
                Ok("confirmed".into())
            }
            "rollback" => {
                self.rollback()?;
                Ok("restored".into())
            }
            _ => Err("invalid request".into()),
        }
    }
    fn tick(&mut self) -> Result<()> {
        if let Some(event) = self
            .firewall
            .as_mut()
            .map(Firewall::poll)
            .transpose()?
            .flatten()
        {
            if !self.firewall.as_ref().is_some_and(Firewall::pending) {
                self.pending = None
            }
            let finished = event == "fw.rollback" && self.shadow_until.take().is_some();
            // A rejected network change leaves both enforcement planes
            // untouched. Do not renew grants just to deliver a warning.
            if event != "fw.network_review" {
                self.sync_plane()?;
            }
            self.notice(if finished {
                "fw.shadow_complete"
            } else {
                event
            })?;
        }

        self.apps
            .refresh(self.plane.as_mut(), self.firewall.as_ref(), false)?;
        if self.apps.unavailable && !self.apps_warned {
            self.notice("coverage.apps")?;
        }
        self.apps_warned = self.apps.unavailable;
        Ok(())
    }
    fn serve_control(&mut self, ready: &readiness::Ready, control: &mut Listener) -> Result<bool> {
        if !ready.control {
            return Ok(false);
        }
        if let Some(client) = control.request(|| Some(0))? {
            let reply = match ipc::receive(&client, false) {
                Ok((buf, _)) => self.admin(&buf).unwrap_or_else(|e| format!("refused {e}")),
                _ => "refused incomplete request".into(),
            };
            let _ = ipc::send(&client, reply.as_bytes(), None);
            if self.syncing {
                return Err("incomplete map update".into());
            }
            return Ok(true);
        }
        Ok(false)
    }
    fn dispatch_mesh_cues(
        &mut self,
        pipeline: &mut Pipeline,
        uid: Option<u32>,
        lineage: u64,
        verdict: &hearth_fusion::mesh::MeshVerdict,
        now_ns: u64,
    ) -> usize {
        let clients = &mut self.clients;
        apply_mesh_cues(
            &mut self.wall,
            pipeline,
            |target_uid, rule, pid| {
                if let Some(id) = target_uid {
                    if let Some(client) = clients.get_mut(&id) {
                        client.push(rule, pid);
                    }
                } else {
                    for client in clients.values_mut() {
                        client.push(rule, pid);
                    }
                }
            },
            uid,
            lineage,
            verdict,
            now_ns,
        )
    }
    fn serve_desktops(
        &mut self,
        ready: &readiness::Ready,
        mesh: &mut hearth_fusion::mesh::MeshEngine,
        pipeline: &mut Pipeline,
    ) -> Result<()> {
        let policy = self.firewall.as_ref().and_then(Firewall::current);
        let mut mesh_replies: Vec<(u32, hearth_fusion::mesh::MeshObservation)> = Vec::new();
        for ((&uid, d), (apps, legacy, extended, defenses, wall_cues)) in
            self.clients.iter_mut().zip(ready.clients())
        {
            if apps {
                if let Some((peer, pid)) = d.apps.accept_cred(uid)? {
                    if defenses::is_verified_alerts_peer(pid, uid) {
                        let _ = ipc::send(&peer, &self.apps.status(uid, policy)?, None);
                    }
                }
            }
            if wall_cues || d.wall_cues.pending() {
                if let Some(peer) =
                    d.wall_cues
                        .request_verified(|| Some(uid), defenses::is_verified_wall_cues_peer)?
                {
                    let obs_ts = mesh_orch::mesh_obs_now_ns();
                    let ok = ipc::receive(&peer, false).is_ok_and(|(packet, _)| {
                        if let Some(obs) = mesh_orch::parse_mesh_obs(&packet, obs_ts) {
                            if mesh_orch::verify_obs_owner(&obs, uid, &self.wall) {
                                mesh_replies.push((uid, obs));
                                true
                            } else {
                                false
                            }
                        } else {
                            self.wall.apply_mesh_cue(uid, &packet, obs_ts)
                        }
                    });
                    let _ = ipc::send(&peer, if ok { b"ok" } else { b"rejected" }, None);
                }
            }
            // Older clients reject unexpected fields. All three endpoints verify
            // both SO_PEERCRED UID and peer binary/entrypoint before disclosing
            // per-account notices or advancing delivery/acknowledgement cursors.
            for (ready, listener, version) in [
                (legacy, &mut d.listener, 1),
                (extended, &mut d.extended, 2),
                (defenses, &mut d.v3, 3),
            ] {
                if !(ready || version == 3 && listener.pending()) {
                    continue;
                }
                let peer = if version == 3 {
                    listener.request_verified(|| Some(uid), defenses::is_verified_alerts_peer)?
                } else {
                    match listener.accept_cred(uid)? {
                        Some((fd, pid)) if defenses::is_verified_alerts_peer(pid, uid) => Some(fd),
                        _ => None,
                    }
                };
                let Some(peer) = peer else {
                    continue;
                };
                let profile = policy
                    .map(|p| format!("{:?}", p.profile()).to_ascii_lowercase())
                    .unwrap_or_else(|| "off".to_owned());
                let mut packet = json!([
                    self.gen,
                    self.coverage,
                    profile,
                    self.pending.is_some(),
                    self.plane.as_ref().is_some_and(|p| p.missing_home(uid)),
                    self.firewall.is_some(),
                    d.rows,
                    d.shadow_count,
                    d.latest,
                    self.zones.values().any(|z| z.paused() && z.uid() == uid)
                ]);
                if version >= 2 {
                    packet
                        .as_array_mut()
                        .ok_or("invalid status packet")?
                        .push(Value::Bool(self.file_policies.contains(&uid)));
                }
                let sent = if version == 3 {
                    d.urgent_push = false;
                    d.notices.serve(
                        peer,
                        self.gen,
                        packet,
                        self.wall.status_for(uid),
                        self.gate.status_for(uid),
                    )?
                } else {
                    let mut raw = serde_json::to_vec(&packet)?;
                    while raw.len() > 4096 {
                        let Some(r) = packet[6].as_array_mut().filter(|a| !a.is_empty()) else { break };
                        r.remove(0); raw = serde_json::to_vec(&packet)?;
                    }
                    ipc::send(&peer, &raw, None).is_ok()
                };
                d.reports.snapshot(sent, d.serial);
            }
        }
        for (uid, obs) in mesh_replies {
            if !mesh_orch::verify_obs_owner(&obs, uid, &self.wall) {
                continue;
            }
            let verdict = mesh.ingest_untrusted_observation(&obs);
            let lin = obs.lineage_id;
            self.dispatch_mesh_cues(pipeline, Some(uid), lin, &verdict, obs.ts_ns);
            mesh_orch::apply_mesh_cut_the_fuse(
                mesh.mode(), self.degraded, Some(uid), obs.pid, lin, &verdict, obs.ts_ns,
                &mut self.wall, self.plane.as_mut(), &mut self.mesh_quarantines,
            );
        }
        Ok(())
    }
    fn stage_feed(&mut self, req: &[u8], fd: OwnedFd) -> Result<()> {
        if req != b"snapshot" || self.pending.is_some() {
            return Err("feed staging unavailable".into());
        }
        let config = config("feed")?.ok_or("feed not configured")?;
        let mirror = hearth_feed::Mirror::parse(&config)?;
        let kind = mirror.kind;
        let bytes = ipc::read_sealed(fd, 16 * 1024 * 1024)?;
        let (ranges, expires) = mirror.snapshot(
            &bytes,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?;
        // Publication accepts larger offline snapshots than the live
        // transaction budget. Never replace the last staged snapshot on failure.
        if ranges.len() > hearth_netlink::MAX_LIVE_ELEMENTS {
            return Err("feed exceeds live firewall capacity".into());
        }
        let current = self.source().cloned().unwrap_or_default();
        hearth_netlink::check_capacity(&current.with_feed(kind == "c2", &ranges, expires)?)?;
        self.ledger
            .add("fw.feed_staged", json!({"tier":kind,"count":ranges.len()}))?;
        self.staged = Some(bytes);
        Ok(())
    }
}
pub(super) fn run_gate() -> Result<()> {
    gate::run()
}
pub(super) fn run() -> Result<()> {
    let mut handover = hearth_bpf::Handover::receive()?;
    let uid = ipc::account("hearthd")?;
    if unsafe { libc::geteuid() } != uid || unsafe { libc::getuid() } != uid {
        return Err("use the packaged service account".into());
    }
    let runtime = Path::new(ROOT);
    let state = Path::new(STATE);
    ipc::check_dir(runtime, uid)?;
    ipc::check_dir(state, uid)?;
    let ids = enroll(&config("enroll")?.ok_or("enrollment is required")?)?;
    let mut clients = BTreeMap::new();
    for &id in &ids {
        for role in ["sensor", "protect"] {
            if Path::new(&format!("/run/hearthav-{role}-{id}")).exists() {
                return Err("legacy loader is active".into());
            }
        }
        clients.insert(
            id,
            Desktop {
                reports: delivery::Reports::default(),
                listener: Listener::desktop(id)?,
                extended: Listener::bind(&runtime.join(format!("uid-{id}/alerts-v2")), 0o622)?,
                v3: Listener::bind(&runtime.join(format!("uid-{id}/alerts-v3")), 0o622)?,
                wall_cues: Listener::bind(&runtime.join(format!("uid-{id}/wall-cues")), 0o622)?,
                notices: defenses::Notices::default(),
                apps: Listener::bind(&runtime.join(format!("uid-{id}/apps")), 0o622)?,
                serial: 0,
                shadow_count: 0,
                latest: None,
                rows: VecDeque::new(),
                urgent_push: false,
            },
        );
    }
    let safe = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|p| matches!(p, "hearth.safemode=1" | "avfw.safemode=1"));
    let mode = config("kernel")?.unwrap_or("lsm".into());
    let controlled = config("firewall")?.as_deref() == Some("enabled");
    let managed = managed::marker()?;
    if managed.is_some() && !safe {
        managed::requirements(
            &mode,
            controlled,
            std::env::var_os("HEARTH_LINK_STORE").is_some_and(|s| s == "1"),
        )?;
    }
    if controlled && !safe && matches!(mode.as_str(), "lsm" | "guarded") {
        // The optional reporting hook checks module BTF while loading.
        // A failed inventory must not disable enforcement. Firewall::open
        // independently verifies ownership and restores the confirmed policy.
        let _ = hearth_netlink::probe_firewall();
    }
    let mut ledger = Ledger::open(&state.join("activity.sqlite"))?;
    let mut wall = wall::Wall::load();
    let (mut plane, coverage) = if safe {
        (None, "safe")
    } else {
        match mode.as_str() {
            "lsm" | "guarded" => (
                Some(wall.attach(&ids, mode == "guarded", controlled)?),
                "lsm",
            ),
            "cgroup" => (Some(Plane::load(&ids, false)?), "cgroup"),
            "firewall" => (None, "firewall"),
            _ => return Err("invalid kernel mode".into()),
        }
    };
    if let Some(p) = plane.as_mut() {
        let images = config("readers")?;
        if managed.is_some() && images.is_none() {
            return Err("missing managed interpreter roster".into());
        }
        if images
            .as_ref()
            .is_some_and(|s| s.is_empty() || mode != "guarded")
        {
            return Err("interpreter enrollment requires guarded mode and a roster".into());
        }
        let readers: Vec<_> = images
            .iter()
            .flat_map(|s| s.lines().map(Path::new))
            .collect();
        for &id in &ids {
            if let Some(text) = config(&format!("grants-{id}"))? {
                let mut grants = Vec::new();
                for row in text.lines() {
                    let (scope, path) = row.split_once(' ').ok_or("invalid file grant")?;
                    use hearth_bpf::Scope::*;
                    let selected = match scope {
                        "ssh" => Ssh,
                        "gnupg" => Gnupg,
                        "cloud" => Cloud,
                        "browser" => Browser,
                        "documents" => Documents,
                        "developer" => Developer,
                        "startup" => Startup,
                        _ => return Err("unknown file grant scope".into()),
                    };
                    grants.push((Path::new(path), selected));
                }
                if grants.is_empty() {
                    return Err("empty file grants".into());
                }
                p.protect_with_readers(id, &grants, &readers)?;
            }
        }
    }
    let file_policies = if coverage == "lsm" {
        plane
            .as_ref()
            .ok_or("no kernel monitoring")?
            .seal_file_policies()?
    } else {
        BTreeSet::new()
    };
    if managed.is_some() && !safe {
        managed::check_accounts(ids.iter().copied(), &file_policies)?;
    }
    if managed.is_some() && safe {
        hearth_netlink::recover_managed(state, true)?;
    } else if controlled && safe {
        hearth_netlink::safe_mode(state)?;
    }
    let firewall = if managed.is_some() && !safe {
        Some(Firewall::open_managed(state)?)
    } else if controlled && !safe {
        Some(Firewall::open(state)?)
    } else {
        None
    };
    if !safe && plane.is_none() && firewall.is_none() {
        return Err("no active provider".into());
    }
    ledger.add(
        "coverage.start",
        json!({"mode":coverage,"file_policy_uids":file_policies}),
    )?;
    ledger.publish(runtime)?;
    let retained_scopes = handover.take_external();
    let zones = if !safe {
        let text = config("zones")?.unwrap_or_default();
        if !text.is_empty() {
            if coverage != "lsm" {
                return Err("external zones require BPF LSM".into());
            }
            Zone::enroll(
                &text,
                plane.as_mut().ok_or("zones need kernel monitoring")?,
                &ids,
                retained_scopes,
            )?
        } else {
            for (_, _, pin) in retained_scopes {
                if hearth_contain::Scope::previous(pin)?.is_some() {
                    return Err("drain occupied external scopes before removing zones".into());
                }
            }
            BTreeMap::new()
        }
    } else {
        BTreeMap::new()
    };
    let apps = if coverage == "lsm" {
        Applications::open(
            config("apps")?.as_deref().unwrap_or(""),
            &ids,
            &zones,
            state,
            plane.as_mut().ok_or("no kernel monitoring")?,
            managed.is_some(),
        )?
    } else {
        Applications::default()
    };
    let mut host = Host {
        wall,
        gate: gate::Gate::load(&ids, safe),
        delivery: delivery::Queue::default(),
        managed,
        degraded: false,
        degraded_at: None,
        ledger_degraded: false,
        file_policies,
        apps,
        zones,
        syncing: false,
        plane,
        firewall,
        clients,
        ledger,
        pending: None,
        gen: now(),
        retained: false,
        apps_warned: false,
        coverage,
        staged: None,
        shadow_until: None,
        protected_siblings: BTreeMap::new(),
        mesh_quarantines: mesh_orch::MeshQuarantines::default(),
    };
    host.sync_plane()?;
    host.sync_protected_siblings();
    if host.managed.is_some() && !safe {
        host.firewall
            .as_ref()
            .ok_or("missing firewall")?
            .verify_managed()?;
    }
    let mut check_udp = host.coverage == "lsm" && host.firewall.is_some();
    if check_udp && !host.plane.as_ref().is_some_and(Plane::udp_reporting) {
        check_udp = false;
        host.notice("coverage.udp_reporting")?;
    }
    for (&id, z) in &host.zones {
        if z.paused() {
            eprintln!(
                "External zone {id} paused. Drain and verify the empty scope before release."
            );
            host.ledger
                .add("coverage.zone_paused", json!({"uid":z.uid(),"zone":id}))?;
            if let Some(client) = host.clients.get_mut(&z.uid()) {
                client.push("coverage.zone_paused", 0);
            }
        }
    }
    let mut control = Listener::bind(&runtime.join("control"), 0o600)?;
    let feed_path = runtime.join("feed");
    // The worker has a dedicated sysusers identity before hearthd starts.
    // Bind closed and authorize the same UID in the ACL and SO_PEERCRED.
    let feed_uid = match ipc::account("hearth-feedd") {
        Ok(uid) => Some(uid),
        Err(err) if config("feed")?.is_some() => return Err(err.into()),
        Err(_) => None,
    };
    let mut feed = Listener::feed(&feed_path, feed_uid)?;
    let mut ledger_limiter = LedgerLimiter::new();
    let mut behavior = BehaviorTracker::default();
    let mut pipeline = Pipeline::default();
    let mesh_mode = if safe {
        hearth_fusion::mesh::MeshMode::Shadow
    } else {
        hearth_fusion::mesh::MeshMode::Adaptive
    };
    let mut mesh = hearth_fusion::mesh::MeshEngine::new(mesh_mode, hearth_fusion::mesh::MeshPower::Battery);
    let mut last_battery: Option<bool> = None;
    mesh_orch::init_mesh_runtime(&mut mesh, &mut host, &mut last_battery, &ids);
    let _ = pipeline.load_packages(Path::new("/etc/hearthd/package.index"));
    let mut analysis = analysis::Analysis::load(&mut pipeline, &ids, state, &mut host)?;
    let mut checkpoint = Instant::now();
    let mut verify = Instant::now();
    let mut watch = Instant::now();
    let notify = if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::{
                ffi::OsStrExt,
                net::{SocketAddr, UnixDatagram},
            },
        };
        let sock = UnixDatagram::unbound()?;
        if let Some(name) = path.as_bytes().strip_prefix(b"@") {
            sock.connect_addr(&SocketAddr::from_abstract_name(name)?)?;
        } else {
            sock.connect(path)?;
        }
        sock.set_nonblocking(true)?;
        if let Some(plane) = host.plane.as_ref() {
            for zone in host.zones.values() {
                zone.verify(plane)?;
            }
        }
        let retained = handover.commit(host.plane.as_ref(), &sock)?;
        if host.managed.is_some() && !safe && !retained {
            return Err("managed operation requires retained kernel links".into());
        }
        host.retained = retained;
        host.sync_wall()?;
        host.ledger
            .add("coverage.handover", json!({"retained":retained}))?;
        if host.zones.values().any(Zone::paused) {
            sock.send(b"READY=1\nSTATUS=Protection running. External job paused pending administrator review")?;
        } else {
            sock.send(b"READY=1\nSTATUS=Unified monitor initialized")?;
        }
        Some(sock)
    } else {
        None
    };
    let heartbeat = |watch: &mut Instant| {
        if watch.elapsed() >= Duration::from_secs(10) {
            if let Some(sock) = &notify {
                let _ = sock.send(b"WATCHDOG=1");
            }
            *watch = Instant::now();
        }
    };
    let mut last_missing = BTreeSet::new();
    let mut last_host_audit: Option<Instant> = None;
    let mut last_priv_audit: Option<Instant> = None;
    let mut dirty = false;
    let mut idle = Instant::now();
    let mut invalid = false;
    let mut zone_warning = host.zones.values().any(Zone::paused);
    let mut ready = readiness::Ready::default();
    ready.poll(&host, &control, &feed, Duration::ZERO)?;
    let mut active = false;
    loop {
        if active {
            // A command could have arrived during the last frame batch.
            ready.poll(&host, &control, &feed, Duration::ZERO)?;
        }
        host.tick()?;
        let (gate_dirty, gate_reviews) = host.drain_gate(&mut ledger_limiter);
        dirty |= gate_dirty;
        dirty |= host.wall_reviews(gate_reviews, &mut ledger_limiter);
        host.serve_desktops(&ready, &mut mesh, &mut pipeline)?;
        let unavailable = host.zones.values().any(Zone::paused);
        if zone_warning && !unavailable {
            if let Some(sock) = &notify {
                let _ = sock.send(b"STATUS=Unified monitor initialized");
            }
        }
        zone_warning = unavailable;
        heartbeat(&mut watch);
        dirty |= host.serve_control(&ready, &mut control)?;
        if ready.feed {
            if let Some(client) = feed.request(|| feed_uid)? {
                let accepted = match ipc::receive(&client, true) {
                    Ok((buf, Some(fd))) => host.stage_feed(&buf, fd).is_ok(),
                    _ => false,
                };
                let _ = ipc::send(client, if accepted { b"staged" } else { b"rejected" }, None);
            }
        }
        match analysis.tick(&mut pipeline, &mut host) {
            Ok(updated) => dirty |= updated,
            Err(_) => host.degrade_ledger(),
        }
        if checkpoint.elapsed() >= Duration::from_secs(10) {
            mesh_orch::sync_mesh_power(&mut mesh, host.plane.as_mut(), &mut last_battery);
            let next_mode = if safe {
                hearth_fusion::mesh::MeshMode::Shadow
            } else if host.policy().is_some_and(|p| p.profile() == Profile::Strict) {
                hearth_fusion::mesh::MeshMode::Strict
            } else {
                hearth_fusion::mesh::MeshMode::Adaptive
            };
            if mesh.mode() != next_mode {
                mesh.set_mode(next_mode);
            }
            host.maybe_recover_degraded(&mut pipeline, &mut mesh)?;
            host.checkpoint_wall()?;
            // Use the existing checkpoint instead of polling between events.
            // The counters are cumulative, so report at most once per generation.
            if check_udp
                && !host
                    .plane
                    .as_ref()
                    .is_some_and(|p| p.delivery().is_ok_and(|d| !d.udp_loss_recorded()))
            {
                check_udp = false;
                host.notice("coverage.udp_reporting")?;
                dirty = true;
            }
            ledger_limiter.flush(|uid, suppressed| {
                dirty |= host.record_ledger(
                    "coverage.rate_limited",
                    json!({"uid":uid, "suppressed":suppressed}),
                );
            });
            if dirty || idle.elapsed() >= Duration::from_secs(30) {
                if host.ledger.publish(runtime).is_err() {
                    host.degrade_ledger();
                } else {
                    dirty = false;
                    idle = Instant::now();
                }
            }
            invalid = false;
            checkpoint = Instant::now();
        }
        if verify.elapsed() >= Duration::from_secs(300) && host.pending.is_none() {
            if host.ledger.verify().is_err() {
                host.degrade_ledger();
            }
            if let Some(p) = &host.plane {
                // A restricted procfs can report ENOENT for every other
                // account. An unavailable kernel inventory is also a gap.
                let (programs, hidden) = match p.inventory() {
                    Ok((tasks, programs)) => {
                        let visible =
                            fs::metadata("/proc/1").is_ok_and(|m| m.is_dir() && m.uid() != uid);
                        let hidden = missing_tasks(tasks, visible, |id| {
                            Path::new(&format!("/proc/{id}")).try_exists()
                        });
                        (Some(programs.len()), hidden)
                    }
                    Err(_) => (None, None),
                };
                let repeat = repeated_missing(&mut last_missing, hidden);
                let uring = fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
                    .ok()
                    .and_then(|s| s.trim().parse::<u8>().ok());
                dirty |= host.record_ledger(
                    "coverage.inventory",
                    json!({
                        "programs":programs, "task_discrepancies":repeat, "io_uring_disabled":uring
                    }),
                );
                if repeat.is_some_and(|count| count > 0) {
                    let _ = host.notice("coverage.cross_view");
                    let cross_ts = now();
                    let mesh_verdict = mesh.ingest(&hearth_fusion::mesh::MeshObservation {
                        ts_ns: cross_ts,
                        plane: hearth_fusion::mesh::Plane::Integrity,
                        tactic: hearth_fusion::mesh::Tactic::DefenseEvasion,
                        e_value: 15.0,
                        hard_invariant: true,
                        telemetry_loss: true,
                        ..Default::default()
                    });
                    host.dispatch_mesh_cues(&mut pipeline, None, 0, &mesh_verdict, cross_ts);
                    pipeline.suspend_learning();
                }
            }
            verify = Instant::now()
        }
        if let Some(p) = host.plane.as_mut() {
            for zone in host.zones.values() {
                let (denied, delivery_failed) = match zone.poll(p) {
                    Ok(stats) => (stats.denied > 0, stats.send_failures > 0),
                    Err(_) => (false, true),
                };
                if let Some(client) = host.clients.get_mut(&zone.uid()) {
                    if denied {
                        client.push("agent.dns_denied", 0);
                    }
                    if delivery_failed {
                        client.push("coverage.dns_reply", 0);
                    }
                }
            }
        }
        let background = analysis
            .until_poll()
            .min(Duration::from_secs(10).saturating_sub(watch.elapsed()))
            .min(Duration::from_secs(10).saturating_sub(checkpoint.elapsed()));
        let background = if let Some(wait) = host.apps.until_refresh() {
            background.min(wait)
        } else {
            background
        };
        let background = if host.pending.is_none() {
            background.min(Duration::from_secs(300).saturating_sub(verify.elapsed()))
        } else {
            background
        };
        let timeout = readiness::timeout(
            background,
            active
                || host
                    .clients
                    .values()
                    .any(|d| d.urgent_push || d.v3.pending() || d.wall_cues.pending())
                || control.pending()
                || feed.pending(),
        );
        host.signal_gate_health();
        ready.poll(&host, &control, &feed, timeout)?;
        let Some(p) = host.plane.as_mut() else {
            continue;
        };
        let frames = p.drain_service()?;
        let samples = host.wall_samples()?;
        let xdp_samples = host.wall_xdp_samples()?;
        active = !frames.is_empty() || !samples.is_empty() || !xdp_samples.is_empty();
        if !active {
            continue;
        }
        let hour = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| (d.as_secs() / 10800 % 8) as u8);
        for (index, frame) in frames.into_iter().enumerate() {
            if index != 0 && index % 32 == 0 {
                host.tick()?;
                ready.poll(&host, &control, &feed, Duration::ZERO)?;
                host.serve_desktops(&ready, &mut mesh, &mut pipeline)?;
                // A burst can include synchronous ledger writes. Do not
                // postpone root requests or health checks for a whole batch.
                heartbeat(&mut watch);
                dirty |= host.serve_control(&ready, &mut control)?;
            }
            mesh_orch::handle_honey_trap(&frame, &mut mesh, &mut host, &mut pipeline);
            if let Some(sat) = telemetry_saturation_frame(&frame) {
                if host.clients.contains_key(&sat.uid) {
                    host.wall.telemetry_flood_attributed(sat.uid, sat.lineage, sat.ts);
                    let sat_v = mesh_orch::ingest_telemetry_saturation(&mut mesh, sat.pid, sat.lineage, sat.ts);
                    host.dispatch_mesh_cues(&mut pipeline, Some(sat.uid), sat.lineage, &sat_v, sat.ts);
                    dirty |= host.record_ledger_limited(
                        &mut ledger_limiter, sat.uid, "coverage.telemetry_saturation",
                        json!({"uid": sat.uid, "pid": sat.pid, "lineage": sat.lineage, "ts": sat.ts}),
                    );
                }
                continue;
            }
            if let Ok(Some(event)) = hearth_abi::Event::program_load(&frame) {
                if !host.clients.contains_key(&event.uid) {
                    // Host-level requests stay outside every user's model.
                    // Keep attribution in the private ledger only, and freeze
                    // host-side HearthMesh + Pipeline synchronously with desktop R5 (`RC-33`).
                    dirty |= host.record_ledger(
                        "protect.rogue_bpf",
                        json!({
                            "uid":event.uid, "pid":event.pid, "start":event.start, "ts":event.ts
                        }),
                    );
                    host.mark_degraded();
                    let bpf_ts = if event.ts > 0 { event.ts } else { now() };
                    let mesh_verdict = mesh.ingest(&hearth_fusion::mesh::MeshObservation {
                        ts_ns: bpf_ts,
                        plane: hearth_fusion::mesh::Plane::Integrity,
                        tactic: hearth_fusion::mesh::Tactic::PrivEsc,
                        e_value: 15.0,
                        pid: event.pid,
                        start_ns: event.start,
                        hard_invariant: true,
                        telemetry_loss: true,
                        ..Default::default()
                    });
                    host.dispatch_mesh_cues(&mut pipeline, None, 0, &mesh_verdict, bpf_ts);
                    pipeline.suspend_learning();
                    if last_host_audit.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                        for client in host.clients.values_mut() {
                            client.push("protect.rogue_bpf", 0);
                        }
                        last_host_audit = Some(Instant::now());
                    }
                    continue;
                }
            }
            if let Some(audit) = privileged_audit_frame(&frame) {
                // High-signal root/system-UID APT telemetry stays outside
                // desktop models. Record details in the private ledger only and
                // emit a rate-limited, unattributed notice to desktops.
                dirty |= host.record_ledger_limited(
                    &mut ledger_limiter,
                    audit.uid,
                    "protect.privileged_activity",
                    json!({
                        "uid":audit.uid, "pid":audit.pid, "start":audit.start,
                        "ts":audit.ts, "kind":audit.kind
                    }),
                );
                if last_priv_audit.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    for client in host.clients.values_mut() {
                        client.push("protect.privileged_activity", 0);
                    }
                    last_priv_audit = Some(Instant::now());
                }
                continue;
            }
            if host.degraded {
                pipeline.suspend_learning();
            }
            let (ephemeral_exec, network_burst) = behavior.observe(&frame);
            let (wall_hints, resolved_package) =
                host.wall.frame(&frame, &host.clients, &mut pipeline);
            let context = hearth_fusion::Context {
                hour_bucket: hour,
                ephemeral_exec,
                network_burst,
                resolved_package,
                ..Default::default()
            };
            let result = pipeline.feed_with_context(&frame, context);
            host.delivery.observe(&frame, result.as_deref().ok());
            let Ok(cards) = result else {
                if !invalid {
                    let _ = host.notice("coverage.invalid_frame");
                    dirty = true;
                    invalid = true
                }
                continue;
            };
            let verified_pkg_path = hearth_abi::Event::decode(&frame).ok().and_then(|ev| {
                if ev.reason != hearth_abi::Reason::None {
                    return None;
                }
                if ev.kind == hearth_abi::Kind::Exec || ev.kind == hearth_abi::Kind::Execveat {
                    let path = if ev.ino > 0 {
                        pipeline.package_path(ev.ts, ev.dev, ev.ino).map(str::to_owned)
                    } else {
                        None
                    };
                    if let Some(ref p) = path {
                        if ev.pid != std::process::id() && is_eligible_sibling_exec(ev.uid, p) {
                            host.register_sibling_pid(ev.pid, ev.start);
                        }
                    }
                    mesh.register_exec_role(ev.pid, ev.start, path.as_deref().unwrap_or(""));
                    path
                } else if ev.kind == hearth_abi::Kind::Exit {
                    host.unregister_sibling_pid(ev.pid, ev.start);
                    mesh.unregister_exec_role(ev.pid, ev.start);
                    None
                } else {
                    None
                }
            });
            let frame_ctx = mesh_orch::extract_frame_context(&frame);
            if let Some(fctx) = frame_ctx.filter(|fc| fc.is_unpriv_io_uring) {
                let self_lin = fctx.start ^ (u64::from(fctx.pid) << 32);
                let edge_kind = if fctx.parent_lineage > 0 && fctx.parent_lineage != self_lin {
                    hearth_fusion::mesh::EdgeKind::Spawn
                } else {
                    hearth_fusion::mesh::EdgeKind::None
                };
                let u_verdict = mesh.ingest(&hearth_fusion::mesh::MeshObservation {
                    ts_ns: if fctx.ts > 0 { fctx.ts } else { mesh_orch::mesh_boottime_ns() },
                    plane: hearth_fusion::mesh::Plane::Kernel,
                    tactic: hearth_fusion::mesh::Tactic::DefenseEvasion,
                    e_value: 3.8,
                    pid: fctx.pid,
                    start_ns: fctx.start,
                    lineage_id: self_lin,
                    artifact_ino: fctx.artifact_ino,
                    cause_key: (fctx.ts / 1_000_000) ^ u64::from(fctx.pid),
                    edge_kind,
                    target_lineage: fctx.parent_lineage,
                    session_key: fctx.session_key,
                    taint_flags: fctx.taint_flags,
                    ..Default::default()
                });
                host.dispatch_mesh_cues(&mut pipeline, Some(fctx.uid), self_lin, &u_verdict, fctx.ts);
                mesh_orch::apply_mesh_cut_the_fuse(
                    mesh.mode(), host.degraded, Some(fctx.uid), fctx.pid, self_lin,
                    &u_verdict, fctx.ts, &mut host.wall, host.plane.as_mut(), &mut host.mesh_quarantines,
                );
            }
            let has_primary_card = cards
                .iter()
                .any(|c| hearth_fusion::mesh::MeshEngine::is_scoring_primary_card(c.rule));
            for c in cards {
                if c.rule == "sensor.telemetry_loss" {
                    host.mark_degraded();
                }
                if c.rule == "protect.self_defense" {
                    pipeline.suspend_learning();
                    dirty |= host.record_ledger_limited(
                        &mut ledger_limiter,
                        c.uid,
                        "protect.self_tamper",
                        record(&c),
                    );
                }
                if !(has_primary_card && c.rule == "fusion.major") {
                    let fctx = frame_ctx.unwrap_or_default();
                    let mut mesh_verdict = mesh.ingest_fusion_card_with_context(
                        &c,
                        verified_pkg_path.as_deref(),
                        fctx.artifact_ino,
                        fctx.parent_lineage,
                        fctx.session_key,
                        fctx.taint_flags,
                        matches!(c.rule, "sensor.credential_egress" | "sensor.persistence_write"),
                    );
                    let cue_lineage = host.wall.remap_fusion_cues_for_wall(
                        c.uid,
                        c.pid,
                        c.start,
                        c.lineage,
                        &mut mesh_verdict,
                    );
                    let cue_ts = if c.ts > 0 { c.ts } else { mesh_orch::mesh_boottime_ns() };
                    host.dispatch_mesh_cues(
                        &mut pipeline,
                        Some(c.uid),
                        cue_lineage,
                        &mesh_verdict,
                        cue_ts,
                    );
                    mesh_orch::apply_mesh_cut_the_fuse(
                        mesh.mode(), host.degraded, Some(c.uid), c.pid, cue_lineage,
                        &mesh_verdict, cue_ts, &mut host.wall, host.plane.as_mut(), &mut host.mesh_quarantines,
                    );
                    if (mesh_verdict.response_level >= 3
                        || mesh_verdict.rule_id == "mesh.esys_advisory_only")
                        && host.clients.contains_key(&c.uid)
                    {
                        dirty |= host.record_ledger_limited(
                            &mut ledger_limiter,
                            c.uid,
                            mesh_verdict.rule_id,
                            json!({
                                "uid": c.uid,
                                "pid": c.pid,
                                "lineage": c.lineage,
                                "level": mesh_verdict.response_level,
                                "planes_mask": mesh_verdict.active_planes_mask,
                                "tactics": mesh_verdict.tactic_count
                            }),
                        );
                        if let Some(client) = host.clients.get_mut(&c.uid) {
                            client.push(mesh_verdict.rule_id, c.pid);
                        }
                    }
                }
                let app_rule = host
                    .plane
                    .as_mut()
                    .and_then(|plane| host.apps.contain(&c, plane));
                if let Some(rule) = app_rule {
                    dirty |= host.record_ledger(rule, record(&c));
                    if let Some(client) = host.clients.get_mut(&c.uid) {
                        client.push(rule, c.pid);
                    }
                }
                if !host.clients.contains_key(&c.uid) {
                    continue;
                }
                // Repetitive advisories can be summarized. Never suppress a
                // major alert, containment result or loss of coverage.
                dirty |= if !c.major
                    && matches!(
                        c.rule,
                        "fw.uncategorized" | "fw.shadow" | "fusion.suspicion"
                    ) {
                    host.record_ledger_limited(
                        &mut ledger_limiter,
                        c.uid,
                        c.rule,
                        wall::evidence(&c, wall_hints),
                    )
                } else {
                    host.record_ledger(c.rule, wall::evidence(&c, wall_hints))
                };
                let zone_alert = if let (Some(zone), Some(p)) =
                    (host.zones.get_mut(&c.zone_id), host.plane.as_mut())
                {
                    if zone.matches(&c) {
                        Some(if zone.isolate(p).is_ok() {
                            "agent.isolated"
                        } else {
                            "coverage.isolation"
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(rule) = zone_alert {
                    dirty |= host.record_ledger(rule, record(&c));
                }
                if let Some(client) = host.clients.get_mut(&c.uid) {
                    if c.rule == "fw.shadow" {
                        client.shadow_count = client.shadow_count.saturating_add(1);
                    } else if c.major && !c.grouped {
                        client.latest = Some(json!([client.serial + 1, c.factors]));
                    }
                    if !c.grouped {
                        client.push(c.rule, c.pid);
                    }
                    if let Some(rule) = zone_alert {
                        client.push(rule, c.pid);
                    }
                }
            }
        }
        dirty |= host.run_wall(samples, &mut ledger_limiter, &mut mesh, &mut pipeline)?;
        dirty |= host.run_wall_xdp(xdp_samples, &mut ledger_limiter, &mut mesh)?;
        host.signal_gate_health();
    }
}

#[test]
fn reject_invalid_or_duplicate_enrollment() {
    for s in ["", "0", "1000 1000", "1000 65534", "-1", "0999"] {
        assert!(enroll(s).is_err())
    }
    assert!(matches!(enroll("1000\n60513\n65533"), Ok(v) if v == [1000, 60513, 65533]));
}

#[test]
fn last_second_never_requests_rearm_as_a_transition() -> Result<()> {
    assert_eq!(transition_deadline(100, 220, 218)?, 220_000_000_000);
    assert_eq!(transition_deadline(100, 220, 101)?, 220_000_000_000);
    assert!(transition_deadline(u64::MAX - 100, u64::MAX, u64::MAX - 5).is_err());
    for now in [99, 219, 220, u64::MAX] {
        assert!(transition_deadline(100, 220, now).is_err());
    }
    assert!(transition_deadline(100, 221, 100).is_err());
    assert!(transition_deadline(200, 100, 201).is_err());
    Ok(())
}

#[test]
fn interrupted_inventory_cannot_confirm_an_old_discrepancy() {
    let mut previous = BTreeSet::from([42]);
    assert_eq!(repeated_missing(&mut previous, None), None);
    assert_eq!(
        repeated_missing(&mut previous, Some(BTreeSet::from([42]))),
        Some(0)
    );
    assert_eq!(
        repeated_missing(&mut previous, Some(BTreeSet::from([42]))),
        Some(1)
    );
}

#[test]
fn restricted_procfs_has_no_comparable_sample() {
    assert_eq!(missing_tasks(vec![42], false, |_| Ok(false)), None);
    assert_eq!(
        missing_tasks(vec![42], true, |_| Err(
            io::ErrorKind::PermissionDenied.into()
        )),
        None
    );
    assert_eq!(
        missing_tasks(vec![1, 42], true, |pid| Ok(pid == 1)),
        Some(BTreeSet::from([42]))
    );
}

#[cfg(test)]
fn make_test_frame(
    ts: u64,
    start: u64,
    pstart: u64,
    pid: u32,
    ppid: u32,
    (kind, category): (u32, u32),
    uid: u32,
) -> [u8; 128] {
    let mut f = [0u8; 128];
    let write_u64 = |buf: &mut [u8; 128], off: usize, v: u64| {
        if let Some(dst) = buf.get_mut(off..off + 8) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
    };
    let write_u32 = |buf: &mut [u8; 128], off: usize, v: u32| {
        if let Some(dst) = buf.get_mut(off..off + 4) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
    };
    write_u64(&mut f, 0, ts);
    write_u64(&mut f, 8, start);
    write_u64(&mut f, 16, pstart);
    write_u32(&mut f, 48, pid);
    write_u32(&mut f, 52, ppid);
    write_u32(&mut f, 60, kind);
    write_u32(&mut f, 64, category);
    write_u32(&mut f, 68, uid);
    f
}

#[test]
fn privileged_audit_accepts_only_high_signal_system_uid_frames() {
    for (uid, kind, cat, expected) in [
        (0u32, 1u32, 9u32, Some("memfd_exec")),
        (33, 1, 10, Some("volatile_exec")),
        (0, 7, 0, Some("memfd_create")),
        (0, 12, 0, Some("ptrace")),
        (0, 13, 0, Some("process_vm_writev")),
        (0, 14, 0, Some("io_uring_setup")),
        (0, 16, 0, Some("kernel_module")),
        (0, 1, 0, None),
        (0, 0, 0, None),
        (1000, 1, 9, None),
        (1000, 12, 0, None),
    ] {
        let frame = make_test_frame(100, 10, 1, 42, 1, (kind, cat), uid);
        assert_eq!(privileged_audit_frame(&frame).map(|a| a.kind), expected);
    }
    let bad_pid = make_test_frame(100, 10, 1, 0, 1, (12, 0), 0);
    assert!(privileged_audit_frame(&bad_pid).is_none());
}

#[test]
fn feed_access_uses_a_static_identity() {
    let unit = include_str!("../../../system/hearth-feedd.service");
    assert!(unit.lines().any(|line| line == "User=hearth-feedd"));
    assert!(!unit.contains("DynamicUser=yes"));
    assert!(include_str!("../../../system/hearthd.conf")
        .lines()
        .any(|line| line.starts_with("u hearth-feedd ")));
}

#[test]
fn quiet_and_evicted_buckets_still_report_suppression() {
    let mut limiter = LedgerLimiter::new();
    let now = Instant::now();
    for uid in 0..=LedgerLimiter::MAX_BUCKETS as u32 {
        for _ in 0..=LedgerLimiter::BURST {
            limiter.allow(uid, now);
        }
    }
    let mut counts = BTreeMap::new();
    limiter.flush(|uid, n| {
        counts.insert(uid, n);
    });
    assert_eq!(counts.get(&None), Some(&1));
    assert_eq!(
        counts.values().sum::<u64>(),
        LedgerLimiter::MAX_BUCKETS as u64 + 1
    );
    limiter.flush(|_, _| panic!("duplicate suppression report"));
}

#[test]
fn rejected_network_frame_does_not_prime_a_burst() {
    let mut tracker = BehaviorTracker::default();
    let invalid = make_test_frame(100, 10, 1, 42, 1, (5, 0), 1000);
    assert!(hearth_abi::Event::decode(&invalid).is_err());
    tracker.observe(&invalid);
    assert!(tracker.net_by_proc.is_empty());
    assert!(tracker.net_by_uid.is_empty());
}

#[test]
#[allow(clippy::indexing_slicing)]
fn packet_supplements_do_not_count_as_sends() {
    let mut tracker = BehaviorTracker::default();
    let mut frame = [0u8; 128];
    frame[0] = 10;
    frame[8] = 20;
    frame[48] = 30;
    frame[60] = hearth_abi::Kind::Sendmsg as u8;
    frame[64] = hearth_abi::Class::Udp as u8;
    frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
    for n in 1..=BehaviorTracker::PROC_NET_BURST_THRESHOLD {
        for reason in [
            hearth_abi::Reason::PacketShadow,
            hearth_abi::Reason::PacketDenied,
        ] {
            frame[124] = reason as u8;
            frame[104..108].copy_from_slice(&[198, 51, 100, 2]);
            frame[120..122].copy_from_slice(&4321u16.to_le_bytes());
            frame[122] = 2;
            frame[123] = 17;
            assert!(hearth_abi::Event::decode(&frame).is_ok());
            assert_eq!(tracker.observe(&frame), (false, false));
        }
        frame[124] = 0;
        assert_eq!(
            tracker.observe(&frame).1,
            n == BehaviorTracker::PROC_NET_BURST_THRESHOLD
        );
    }
}

#[test]
fn ledger_limiter_bounds_burst_and_reports_suppressed_count() {
    let t0 = Instant::now();
    let mut limiter = LedgerLimiter::new();
    for _ in 0..LedgerLimiter::BURST {
        assert_eq!(limiter.allow(1000, t0), (true, 0));
    }
    assert_eq!(limiter.allow(1000, t0), (false, 0));
    assert_eq!(limiter.allow(1000, t0), (false, 0));
    assert_eq!(limiter.allow(1001, t0), (true, 0));
    assert_eq!(limiter.allow(1000, t0 + Duration::from_secs(1)), (true, 2));
}

#[test]
fn behavior_tracker_flags_ephemeral_exec_and_network_burst() {
    let mut tracker = BehaviorTracker::default();
    let sec = 1_000_000_000u64;
    for i in 0..BehaviorTracker::SHORT_CHILDREN_THRESHOLD as u32 {
        let base = (i as u64 + 1) * 200_000_000;
        let exec = make_test_frame(base, 100 + i as u64, 10, 200 + i, 50, (1, 0), 1000);
        let exit = make_test_frame(
            base + 50_000_000,
            100 + i as u64,
            10,
            200 + i,
            50,
            (2, 0),
            1000,
        );
        assert_eq!(tracker.observe(&exec), (false, false));
        assert_eq!(tracker.observe(&exit), (false, false));
    }
    let next = make_test_frame(4 * sec, 199, 10, 299, 50, (1, 0), 1000);
    assert_eq!(tracker.observe(&next), (true, false));

    let mut burst = false;
    for i in 0..BehaviorTracker::PROC_NET_BURST_THRESHOLD as u64 {
        let conn = make_test_frame(10 * sec + i * 50_000_000, 999, 10, 300, 50, (5, 5), 1000);
        let (_, net) = tracker.observe(&conn);
        burst = net;
    }
    assert!(burst);
}

#[test]
fn trusted_sibling_binary_allowlist_blocks_impostors() {
    assert!(is_eligible_sibling_exec(0, "/usr/lib/hearthav-core/hearth-scan-worker"));
    assert!(is_eligible_sibling_exec(0, "/usr/lib/hearthav-core/hearth-feedd"));
    assert!(is_eligible_sibling_exec(998, "/usr/lib/hearthav-core/hearth-gate"));
    assert!(is_eligible_sibling_exec(998, "/usr/lib/hearthav-core/hearthd"));
    // Unprivileged UIDs and world-invocable CLI binaries must never fill protected_pids.
    assert!(!is_eligible_sibling_exec(1000, "/usr/lib/hearthav-core/hearth-scan-worker"));
    assert!(!is_eligible_sibling_exec(1000, "/usr/lib/hearthav-core/hearthd"));
    assert!(!is_eligible_sibling_exec(0, "/usr/bin/hearth-ctl"));
    assert!(!is_eligible_sibling_exec(1000, "/usr/bin/hearth-ctl"));
    assert!(!is_eligible_sibling_exec(1000, "/usr/bin/hearth-sandbox"));
    assert!(!is_eligible_sibling_exec(0, "/tmp/hearth-gate"));
    assert!(!is_eligible_sibling_exec(0, "/home/user/hearth-scan-worker"));
    assert!(!is_eligible_sibling_exec(0, "/usr/lib/hearthav-core/../tmp/evil"));
    assert!(!is_eligible_sibling_exec(0, "/usr/bin/python3"));
}

#[test]
fn all_eight_mesh_cue_kinds_dispatch_end_to_end() {
    use hearth_fusion::mesh::{CueCommand, CueKind, MeshVerdict, Plane};
    let ts = 10 * hearth_abi::SECOND;
    let mk_cue = |kind: CueKind, pid: u32, lineage: u64, peer: u64| CueCommand {
        kind,
        target_pid: pid,
        target_lineage: lineage,
        target_artifact: 0,
        target_peer: peer,
        ts_ns: ts,
        origin_plane: Plane::Kernel,
        cue_seq: 1,
        coalesced: false,
    };
    let verdict = MeshVerdict {
        cues: vec![
            mk_cue(CueKind::WallEgressScrutiny, 41, 0x1111, 0),
            mk_cue(CueKind::WallEgressHold, 42, 0x2222, 0),
            mk_cue(CueKind::WallWatchIoc, 0, 0, 0xDEAD_BEEF),
            mk_cue(CueKind::FreezeLearners, 0, 0, 0),
            mk_cue(CueKind::MemInspect, 43, 0x3333, 0),
            mk_cue(CueKind::ProbeScan, 44, 0x4444, 0),
            mk_cue(CueKind::ImmunePreShadow, 45, 0x5555, 0),
            mk_cue(CueKind::DeceptionArmLure, 46, 0x6666, 0),
        ],
        ..Default::default()
    };
    let mut wall = wall::Wall::for_mesh_test();
    let mut pipeline = Pipeline::default();
    let mut pushed: Vec<(Option<u32>, String, u32)> = Vec::new();
    let count = apply_mesh_cues(
        &mut wall,
        &mut pipeline,
        |uid, rule, pid| pushed.push((uid, rule.to_owned(), pid)),
        Some(1000),
        0x9999,
        &verdict,
        ts,
    );
    assert_eq!(count, 8);
    assert!(wall.has_mesh_watch_ioc(0xDEAD_BEEF, ts));
    assert_eq!(
        pushed,
        vec![
            (Some(1000), "cue.mem_inspect".to_owned(), 43),
            (Some(1000), "cue.probe_scan".to_owned(), 44),
            (Some(1000), "cue.immune_pre_shadow".to_owned(), 45),
            (Some(1000), "cue.deception_arm_lure".to_owned(), 46),
        ]
    );
}

#[test]
fn telemetry_saturation_frame_decodes_exact_lineage() {
    let mut f = make_test_frame(
        5 * hearth_abi::SECOND,
        777,
        10,
        420,
        1,
        (hearth_abi::Kind::Loss as u32, 0),
        60513,
    );
    if let Some(ino) = f.get_mut(32..40) {
        ino.copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
    }
    if let Some(reason) = f.get_mut(124..128) {
        reason.copy_from_slice(&(hearth_abi::Reason::SelfDefense as u32).to_le_bytes());
    }
    let sat = telemetry_saturation_frame(&f);
    assert!(sat.is_some());
    if let Some(s) = sat {
        assert_eq!(s.uid, 60513);
        assert_eq!(s.pid, 420);
        assert_eq!(s.lineage, 0xCAFE_BABE);
    }
    // UID-scoped saturation frame (pid == 0, ino == 0, start == 0) decodes with lineage == 0.
    let mut uid_sat = [0u8; 128];
    if let Some(ts) = uid_sat.get_mut(0..8) {
        ts.copy_from_slice(&(6 * hearth_abi::SECOND).to_le_bytes());
    }
    if let Some(k) = uid_sat.get_mut(60..64) {
        k.copy_from_slice(&(hearth_abi::Kind::Loss as u32).to_le_bytes());
    }
    if let Some(u) = uid_sat.get_mut(68..72) {
        u.copy_from_slice(&60513u32.to_le_bytes());
    }
    if let Some(r) = uid_sat.get_mut(124..128) {
        r.copy_from_slice(&(hearth_abi::Reason::SelfDefense as u32).to_le_bytes());
    }
    let decoded_uid = telemetry_saturation_frame(&uid_sat);
    assert!(matches!(
        decoded_uid,
        Some(TelemetrySaturation {
            uid: 60513,
            pid: 0,
            lineage: 0,
            ..
        })
    ));
    // Regular Kind::Loss (reason == None, pid == 0) is NOT intercepted as saturation.
    let mut plain_loss = [0u8; 128];
    if let Some(ts) = plain_loss.get_mut(0..8) {
        ts.copy_from_slice(&100u64.to_le_bytes());
    }
    if let Some(k) = plain_loss.get_mut(60..64) {
        k.copy_from_slice(&(hearth_abi::Kind::Loss as u32).to_le_bytes());
    }
    assert!(telemetry_saturation_frame(&plain_loss).is_none());
}

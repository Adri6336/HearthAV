// SPDX-License-Identifier: GPL-2.0-only
//! **HearthMesh v2** `hearthd` orchestration helpers:
//! - Opportunistic Linux power/thermal reader (`read_power_telemetry()`, zero poll timer)
//! - `CLOCK_BOOTTIME` clock source for Mesh/CTEG/bridge/checkpoint continuity
//! - Reversible `R3+` Cut-the-Fuse quarantine tracker (`apply_mesh_cut_the_fuse`, `mesh-release`)
//! - Compact zero-PII `mesh-obs` parser over the authenticated `wall-cues` listener
//! - Keyed `(dev, ino)` artifact / `session_key` / `taint_flags` frame context extractor

use hearth_fusion::mesh::{
    MeshEngine, MeshMode, MeshObservation, MeshVerdict, Plane, PowerTelemetry, Tactic,
    TAINT_AGENT, TAINT_DOWNLOAD, TAINT_IO_URING, TAINT_MEMFD,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::IpAddr,
    path::Path,
};

const MAX_SYSFS_READ: u64 = 128;
const MAX_MESH_OBS_BYTES: usize = 512;
const MAX_TRACKED_QUARANTINES: usize = 512;
const UNKNOWN_PID_QUARANTINE_TTL_NS: u64 = 1_800_000_000_000; // 1800s

/// `CLOCK_MONOTONIC` timestamp for incoming desktop `mesh-obs` frames (H2),
/// matching kernel BPF event timestamps and `wall.expire(now())`.
pub(super) fn mesh_obs_now_ns() -> u64 {
    super::now()
}

/// Monotonic boot-inclusive clock (`CLOCK_BOOTTIME`) for HearthMesh v2 decay,
/// CTEG bridges, and cross-suspend/reboot checkpoints.
/// (`alerts-v3` freshness stays on `CLOCK_MONOTONIC` in `service::now()`.)
pub(super) fn mesh_boottime_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable and initialized by the kernel on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0
        || ts.tv_sec < 0
        || ts.tv_nsec < 0
    {
        return super::now();
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let f = fs::File::open(path).ok()?;
    let mut buf = String::new();
    let _ = f.take(MAX_SYSFS_READ).read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Opportunistic, bounded sysfs reader for AC state, battery SoC, and CPU/NVMe
/// temperatures. Strictly ignores peripheral `scope=Device` supplies (mice,
/// keyboards, headsets). Invoked opportunistically — zero dedicated poll timer.
pub(super) fn read_power_telemetry() -> PowerTelemetry {
    let mut on_ac = false;
    let mut found_supply = false;
    let mut soc_frac = 0.80_f64;
    let mut has_battery = false;

    if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten().take(32) {
            let p = entry.path();
            if read_sysfs_trimmed(&p.join("scope"))
                .is_some_and(|s| s.eq_ignore_ascii_case("Device"))
            {
                continue;
            }
            let Some(kind) = read_sysfs_trimmed(&p.join("type")) else {
                continue;
            };
            if kind.eq_ignore_ascii_case("Mains") || kind.eq_ignore_ascii_case("USB") {
                found_supply = true;
                if read_sysfs_trimmed(&p.join("online")).as_deref() == Some("1") {
                    on_ac = true;
                }
            } else if kind.eq_ignore_ascii_case("Battery") {
                found_supply = true;
                has_battery = true;
                if let Some(cap) = read_sysfs_trimmed(&p.join("capacity"))
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite())
                {
                    soc_frac = (cap / 100.0).clamp(0.0, 1.0);
                }
            }
        }
    }
    if !found_supply || (on_ac && !has_battery) {
        on_ac = true;
        soc_frac = 1.0;
    }

    let mut cpu_temp_c = 45.0_f64;
    let mut nvme_temp_c = 38.0_f64;
    if let Ok(zones) = fs::read_dir("/sys/class/thermal") {
        for entry in zones.flatten().take(32) {
            let p = entry.path();
            let Some(ztype) = read_sysfs_trimmed(&p.join("type")) else {
                continue;
            };
            let Some(milli_c) = read_sysfs_trimmed(&p.join("temp"))
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0 && *v < 150_000.0)
            else {
                continue;
            };
            let c = milli_c / 1000.0;
            let zl = ztype.to_ascii_lowercase();
            if zl.contains("x86_pkg") || zl.contains("k10temp") || zl.contains("cpu") || zl.contains("tctl") {
                cpu_temp_c = cpu_temp_c.max(c);
            } else if zl.contains("nvme") || zl.contains("ssd") || zl.contains("composite") {
                nvme_temp_c = nvme_temp_c.max(c);
            }
        }
    }

    PowerTelemetry {
        on_ac,
        soc_frac,
        cpu_temp_c,
        nvme_temp_c,
        c0_piggyback: false,
    }
    .sanitized()
}

/// Keyed non-zero 64-bit hash of a remote IP address for `peer_bridge` correlation.
pub(super) fn keyed_peer_hash(ip: IpAddr) -> u64 {
    let mut h = Sha256::new();
    h.update(b"hearthmesh-v2-peer:");
    match ip {
        IpAddr::V4(v4) => h.update(v4.octets()),
        IpAddr::V6(v6) => h.update(v6.octets()),
    }
    let digest = h.finalize();
    let arr: [u8; 8] = digest
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 8]);
    u64::from_le_bytes(arr) | 1
}

/// Extracted zero-PII causal context from one 128-byte sensor frame.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FrameMeshContext {
    pub(super) artifact_ino: u64,
    pub(super) parent_lineage: u64,
    pub(super) session_key: u64,
    pub(super) taint_flags: u32,
    pub(super) is_unpriv_io_uring: bool,
    pub(super) uid: u32,
    pub(super) pid: u32,
    pub(super) start: u64,
    pub(super) ts: u64,
}

/// Extract `(dev, ino)` keyed `artifact_ino`, `Spawn` parent lineage, `session_key`,
/// `taint_flags`, and unprivileged `Kind::IoUring` indicator from a sensor frame.
pub(super) fn extract_frame_context(frame: &[u8; 128]) -> Option<FrameMeshContext> {
    let ev = hearth_abi::Event::decode(frame).ok()?;
    let mut taint_flags = 0u32;
    if (ev.taint_flags & hearth_abi::MEMFD) != 0 {
        taint_flags |= TAINT_MEMFD;
    }
    if (ev.taint_flags & hearth_abi::DOWNLOAD) != 0 {
        taint_flags |= TAINT_DOWNLOAD;
    }
    if (ev.taint_flags & hearth_abi::AGENT) != 0 {
        taint_flags |= TAINT_AGENT;
    }
    let is_unpriv_io_uring =
        ev.kind == hearth_abi::Kind::IoUring && hearth_abi::is_user_uid(ev.uid);
    if is_unpriv_io_uring {
        taint_flags |= TAINT_IO_URING;
    }
    let artifact_ino = if ev.ino > 0 {
        let mut h = u64::from(ev.dev).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ ev.ino.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 30;
        h | 1
    } else {
        0
    };
    let parent_lineage = if ev.ppid > 0 && ev.pstart > 0 {
        ev.pstart ^ (u64::from(ev.ppid) << 32)
    } else {
        0
    };
    let session_key = if ev.cgroup > 0 && hearth_abi::is_user_uid(ev.uid) {
        let mut h = ev.cgroup.wrapping_mul(0x94D0_49BB_1331_11EB)
            ^ u64::from(ev.uid).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 31;
        h | 1
    } else {
        0
    };
    Some(FrameMeshContext {
        artifact_ino,
        parent_lineage,
        session_key,
        taint_flags,
        is_unpriv_io_uring,
        uid: ev.uid,
        pid: ev.pid,
        start: ev.start,
        ts: ev.ts,
    })
}

/// Tracked quarantine metadata binding a lineage ID to its exact PID incarnation
/// (`start_ticks` from `/proc/<pid>/stat` field 22) and insertion timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrackedQuarantine {
    pid: u32,
    start_ticks: u64,
    inserted_ns: u64,
}

/// Parse field 22 (`starttime`) from Linux `/proc/<pid>/stat`, safely handling
/// `comm` values that contain spaces or parentheses.
fn parse_proc_stat_start_ticks(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(')')?.1;
    // After "(comm)", field 3 (state) is index 0, so field 22 (starttime) is index 19.
    after_comm.split_ascii_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_pid_start_ticks(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_ticks(&text)
}

/// Bounded map of lineages actively quarantined by HearthMesh v2 Cut-the-Fuse,
/// enabling safe administrator reversal via `mesh-release <lineage>`.
/// Tracks `(pid, start_ticks, inserted_ns)` so capacity pressure prunes exited
/// or PID-reused lineages and TTL-expires `pid == 0` entries, while NEVER
/// auto-unquarantining an active live threat via `pop_first()`.
#[derive(Default)]
pub(super) struct MeshQuarantines {
    lineages: BTreeMap<u64, TrackedQuarantine>,
}

impl MeshQuarantines {
    pub(super) fn is_full(&self) -> bool {
        self.lineages.len() >= MAX_TRACKED_QUARANTINES
    }

    pub(super) fn prune_exited_with<F>(&mut self, now_ns: u64, mut start_ticks_of: F) -> Vec<u64>
    where
        F: FnMut(u32) -> Option<u64>,
    {
        let mut pruned = Vec::new();
        self.lineages.retain(|&lin, entry| {
            let alive = if entry.pid == 0 {
                now_ns.saturating_sub(entry.inserted_ns) < UNKNOWN_PID_QUARANTINE_TTL_NS
            } else {
                match start_ticks_of(entry.pid) {
                    None => false,
                    Some(cur) => entry.start_ticks == 0 || cur == entry.start_ticks,
                }
            };
            if alive {
                true
            } else {
                pruned.push(lin);
                false
            }
        });
        pruned
    }

    pub(super) fn prune_exited(&mut self, now_ns: u64) -> Vec<u64> {
        self.prune_exited_with(now_ns, read_pid_start_ticks)
    }

    /// Track `lineage` in the bounded quarantine set, pruning exited/reused/expired
    /// lineages first when full and returning pruned lineage IDs so the caller can
    /// release them from the kernel BPF map. Active live threats are NEVER
    /// auto-unquarantined; saturation logs a warning instead of silently desyncing.
    pub(super) fn track_with<F>(
        &mut self,
        lineage: u64,
        pid: u32,
        now_ns: u64,
        mut start_ticks_of: F,
    ) -> Vec<u64>
    where
        F: FnMut(u32) -> Option<u64>,
    {
        if lineage == 0 {
            return Vec::new();
        }
        let start_ticks = if pid > 0 {
            start_ticks_of(pid).unwrap_or(0)
        } else {
            0
        };
        let pruned = if !self.lineages.contains_key(&lineage) && self.is_full() {
            self.prune_exited_with(now_ns, start_ticks_of)
        } else {
            Vec::new()
        };
        if self.lineages.contains_key(&lineage) || !self.is_full() {
            self.lineages.insert(
                lineage,
                TrackedQuarantine {
                    pid,
                    start_ticks,
                    inserted_ns: now_ns,
                },
            );
        } else {
            eprintln!(
                "hearthd: mesh quarantine tracker saturated ({}/{} active); lineage={lineage} not tracked",
                self.lineages.len(),
                MAX_TRACKED_QUARANTINES
            );
        }
        pruned
    }

    pub(super) fn track(&mut self, lineage: u64, pid: u32, now_ns: u64) -> Vec<u64> {
        self.track_with(lineage, pid, now_ns, read_pid_start_ticks)
    }

    pub(super) fn release(&mut self, lineage: u64) -> bool {
        self.lineages.remove(&lineage).is_some()
    }

    pub(super) fn contains(&self, lineage: u64) -> bool {
        self.lineages.contains_key(&lineage)
    }
}

/// Check that `/proc/<pid>/status` reports real/effective/saved/fs UID all equal to `uid`.
pub(super) fn status_belongs_to_uid(status: &[u8], uid: u32) -> bool {
    let Ok(text) = std::str::from_utf8(status) else {
        return false;
    };
    let expected = uid.to_string();
    let Some(uid_line) = text.lines().find_map(|l| l.strip_prefix("Uid:")) else {
        return false;
    };
    let mut count = 0usize;
    for field in uid_line.split_ascii_whitespace() {
        if field != expected {
            return false;
        }
        count += 1;
    }
    count == 4
}

/// Verify via `/proc/<pid>/status` that `pid` is owned exclusively by `uid`.
pub(super) fn pid_belongs_to_uid(pid: u32, uid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 {
        return false;
    }
    let Ok(raw) = fs::read(format!("/proc/{pid}/status")) else {
        return false;
    };
    status_belongs_to_uid(&raw, uid)
}

/// Pure ownership check for incoming `wall-cues` `mesh-obs` frames (H1).
/// Rejects cross-UID PIDs and unverified or cross-UID `lineage_id` quarantine requests.
pub(super) fn verify_obs_owner_with<FP, FL>(
    obs: &MeshObservation,
    connecting_uid: u32,
    mut check_pid_uid: FP,
    mut check_lineage: FL,
) -> bool
where
    FP: FnMut(u32, u32) -> bool,
    FL: FnMut(u32, u32, u64, u64) -> bool,
{
    if obs.pid == 0 && obs.lineage_id == 0 {
        return true;
    }
    if obs.pid <= 1 || obs.pid > i32::MAX as u32 {
        return false;
    }
    if !check_pid_uid(obs.pid, connecting_uid) {
        return false;
    }
    if obs.lineage_id != 0 && !check_lineage(connecting_uid, obs.pid, obs.start_ns, obs.lineage_id)
    {
        return false;
    }
    true
}

/// Verify that an incoming `wall-cues` `mesh-obs` frame's `pid` and `lineage_id`
/// belong to the connecting `uid` before ingesting or calling `apply_mesh_cut_the_fuse`.
pub(super) fn verify_obs_owner(
    obs: &MeshObservation,
    connecting_uid: u32,
    wall: &super::wall::Wall,
) -> bool {
    verify_obs_owner_with(obs, connecting_uid, pid_belongs_to_uid, |uid, pid, start, lin| {
        wall.lineage_belongs_to_uid(uid, pid, start, lin)
    })
}

/// Enforce reversible `R3+` Cut-the-Fuse containment:
/// when `verdict.response_level >= 3` in `Adaptive`/`Strict` (non-`E_sys`,
/// non-degraded, `lineage != 0`), apply `WallEgressHold` and call
/// `plane.quarantine_lineage(lineage, true)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_mesh_cut_the_fuse(
    mode: MeshMode,
    degraded: bool,
    uid: Option<u32>,
    pid: u32,
    lineage: u64,
    verdict: &MeshVerdict,
    ts_ns: u64,
    wall: &mut super::wall::Wall,
    plane: Option<&mut hearth_bpf::Plane>,
    quarantines: &mut MeshQuarantines,
) -> bool {
    if !matches!(mode, MeshMode::Adaptive | MeshMode::Strict)
        || degraded
        || lineage == 0
        || verdict.response_level < 3
        || verdict.rule_id == "mesh.esys_advisory_only"
        || verdict.rule_id == "mesh.shadow_advisory"
    {
        return false;
    }
    if let Some(id) = uid {
        wall.apply_mesh_egress_hold(id, pid, lineage, ts_ns);
    }
    if let Some(p) = plane {
        let now_ns = if ts_ns > 0 { ts_ns } else { mesh_obs_now_ns() };
        if !quarantines.contains(lineage) && quarantines.is_full() {
            for exited in quarantines.prune_exited(now_ns) {
                let _ = p.quarantine_lineage(exited, false);
            }
        }
        if p.quarantine_lineage(lineage, true).is_ok() {
            for exited in quarantines.track(lineage, pid, now_ns) {
                let _ = p.quarantine_lineage(exited, false);
            }
            return true;
        }
    }
    false
}

/// Parse a compact zero-PII desktop `mesh-obs` reply packet over the authenticated
/// `wall-cues` listener (`HearthMem`, `DeepProbe`, `Deception`, `HearthImmune`, `HearthShell`).
pub(super) fn parse_mesh_obs(payload: &[u8], fallback_ts: u64) -> Option<MeshObservation> {
    #[derive(serde::Deserialize)]
    struct MeshObsFrame {
        #[serde(default)]
        type_tag: String,
        #[serde(default)]
        plane: u8,
        #[serde(default)]
        tactic: u8,
        #[serde(default)]
        e_value: f64,
        #[serde(default)]
        pid: u32,
        #[serde(default)]
        start_ns: u64,
        #[serde(default)]
        lineage: u64,
        #[serde(default)]
        artifact_ino: u64,
        #[serde(default)]
        peer_hash: u64,
        #[serde(default)]
        cause_key: u64,
        #[serde(default)]
        cue_seq: u64,
        #[serde(default = "default_neg_one")]
        epistemic_u: f64,
        #[serde(default = "default_neg_one")]
        delta_u_exp: f64,
        #[serde(default)]
        dissonance: f64,
        #[serde(default)]
        taint_flags: u32,
        #[serde(default)]
        out_of_envelope: bool,
        #[serde(default)]
        verified_trap: bool,
        #[serde(default)]
        hard_invariant: bool,
        #[serde(default = "default_true")]
        independent_physical: bool,
    }
    fn default_neg_one() -> f64 {
        -1.0
    }
    fn default_true() -> bool {
        true
    }

    if payload.is_empty() || payload.len() > MAX_MESH_OBS_BYTES {
        return None;
    }
    let f = serde_json::from_slice::<MeshObsFrame>(payload).ok()?;
    if f.type_tag != "mesh-obs" {
        return None;
    }
    let plane = Plane::from_u8(f.plane)?;
    let tactic = Tactic::from_u8(f.tactic)?;
    if !f.e_value.is_finite() || f.e_value < 0.0 || f.pid > i32::MAX as u32 {
        return None;
    }
    // Untrusted desktop replies may never claim hard_invariant on Integrity.
    let hard_invariant = f.hard_invariant && matches!(plane, Plane::Deception) && f.verified_trap;
    Some(MeshObservation {
        ts_ns: fallback_ts,
        plane,
        tactic,
        e_value: f.e_value.min(50.0),
        pid: f.pid,
        start_ns: f.start_ns,
        lineage_id: f.lineage,
        artifact_ino: f.artifact_ino,
        peer_hash: f.peer_hash,
        cause_key: f.cause_key,
        cue_seq: f.cue_seq,
        epistemic_u: f.epistemic_u,
        delta_u_exp: f.delta_u_exp,
        dissonance: f.dissonance,
        // Unverified wall-cues frames may not inject into another UID's SessionCluster.
        session_key: 0,
        taint_flags: f.taint_flags,
        out_of_envelope: f.out_of_envelope,
        verified_trap: f.verified_trap,
        hard_invariant,
        independent_physical: f.independent_physical,
        ..MeshObservation::default()
    })
}

/// Feed a UID/lineage-attributed `TELEMETRY_SATURATION` loss frame into `HearthMesh`
/// with `telemetry_loss = true`.
pub(super) fn ingest_telemetry_saturation(
    mesh: &mut MeshEngine,
    pid: u32,
    lineage: u64,
    ts_ns: u64,
) -> MeshVerdict {
    mesh.ingest(&MeshObservation {
        ts_ns,
        plane: Plane::Kernel,
        tactic: Tactic::DefenseEvasion,
        e_value: 1.0,
        pid,
        lineage_id: lineage,
        telemetry_loss: true,
        ..Default::default()
    })
}

/// Sync `MeshEngine` power posture & continuous thermal/SoC telemetry opportunistically,
/// and update kernel `rb_battery_mode` only when AC/battery state transitions.
pub(super) fn sync_mesh_power(
    mesh: &mut MeshEngine,
    plane: Option<&mut hearth_bpf::Plane>,
    last_battery: &mut Option<bool>,
) {
    let tel = read_power_telemetry();
    mesh.set_power_telemetry(tel);
    let on_battery = matches!(
        hearth_wall::inbound::detect_linux_power_profile(),
        hearth_wall::inbound::PowerProfile::Battery
    );
    if *last_battery != Some(on_battery) {
        let applied = plane.map_or(true, |p| p.set_battery_mode(on_battery).is_ok());
        if applied {
            *last_battery = Some(on_battery);
        }
    }
}

/// Convert a kernel-attributed honey-credential decoy open frame (`OPEN + CREDENTIAL + THREAT`)
/// into a `HardInvariant` `Plane::Deception` observation for `HearthMesh`.
pub(super) fn honey_trap_observation(frame: &[u8; 128]) -> Option<(u32, u64, MeshObservation)> {
    let ev = hearth_abi::Event::decode(frame).ok()?;
    if ev.kind != hearth_abi::Kind::Open
        || ev.class != hearth_abi::Class::Credential
        || ev.reason != hearth_abi::Reason::Feed
    {
        return None;
    }
    let lin = ev.start ^ (u64::from(ev.pid) << 32);
    let ts_ns = if ev.ts > 0 { ev.ts } else { mesh_boottime_ns() };
    Some((
        ev.uid,
        lin,
        MeshObservation {
            ts_ns,
            plane: Plane::Deception,
            tactic: Tactic::Credential,
            e_value: 40.0,
            pid: ev.pid,
            start_ns: ev.start,
            lineage_id: lin,
            artifact_ino: ev.ino,
            out_of_envelope: true,
            hard_invariant: true,
            ..Default::default()
        },
    ))
}

/// Collect up to `limit` regular canary files owned by `uid` under
/// `<home>/.local/share/hearthav-desktop/decoys/` using `O_NOFOLLOW` + fd-pinned
/// `/proc/self/fd/<fd>` traversal + `fstat` (rejects symlinks, hardlinks, and
/// group/world-writable directories or files).
pub(super) fn enroll_user_honey_decoys(
    uid: u32,
    home: &Path,
    limit: usize,
) -> Vec<hearth_abi::contracts::Anchor> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let mut out = Vec::new();
    let dir_path = home.join(".local/share/hearthav-desktop/decoys");
    let Ok(dir) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&dir_path)
    else {
        return out;
    };
    let Ok(dir_st) = dir.metadata() else {
        return out;
    };
    if !dir_st.is_dir() || dir_st.uid() != uid || (dir_st.mode() & 0o022 != 0) {
        return out;
    }
    let dir_proc = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let Ok(entries) = fs::read_dir(&dir_proc) else {
        return out;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if matches!(name.as_str(), "" | "." | "..") || name.contains('/') {
            continue;
        }
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(format!("{dir_proc}/{name}"))
        else {
            continue;
        };
        let Ok(st) = file.metadata() else { continue };
        let (maj, min) = (libc::major(st.dev()), libc::minor(st.dev()));
        if !st.is_file()
            || st.uid() != uid
            || (st.mode() & 0o022 != 0)
            || st.nlink() != 1
            || st.ino() == 0
            || maj > 4095
            || min >= (1 << 20)
        {
            continue;
        }
        out.push(hearth_abi::contracts::Anchor {
            ino: st.ino(),
            dev: ((maj << 20) | min) as u32,
            reserved: 0,
        });
    }
    out
}

/// Initialize HearthMesh power posture, kernel `rb_battery_mode`, and honey decoys at startup.
pub(super) fn init_mesh_runtime(
    mesh: &mut MeshEngine,
    host: &mut super::Host,
    last_battery: &mut Option<bool>,
    uids: &[u32],
) {
    sync_mesh_power(mesh, host.plane.as_mut(), last_battery);
    enroll_honey_decoys(host.plane.as_mut(), uids);
}

/// Decode and ingest a kernel-attributed honey-credential decoy frame, if matched.
pub(super) fn handle_honey_trap(
    frame: &[u8; 128],
    mesh: &mut MeshEngine,
    host: &mut super::Host,
    pipeline: &mut hearth_fusion::Pipeline,
) {
    if let Some((huid, hlin, hobs)) = honey_trap_observation(frame) {
        let hv = mesh.ingest(&hobs);
        host.dispatch_mesh_cues(pipeline, Some(huid), hlin, &hv, hobs.ts_ns);
    }
}

/// Enroll up to 64 honey-credential decoy anchors across all enrolled UIDs.
pub(super) fn enroll_honey_decoys(plane: Option<&mut hearth_bpf::Plane>, uids: &[u32]) {
    let Some(p) = plane else { return };
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else { return };
    let mut anchors = Vec::new();
    for &uid in uids {
        if anchors.len() >= 64 {
            break;
        }
        let home = passwd.lines().find_map(|row| {
            let mut f = row.split(':');
            (f.nth(2)?.parse::<u32>().ok() == Some(uid)).then_some(())?;
            let h = f.nth(2)?;
            (h.starts_with('/') && h != "/").then(|| Path::new(h))
        });
        if let Some(h) = home {
            anchors.extend(enroll_user_honey_decoys(uid, h, 64 - anchors.len()));
        }
    }
    if !anchors.is_empty() {
        let _ = p.set_honey_inodes(&anchors);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mesh_obs_accepts_valid_and_rejects_spoofed_integrity() {
        let valid = br#"{"type_tag":"mesh-obs","plane":2,"tactic":5,"e_value":4.8,"pid":42,"cue_seq":7,"epistemic_u":0.3}"#;
        let obs = parse_mesh_obs(valid, 100);
        assert!(obs.is_some());
        if let Some(o) = obs {
            assert_eq!(o.plane, Plane::Memory);
            assert_eq!(o.tactic, Tactic::DefenseEvasion);
            assert_eq!(o.pid, 42);
            assert!(!o.hard_invariant);
        }
        // Spoofed Integrity hard_invariant from desktop is stripped fail-safe.
        let spoof = br#"{"type_tag":"mesh-obs","plane":7,"tactic":4,"e_value":15.0,"hard_invariant":true}"#;
        let spoof_obs = parse_mesh_obs(spoof, 100);
        assert!(spoof_obs.is_some_and(|o| !o.hard_invariant));
        // Wrong tag rejected.
        assert!(parse_mesh_obs(br#"{"kind":"wall_egress_hold","pid":42}"#, 100).is_none());
    }

    #[test]
    fn quarantine_tracker_prunes_exited_and_never_evicts_live_threats() {
        let t0 = 1_000_000_000u64;
        let mut q = MeshQuarantines::default();
        assert!(q.track_with(0, 100, t0, |p| Some(u64::from(p) * 10)).is_empty());
        assert_eq!(MAX_TRACKED_QUARANTINES, 512);
        // Track lineage 1 with pid=0 (unknown) and 2..=512 with matching start_ticks.
        assert!(q.track_with(1, 0, t0, |_| None).is_empty());
        for i in 2..=MAX_TRACKED_QUARANTINES as u64 {
            assert!(q.track_with(i, i as u32, t0, |p| Some(u64::from(p) * 10)).is_empty());
        }
        // All 512 active (pid=0 still within 1800s TTL) -> NEVER auto-evict live threats.
        let t_warm = t0 + UNKNOWN_PID_QUARANTINE_TTL_NS - 1;
        assert!(q.track_with(513, 513, t_warm, |p| Some(u64::from(p) * 10)).is_empty());
        assert!(q.contains(1));
        assert!(q.contains(2));
        assert!(!q.contains(513));

        // PID reuse on lineage 2 (start_ticks changed) and exit on lineage 3 are both pruned.
        let pruned = q.track_with(513, 513, t_warm, |pid| match pid {
            2 => Some(999_999), // PID reused -> stale lineage 2 pruned
            3 => None,          // Exited -> pruned
            p => Some(u64::from(p) * 10),
        });
        assert_eq!(pruned, vec![2, 3]);
        assert!(q.contains(1));
        assert!(!q.contains(2));
        assert!(!q.contains(3));
        assert!(q.contains(513));

        // After 1800s TTL, pid=0 entry (lineage 1) expires cleanly.
        let expired = q.prune_exited_with(t0 + UNKNOWN_PID_QUARANTINE_TTL_NS, |p| {
            Some(u64::from(p) * 10)
        });
        assert_eq!(expired, vec![1]);
        assert!(!q.contains(1));

        // Re-tracking an already present lineage never evicts anything.
        assert!(q.track_with(513, 513, t_warm, |_| None).is_empty());
        assert!(q.release(513));
        assert!(!q.contains(513));

        // /proc/<pid>/stat field-22 parser handles spaces/parens inside comm.
        let stat = "42 (weird (proc) name) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 123456 0 0";
        assert_eq!(parse_proc_stat_start_ticks(stat), Some(123456));
        assert_eq!(parse_proc_stat_start_ticks("malformed"), None);
    }

    #[test]
    fn h1_verify_obs_owner_rejects_cross_uid_pid_and_lineage() {
        let own_status = b"Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\n";
        let other_status = b"Name:\tsshd\nUid:\t1001\t1001\t1001\t1001\n";
        let setuid_status = b"Name:\tpasswd\nUid:\t1000\t0\t0\t0\n";
        assert!(status_belongs_to_uid(own_status, 1000));
        assert!(!status_belongs_to_uid(other_status, 1000));
        assert!(!status_belongs_to_uid(setuid_status, 1000));

        // Process-less observation allowed (cannot trigger quarantine because lineage == 0).
        let no_proc = MeshObservation::default();
        assert!(verify_obs_owner_with(&no_proc, 1000, |_, _| false, |_, _, _, _| false));

        // Lineage without PID rejected.
        let lin_only = MeshObservation {
            lineage_id: 99,
            ..MeshObservation::default()
        };
        assert!(!verify_obs_owner_with(&lin_only, 1000, |_, _| true, |_, _, _, _| true));

        // Cross-UID PID rejected.
        let cross_pid = MeshObservation {
            pid: 500,
            lineage_id: 77,
            ..MeshObservation::default()
        };
        assert!(!verify_obs_owner_with(&cross_pid, 1000, |_, _| false, |_, _, _, _| true));

        // Same-UID PID with cross-UID or untracked lineage rejected.
        assert!(!verify_obs_owner_with(&cross_pid, 1000, |_, _| true, |_, _, _, _| false));

        // Same-UID PID with matching tracked lineage accepted.
        assert!(verify_obs_owner_with(&cross_pid, 1000, |_, _| true, |u, p, _, l| {
            u == 1000 && p == 500 && l == 77
        }));
    }

    #[test]
    fn b3_honey_trap_observation_and_decoy_enrollment_skip_symlinks() {
        use std::os::unix::fs::symlink;
        let mut frame = [0u8; 128];
        frame[0..8].copy_from_slice(&123_456u64.to_le_bytes()); // ts
        frame[8..16].copy_from_slice(&999u64.to_le_bytes()); // start
        frame[32..40].copy_from_slice(&777u64.to_le_bytes()); // ino
        frame[48..52].copy_from_slice(&42u32.to_le_bytes()); // pid
        frame[60..64].copy_from_slice(&(hearth_abi::Kind::Open as u32).to_le_bytes());
        frame[64..68].copy_from_slice(&(hearth_abi::Class::Credential as u32).to_le_bytes());
        frame[68..72].copy_from_slice(&1000u32.to_le_bytes()); // uid
        frame[124..128].copy_from_slice(&(hearth_abi::Reason::Feed as u32).to_le_bytes());
        let hit = honey_trap_observation(&frame);
        assert!(hit.is_some());
        if let Some((uid, lin, obs)) = hit {
            assert_eq!(uid, 1000);
            assert_eq!(lin, 999 ^ (42u64 << 32));
            assert_eq!(obs.plane, Plane::Deception);
            assert_eq!(obs.tactic, Tactic::Credential);
            assert_eq!(obs.e_value, 40.0);
            assert!(obs.hard_invariant && obs.out_of_envelope);
            assert_eq!(obs.artifact_ino, 777);
        }
        // Normal credential open (Reason::None) must NOT trigger honey trap.
        frame[124..128].copy_from_slice(&(hearth_abi::Reason::None as u32).to_le_bytes());
        assert!(honey_trap_observation(&frame).is_none());

        use std::os::unix::fs::PermissionsExt;
        let home = std::env::temp_dir().join(format!("hearth-honey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let decoys = home.join(".local/share/hearthav-desktop/decoys");
        fs::create_dir_all(&decoys).ok();
        let _ = fs::set_permissions(&decoys, fs::Permissions::from_mode(0o700));
        let real = decoys.join("id_rsa");
        let _ = fs::write(&real, b"FAKE_CANARY");
        let _ = fs::set_permissions(&real, fs::Permissions::from_mode(0o600));
        let _ = symlink(&real, decoys.join("link_rsa"));
        let uid = std::os::unix::fs::MetadataExt::uid(&match fs::metadata(&real) {
            Ok(m) => m,
            Err(e) => panic!("missing canary metadata: {e}"),
        });
        assert_eq!(enroll_user_honey_decoys(uid, &home, 64).len(), 1);
        // Hardlink trap (nlink == 2) MUST be rejected.
        let hard = decoys.join("hard_rsa");
        let _ = fs::write(&hard, b"HARD_CANARY");
        let _ = fs::set_permissions(&hard, fs::Permissions::from_mode(0o600));
        let _ = fs::hard_link(&hard, home.join("hard_alias"));
        assert_eq!(enroll_user_honey_decoys(uid, &home, 64).len(), 1);
        // Group-writable or world-writable decoys dir MUST be rejected.
        let _ = fs::set_permissions(&decoys, fs::Permissions::from_mode(0o770));
        assert!(enroll_user_honey_decoys(uid, &home, 64).is_empty());
        let _ = fs::set_permissions(&decoys, fs::Permissions::from_mode(0o777));
        assert!(enroll_user_honey_decoys(uid, &home, 64).is_empty());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn h2_mesh_obs_timestamp_uses_clock_monotonic() {
        let before = super::super::now();
        let obs_ts = mesh_obs_now_ns();
        let after = super::super::now();
        assert!(obs_ts >= before && obs_ts <= after);
        let raw = br#"{"type_tag":"mesh-obs","plane":2,"tactic":5,"e_value":4.8,"pid":42}"#;
        let obs = parse_mesh_obs(raw, obs_ts);
        assert_eq!(obs.map(|o| o.ts_ns), Some(obs_ts));
    }
}

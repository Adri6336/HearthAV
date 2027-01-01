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
    collections::BTreeSet,
    fs,
    io::Read,
    net::IpAddr,
    path::Path,
};

const MAX_SYSFS_READ: u64 = 128;
const MAX_MESH_OBS_BYTES: usize = 512;
const MAX_TRACKED_QUARANTINES: usize = 128;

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

/// Bounded set of lineages actively quarantined by HearthMesh v2 Cut-the-Fuse,
/// enabling safe administrator reversal via `mesh-release <lineage>`.
#[derive(Default)]
pub(super) struct MeshQuarantines {
    lineages: BTreeSet<u64>,
}

impl MeshQuarantines {
    /// Track `lineage` in the bounded quarantine set, returning any evicted
    /// lineage ID so the caller can release it from the kernel BPF map (M-Core2).
    pub(super) fn track(&mut self, lineage: u64) -> Option<u64> {
        if lineage == 0 {
            return None;
        }
        let evicted =
            if !self.lineages.contains(&lineage) && self.lineages.len() >= MAX_TRACKED_QUARANTINES {
                self.lineages.pop_first()
            } else {
                None
            };
        self.lineages.insert(lineage);
        evicted
    }

    pub(super) fn release(&mut self, lineage: u64) -> bool {
        self.lineages.remove(&lineage)
    }

    pub(super) fn contains(&self, lineage: u64) -> bool {
        self.lineages.contains(&lineage)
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
        if p.quarantine_lineage(lineage, true).is_ok() {
            if let Some(evicted) = quarantines.track(lineage) {
                let _ = p.quarantine_lineage(evicted, false);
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

/// Sync `MeshEngine` power posture & continuous thermal/SoC telemetry opportunistically.
pub(super) fn sync_mesh_power(mesh: &mut MeshEngine) {
    let tel = read_power_telemetry();
    mesh.set_power_telemetry(tel);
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
    fn quarantine_tracker_bounds_evicts_and_releases() {
        let mut q = MeshQuarantines::default();
        assert_eq!(q.track(0), None);
        for i in 1..=MAX_TRACKED_QUARANTINES as u64 {
            assert_eq!(q.track(i), None);
        }
        assert_eq!(q.track(129), Some(1));
        assert_eq!(q.track(130), Some(2));
        // Re-tracking an already present lineage must not evict another entry.
        assert_eq!(q.track(130), None);
        assert!(!q.contains(1));
        assert!(!q.contains(2));
        assert!(q.contains(3));
        assert!(q.contains(130));
        assert!(q.release(130));
        assert!(!q.contains(130));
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

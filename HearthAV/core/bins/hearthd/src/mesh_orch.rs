// SPDX-License-Identifier: GPL-2.0-only
//! **HearthMesh v2** `hearthd` orchestration helpers:
//! - Opportunistic Linux power/thermal reader (`read_power_telemetry()`, zero poll timer)
//! - `CLOCK_MONOTONIC` clock source aligned with BPF event timestamps and `wall.expire(now())`
//! - Reversible `R3+` Cut-the-Fuse quarantine tracker (`apply_mesh_cut_the_fuse`, `mesh-release`)
//! - Compact zero-PII `mesh-obs` parser over the authenticated `wall-cues` listener
//! - Keyed `(dev, ino)` artifact / `session_key` / `taint_flags` frame context extractor

use hearth_fusion::mesh::{
    MeshEngine, MeshMode, MeshObservation, MeshPower, MeshVerdict, Plane, PowerTelemetry, Tactic,
    TAINT_AGENT, TAINT_DOWNLOAD, TAINT_IO_URING, TAINT_MEMFD,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_SYSFS_READ: u64 = 128;
const MAX_MESH_OBS_BYTES: usize = 512;
const MAX_TRACKED_QUARANTINES: usize = 512;
const UNKNOWN_PID_QUARANTINE_TTL_NS: u64 = 1_800_000_000_000; // 1800s
const MAX_DECOY_MANIFEST_BYTES: u64 = 65_536;
const HONEY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const MESH_CKPT_FILE: &str = "mesh-v2.ckpt";
const MESH_CKPT_KEY_FILE: &str = "mesh-v2.key";
const MESH_CKPT_MAX_BYTES: u64 = 32_768;

/// `CLOCK_MONOTONIC` timestamp for incoming desktop `mesh-obs` frames (H2),
/// matching kernel BPF event timestamps and `wall.expire(now())`.
pub(super) fn mesh_obs_now_ns() -> u64 {
    super::now()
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
            let alive = if entry.pid == 0 || entry.start_ticks == 0 {
                now_ns.saturating_sub(entry.inserted_ns) < UNKNOWN_PID_QUARANTINE_TTL_NS
            } else {
                start_ticks_of(entry.pid).is_some_and(|cur| cur == entry.start_ticks)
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

/// Verify via `/proc/<pid>/status` that `pid` is owned exclusively by `uid`.
pub(super) fn pid_belongs_to_uid(pid: u32, uid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 {
        return false;
    }
    let Ok(raw) = fs::read(format!("/proc/{pid}/status")) else {
        return false;
    };
    super::defenses::status_belongs_to_uid(&raw, uid)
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
            if quarantines.is_full() {
                eprintln!(
                    "hearthd: mesh quarantine tracker saturated ({}/{MAX_TRACKED_QUARANTINES} active); skipping BPF insert for lineage={lineage}",
                    quarantines.lineages.len()
                );
                return false;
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
    // Untrusted desktop replies may never claim hard_invariant or verified_trap.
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
        verified_trap: false,
        hard_invariant: false,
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
/// into a `HardInvariant` `Plane::Deception` observation, resolving root lineage via `resolve_lineage`.
pub(super) fn honey_trap_observation_with<F>(
    frame: &[u8; 128],
    mut resolve_lineage: F,
) -> Option<(u32, u64, MeshObservation)>
where
    F: FnMut(u32, u32, u64) -> u64,
{
    let ev = hearth_abi::Event::decode(frame).ok()?;
    if ev.kind != hearth_abi::Kind::Open
        || ev.class != hearth_abi::Class::Credential
        || ev.reason != hearth_abi::Reason::Feed
    {
        return None;
    }
    let resolved = resolve_lineage(ev.uid, ev.pid, ev.start);
    let lin = if resolved != 0 {
        resolved
    } else {
        ev.start ^ (u64::from(ev.pid) << 32)
    };
    let ts_ns = if ev.ts > 0 { ev.ts } else { mesh_obs_now_ns() };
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

/// Convert a kernel-attributed honey-credential decoy open frame (`OPEN + CREDENTIAL + THREAT`)
/// into a `HardInvariant` `Plane::Deception` observation for `HearthMesh`.
#[cfg(test)]
pub(super) fn honey_trap_observation(frame: &[u8; 128]) -> Option<(u32, u64, MeshObservation)> {
    honey_trap_observation_with(frame, |_, pid, start| start ^ (u64::from(pid) << 32))
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = Sha256::digest(key);
        if let Some(dst) = k_block.get_mut(..32) {
            dst.copy_from_slice(&hk);
        }
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= *kb;
        *op ^= *kb;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(i * 2)?)?;
        let lo = hex_nibble(*bytes.get(i * 2 + 1)?)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Match Python `json.dumps(..., ensure_ascii=True, sort_keys=True, separators=(",", ":"))`
/// on a compact `serde_json` string (whose `Map` uses sorted `BTreeMap` order).
fn json_escape_ascii(compact: &str) -> String {
    if compact.is_ascii() {
        return compact.to_owned();
    }
    let mut out = String::with_capacity(compact.len() + 32);
    for ch in compact.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for code_unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{code_unit:04x}"));
            }
        }
    }
    out
}

fn open_dir_nofollow(path: &Path, owner_uid: u32, mode_forbidden: u32) -> Option<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let st = dir.metadata().ok()?;
    if !st.is_dir() || st.uid() != owner_uid || (st.mode() & mode_forbidden != 0) {
        return None;
    }
    Some(dir)
}

fn read_pinned_regular(
    dir: &fs::File,
    name: &str,
    owner_uid: u32,
    mode_forbidden: u32,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if matches!(name, "" | "." | "..") || name.contains('/') || name.contains('\0') {
        return None;
    }
    let path = format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let st = file.metadata().ok()?;
    if !st.is_file()
        || st.uid() != owner_uid
        || (st.mode() & mode_forbidden != 0)
        || st.nlink() != 1
        || st.len() > max_bytes
    {
        return None;
    }
    let mut buf = Vec::with_capacity(st.len() as usize);
    let n = file.take(max_bytes + 1).read_to_end(&mut buf).ok()? as u64;
    if n > max_bytes || n != st.len() {
        return None;
    }
    Some(buf)
}

fn pack_anchor_if_valid(
    st: &fs::Metadata,
    owner_uid: u32,
) -> Option<hearth_abi::contracts::Anchor> {
    use std::os::unix::fs::MetadataExt;
    let (maj, min) = (libc::major(st.dev()), libc::minor(st.dev()));
    if !st.is_file()
        || st.uid() != owner_uid
        || (st.mode() & 0o022 != 0)
        || st.nlink() != 1
        || st.ino() == 0
        || maj > 4095
        || min >= (1 << 20)
    {
        return None;
    }
    Some(hearth_abi::contracts::Anchor {
        ino: st.ino(),
        dev: ((maj << 20) | min) as u32,
        reserved: 0,
    })
}

/// Stat a candidate decoy file strictly beneath `home` via fd-pinned `O_PATH | O_NOFOLLOW`
/// traversal so verifying decoy paths never triggers `IN_OPEN` inotify traps.
fn stat_home_decoy_opath(home: &Path, target: &Path) -> Option<fs::Metadata> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let rel = target.strip_prefix(home).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_str()?;
                if text.is_empty() || text.contains('/') || text.contains('\0') {
                    return None;
                }
                parts.push(text);
            }
            _ => return None,
        }
    }
    let (leaf, parents) = parts.split_last()?;
    let mut cur = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(home)
        .ok()?;
    for seg in parents {
        let next = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}/{seg}", cur.as_raw_fd()))
            .ok()?;
        cur = next;
    }
    let pin = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}/{leaf}", cur.as_raw_fd()))
        .ok()?;
    pin.metadata().ok()
}

fn push_unique_anchor(
    out: &mut Vec<hearth_abi::contracts::Anchor>,
    seen: &mut BTreeSet<(u64, u32)>,
    anchor: hearth_abi::contracts::Anchor,
    limit: usize,
) {
    if out.len() < limit && seen.insert((anchor.ino, anchor.dev)) {
        out.push(anchor);
    }
}

/// Enroll verified credential decoys from `<state_dir>/deception.json` (HMAC-SHA256
/// authenticated with `<state_dir>/deception.key`), skipping `doc_ransom` so ordinary
/// document reads never fire `CREDENTIAL + THREAT`.
///
/// Note: `decoy-inodes.json` v2 written by `deception_decoys.py` is an opaque salted
/// predicate envelope with zero raw inode numbers or paths on disk, so this function
/// reads the authenticated `deception.json` manifest instead and verifies each path
/// via fd-pinned `O_PATH | O_NOFOLLOW` + `fstat` (zero `IN_OPEN` trigger on decoys).
fn enroll_manifest_decoys(
    uid: u32,
    home: &Path,
    state_dir: &Path,
    limit: usize,
    out: &mut Vec<hearth_abi::contracts::Anchor>,
    seen: &mut BTreeSet<(u64, u32)>,
) {
    use std::os::unix::fs::MetadataExt;
    if out.len() >= limit {
        return;
    }
    let Some(dir) = open_dir_nofollow(state_dir, uid, 0o022) else {
        return;
    };
    let Some(key) = read_pinned_regular(&dir, "deception.key", uid, 0o077, 32) else {
        return;
    };
    if key.len() != 32 {
        return;
    }
    let Some(raw) =
        read_pinned_regular(&dir, "deception.json", uid, 0o077, MAX_DECOY_MANIFEST_BYTES)
    else {
        return;
    };
    let Ok(env) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return;
    };
    let Some(obj) = env.as_object() else { return };
    if obj.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
        return;
    }
    let Some(data) = obj.get("data").filter(|v| v.is_object()) else {
        return;
    };
    let Some(mac_bytes) = obj
        .get("mac")
        .and_then(serde_json::Value::as_str)
        .and_then(hex_decode_32)
    else {
        return;
    };
    let Ok(compact) = serde_json::to_string(data) else {
        return;
    };
    let canonical = json_escape_ascii(&compact);
    let expected = hmac_sha256_bytes(&key, canonical.as_bytes());
    if !ct_eq(&mac_bytes, &expected) {
        return;
    }
    for group in ["decoys", "zombies"] {
        let Some(items) = data.get(group).and_then(serde_json::Value::as_array) else {
            continue;
        };
        for item in items {
            if out.len() >= limit {
                return;
            }
            let Some(m) = item.as_object() else { continue };
            let role = m.get("role").and_then(serde_json::Value::as_str).unwrap_or("");
            if !matches!(role, "ssh_cred" | "config_cred" | "zombie_cred") {
                continue;
            }
            let Some(path_str) = m.get("path").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(item_ino) = m.get("ino").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(item_dev) = m.get("dev").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(st) = stat_home_decoy_opath(home, Path::new(path_str)) else {
                continue;
            };
            if st.ino() != item_ino || st.dev() != item_dev {
                continue;
            }
            if let Some(anchor) = pack_anchor_if_valid(&st, uid) {
                push_unique_anchor(out, seen, anchor, limit);
            }
        }
    }
}

/// Collect up to `limit` regular canary files owned by `uid` from
/// `<home>/.local/share/hearthav-desktop/decoys/` and verified `deception.json`
/// manifests under `<home>/.local/state/{hearthav,hearthav-desktop}/` using
/// `O_NOFOLLOW` + fd-pinned traversal + `fstat` (rejects symlinks, hardlinks, and
/// group/world-writable directories or files).
pub(super) fn enroll_user_honey_decoys(
    uid: u32,
    home: &Path,
    limit: usize,
) -> Vec<hearth_abi::contracts::Anchor> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let dir_path = home.join(".local/share/hearthav-desktop/decoys");
    if let Some(dir) = open_dir_nofollow(&dir_path, uid, 0o022) {
        let dir_proc = format!("/proc/self/fd/{}", dir.as_raw_fd());
        if let Ok(entries) = fs::read_dir(&dir_proc) {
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
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(format!("{dir_proc}/{name}"))
                else {
                    continue;
                };
                let Ok(st) = file.metadata() else { continue };
                if let Some(anchor) = pack_anchor_if_valid(&st, uid) {
                    push_unique_anchor(&mut out, &mut seen, anchor, limit);
                }
            }
        }
    }
    for rel in [".local/state/hearthav", ".local/state/hearthav-desktop"] {
        if out.len() >= limit {
            break;
        }
        enroll_manifest_decoys(uid, home, &home.join(rel), limit, &mut out, &mut seen);
    }
    out
}

/// Decode and ingest a kernel-attributed honey-credential decoy frame, if matched,
/// resolving the real kernel `proc_lineage` root from `host.wall`.
pub(super) fn handle_honey_trap(
    frame: &[u8; 128],
    mesh: &mut MeshEngine,
    host: &mut super::Host,
    pipeline: &mut hearth_fusion::Pipeline,
) {
    if let Some((huid, hlin, hobs)) = honey_trap_observation_with(frame, |uid, pid, start| {
        host.wall.kernel_lineage_for(uid, pid, start)
    }) {
        let hv = mesh.ingest(&hobs);
        host.apply_mesh_verdict(pipeline, mesh.mode(), Some(huid), hobs.pid, hlin, &hv, hobs.ts_ns);
    }
}

type PathStamp = Option<(u64, u64, i64, i64, u64)>;

fn path_stamp_no_open(path: &Path) -> PathStamp {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
}

fn collect_honey_stamps(uids: &[u32]) -> BTreeMap<PathBuf, PathStamp> {
    let mut stamps = BTreeMap::new();
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return stamps;
    };
    for &uid in uids {
        let Some(home) = passwd.lines().find_map(|row| {
            let mut f = row.split(':');
            (f.nth(2)?.parse::<u32>().ok() == Some(uid)).then_some(())?;
            let h = f.nth(2)?;
            (h.starts_with('/') && h != "/").then(|| Path::new(h))
        }) else {
            continue;
        };
        for rel in [
            ".local/share/hearthav-desktop/decoys",
            ".local/state/hearthav/deception.json",
            ".local/state/hearthav-desktop/deception.json",
        ] {
            let p = home.join(rel);
            stamps.insert(p.clone(), path_stamp_no_open(&p));
        }
    }
    stamps
}

/// Enroll up to 64 honey-credential decoy anchors across all enrolled UIDs.
pub(super) fn enroll_honey_decoys(plane: Option<&mut hearth_bpf::Plane>, uids: &[u32]) {
    let Some(p) = plane else { return };
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else { return };
    let mut anchors = Vec::new();
    let mut seen = BTreeSet::new();
    let per_user_cap = (64 / uids.len().max(1)).max(1);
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
            for a in enroll_user_honey_decoys(uid, h, (64 - anchors.len()).min(per_user_cap)) {
                push_unique_anchor(&mut anchors, &mut seen, a, 64);
            }
        }
    }
    let _ = p.set_honey_inodes(&anchors);
}

fn derive_boot_ckpt_key(master: &[u8; 32], boot_id: &str) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"hearthmesh-v2-ckpt-boot:");
    h.update(master);
    h.update(b":");
    h.update(boot_id.as_bytes());
    let mut derived = Zeroizing::new([0u8; 32]);
    derived.copy_from_slice(&h.finalize());
    derived
}

fn mesh_state_sig(mesh: &MeshEngine) -> (u64, usize, usize, bool) {
    let s = mesh.stats();
    (s.total_events, s.latch_entities, s.cold_entities, s.learning_frozen)
}

fn create_private_file_atomic(
    state: &Path,
    owner_uid: u32,
    tmp_name: &str,
    dest_name: &str,
    bytes: &[u8],
) -> bool {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let Some(dir) = open_dir_nofollow(state, owner_uid, 0o077) else {
        return false;
    };
    let tmp_path = format!("/proc/self/fd/{}/{tmp_name}", dir.as_raw_fd());
    let Ok(mut file) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
    else {
        return false;
    };
    let wrote = file.write_all(bytes).is_ok() && file.sync_all().is_ok();
    drop(file);
    let tmp_fs = state.join(tmp_name);
    if !wrote {
        let _ = fs::remove_file(&tmp_fs);
        return false;
    }
    if fs::rename(&tmp_fs, state.join(dest_name)).is_err() {
        let _ = fs::remove_file(&tmp_fs);
        return false;
    }
    dir.sync_all().is_ok()
}

fn load_or_create_mesh_master_key(state: &Path, owner_uid: u32) -> Option<Zeroizing<[u8; 32]>> {
    let dir = open_dir_nofollow(state, owner_uid, 0o077)?;
    if let Some(raw) = read_pinned_regular(&dir, MESH_CKPT_KEY_FILE, owner_uid, 0o077, 32) {
        if raw.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&raw);
            return Some(key);
        }
        eprintln!("hearthd: mesh checkpoint key has invalid length; failing closed");
        return None;
    }
    // Fail closed if a checkpoint exists without a readable, valid key file.
    if state.join(MESH_CKPT_KEY_FILE).symlink_metadata().is_ok()
        || state.join(MESH_CKPT_FILE).symlink_metadata().is_ok()
    {
        eprintln!("hearthd: mesh checkpoint or key unreadable/missing; failing closed");
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut rng = fs::File::open("/dev/urandom").ok()?;
    rng.read_exact(key.as_mut()).ok()?;
    let tmp = format!(".{MESH_CKPT_KEY_FILE}.tmp.{}", std::process::id());
    if !create_private_file_atomic(state, owner_uid, &tmp, MESH_CKPT_KEY_FILE, key.as_ref()) {
        return None;
    }
    Some(key)
}

fn load_mesh_checkpoint(
    mesh: &mut MeshEngine,
    state: &Path,
    owner_uid: u32,
    key: &[u8; 32],
    now_ns: u64,
) -> bool {
    let Some(dir) = open_dir_nofollow(state, owner_uid, 0o077) else {
        return false;
    };
    let Some(blob) =
        read_pinned_regular(&dir, MESH_CKPT_FILE, owner_uid, 0o077, MESH_CKPT_MAX_BYTES)
    else {
        return false;
    };
    match mesh.import_checkpoint(&blob, key, now_ns) {
        Ok(()) => true,
        Err(err) => {
            eprintln!("hearthd: ignoring mesh checkpoint ({err})");
            false
        }
    }
}

fn save_mesh_checkpoint(
    mesh: &MeshEngine,
    state: &Path,
    owner_uid: u32,
    key: &[u8; 32],
    now_ns: u64,
) -> bool {
    let Ok(blob) = mesh.export_checkpoint(key, 0, now_ns) else {
        return false;
    };
    let tmp = format!(".{MESH_CKPT_FILE}.tmp.{}.{}", std::process::id(), now_ns);
    create_private_file_atomic(state, owner_uid, &tmp, MESH_CKPT_FILE, &blob)
}

/// Owned `hearthd` runtime wrapper for `MeshEngine`, power posture, periodic honey-decoy
/// refresh (zero-`IN_OPEN` stamp gated), and boot-bound HMAC `0600` checkpoint persistence.
pub(super) struct MeshRuntime {
    pub(super) mesh: MeshEngine,
    last_battery: Option<bool>,
    state_dir: Option<(PathBuf, u32)>,
    ckpt_key: Option<Zeroizing<[u8; 32]>>,
    last_saved_sig: (u64, usize, usize, bool),
    last_honey_refresh: Instant,
    honey_stamps: BTreeMap<PathBuf, PathStamp>,
}

impl MeshRuntime {
    pub(super) fn start(
        mode: MeshMode,
        state: &Path,
        host: &mut super::Host,
        uids: &[u32],
    ) -> Self {
        use std::os::unix::fs::MetadataExt;
        let mut mesh = MeshEngine::new(mode, MeshPower::Battery);
        let owner_uid = state.metadata().ok().map(|m| m.uid());
        let ckpt_key = owner_uid.and_then(|uid| {
            let master = load_or_create_mesh_master_key(state, uid)?;
            let bid = hearth_trust::boot_id().ok()?;
            Some(derive_boot_ckpt_key(&master, &bid))
        });
        if let (Some(uid), Some(key)) = (owner_uid, ckpt_key.as_ref()) {
            let _ = load_mesh_checkpoint(&mut mesh, state, uid, key, mesh_obs_now_ns());
        }
        let mut last_battery = None;
        sync_mesh_power(&mut mesh, host.plane.as_mut(), &mut last_battery);
        let honey_stamps = collect_honey_stamps(uids);
        enroll_honey_decoys(host.plane.as_mut(), uids);
        let last_saved_sig = mesh_state_sig(&mesh);
        Self {
            mesh,
            last_battery,
            state_dir: owner_uid.map(|uid| (state.to_path_buf(), uid)),
            ckpt_key,
            last_saved_sig,
            last_honey_refresh: Instant::now(),
            honey_stamps,
        }
    }

    pub(super) fn checkpoint(
        &mut self,
        host: &mut super::Host,
        uids: &[u32],
        next_mode: MeshMode,
    ) {
        sync_mesh_power(&mut self.mesh, host.plane.as_mut(), &mut self.last_battery);
        if self.mesh.mode() != next_mode {
            self.mesh.set_mode(next_mode);
        }
        if self.last_honey_refresh.elapsed() >= HONEY_REFRESH_INTERVAL {
            let stamps = collect_honey_stamps(uids);
            if stamps != self.honey_stamps {
                enroll_honey_decoys(host.plane.as_mut(), uids);
                self.honey_stamps = stamps;
            }
            self.last_honey_refresh = Instant::now();
        }
        if mesh_state_sig(&self.mesh) != self.last_saved_sig {
            self.flush_checkpoint();
        }
    }

    pub(super) fn flush_checkpoint(&mut self) {
        if let (Some((state, uid)), Some(key)) = (self.state_dir.as_ref(), self.ckpt_key.as_ref()) {
            if save_mesh_checkpoint(&self.mesh, state, *uid, key, mesh_obs_now_ns()) {
                self.last_saved_sig = mesh_state_sig(&self.mesh);
            }
        }
    }
}

impl Drop for MeshRuntime {
    fn drop(&mut self) {
        if mesh_state_sig(&self.mesh) != self.last_saved_sig {
            self.flush_checkpoint();
        }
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
        assert!(super::super::defenses::status_belongs_to_uid(own_status, 1000));
        assert!(!super::super::defenses::status_belongs_to_uid(other_status, 1000));
        assert!(!super::super::defenses::status_belongs_to_uid(setuid_status, 1000));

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

    #[test]
    fn honey_trap_resolves_inherited_root_and_enrolls_signed_manifest() {
        use std::os::unix::{
            fs::{symlink, MetadataExt, PermissionsExt},
            io::AsRawFd,
        };
        let mut frame = [0u8; 128];
        frame[0..8].copy_from_slice(&50_000u64.to_le_bytes());
        frame[8..16].copy_from_slice(&888u64.to_le_bytes());
        frame[32..40].copy_from_slice(&444u64.to_le_bytes());
        frame[48..52].copy_from_slice(&77u32.to_le_bytes());
        frame[60..64].copy_from_slice(&(hearth_abi::Kind::Open as u32).to_le_bytes());
        frame[64..68].copy_from_slice(&(hearth_abi::Class::Credential as u32).to_le_bytes());
        frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
        frame[124..128].copy_from_slice(&(hearth_abi::Reason::Feed as u32).to_le_bytes());
        let resolved = honey_trap_observation_with(&frame, |u, p, s| {
            if (u, p, s) == (1000, 77, 888) { 0xCAFE_0001 } else { 0 }
        });
        assert!(matches!(resolved, Some((1000, 0xCAFE_0001, ref o)) if o.lineage_id == 0xCAFE_0001));
        let fallback = honey_trap_observation_with(&frame, |_, _, _| 0);
        assert!(matches!(fallback, Some((1000, lin, _)) if lin == (888 ^ (77u64 << 32))));

        // Build an HMAC-authenticated deception.json manifest with ssh_cred, config_cred,
        // zombie_cred, doc_ransom (MUST skip), wrong-ino, hardlink, symlink, and traversal.
        let base = std::env::temp_dir().join(format!("hearth-manifest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join(".local/state/hearthav");
        let ssh_dir = base.join(".ssh");
        let cfg_dir = base.join(".local/share/.sync-profile-abc123");
        let docs_dir = base.join("Documents");
        for d in [&base, &state_dir, &ssh_dir, &cfg_dir, &docs_dir] {
            let _ = fs::create_dir_all(d);
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
        }
        let mk = |p: &Path, mode: u32| -> Option<fs::Metadata> {
            fs::write(p, b"canary-payload").ok()?;
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).ok()?;
            fs::metadata(p).ok()
        };
        let (ssh_p, cfg_p, zom_p, doc_p, hard_p) = (
            ssh_dir.join("id_ed25519_test"),
            cfg_dir.join("credentials.conf"),
            ssh_dir.join("id_old"),
            docs_dir.join("notes.pdf"),
            ssh_dir.join("hard_key"),
        );
        let (Some(ssh_m), Some(cfg_m), Some(zom_m), Some(doc_m), Some(hard_m)) = (
            mk(&ssh_p, 0o600),
            mk(&cfg_p, 0o600),
            mk(&zom_p, 0o600),
            mk(&doc_p, 0o644),
            mk(&hard_p, 0o600),
        ) else {
            panic!("failed creating fixture decoy files");
        };
        let _ = fs::hard_link(&hard_p, base.join("hard_alias"));
        let sym_p = ssh_dir.join("sym_key");
        let _ = symlink(&ssh_p, &sym_p);
        let uid = ssh_m.uid();
        let data = serde_json::json!({
            "decoys": [
                {"role": "ssh_cred", "path": ssh_p, "dev": ssh_m.dev(), "ino": ssh_m.ino()},
                {"role": "config_cred", "path": cfg_p, "dev": cfg_m.dev(), "ino": cfg_m.ino()},
                {"role": "doc_ransom", "path": doc_p, "dev": doc_m.dev(), "ino": doc_m.ino()},
                {"role": "ssh_cred", "path": hard_p, "dev": hard_m.dev(), "ino": hard_m.ino()},
                {"role": "ssh_cred", "path": sym_p, "dev": ssh_m.dev(), "ino": ssh_m.ino()},
                {"role": "ssh_cred", "path": ssh_p, "dev": ssh_m.dev(), "ino": ssh_m.ino() + 999},
                {"role": "ssh_cred", "path": base.join("../outside"), "dev": 1, "ino": 1},
            ],
            "zombies": [
                {"role": "zombie_cred", "path": zom_p, "dev": zom_m.dev(), "ino": zom_m.ino()},
            ]
        });
        let key = [0x5Au8; 32];
        let Ok(compact) = serde_json::to_string(&data) else { panic!("json serialize") };
        let mac_bytes = hmac_sha256_bytes(&key, json_escape_ascii(&compact).as_bytes());
        let mut mac_hex = String::with_capacity(64);
        for b in mac_bytes {
            mac_hex.push_str(&format!("{b:02x}"));
        }
        let env = serde_json::json!({"v": 1, "mac": mac_hex, "data": data});
        let key_p = state_dir.join("deception.key");
        let man_p = state_dir.join("deception.json");
        let _ = fs::write(&key_p, key);
        let _ = fs::set_permissions(&key_p, fs::Permissions::from_mode(0o600));
        let Ok(env_bytes) = serde_json::to_vec(&env) else { panic!("env serialize") };
        let _ = fs::write(&man_p, env_bytes);
        let _ = fs::set_permissions(&man_p, fs::Permissions::from_mode(0o600));
        let anchors = enroll_user_honey_decoys(uid, &base, 64);
        let inos: BTreeSet<u64> = anchors.iter().map(|a| a.ino).collect();
        assert_eq!(inos, BTreeSet::from([ssh_m.ino(), cfg_m.ino(), zom_m.ino()]));
        // Ensure doc_ransom is excluded and non-ASCII escape matches Python ensure_ascii=True.
        assert!(!inos.contains(&doc_m.ino()));
        assert_eq!(json_escape_ascii("\"caf\u{00e9}\""), "\"caf\\u00e9\"");
        // Group-readable manifest or bad HMAC MUST fail closed.
        let _ = fs::set_permissions(&man_p, fs::Permissions::from_mode(0o640));
        assert!(enroll_user_honey_decoys(uid, &base, 64).is_empty());
        let _ = fs::set_permissions(&man_p, fs::Permissions::from_mode(0o600));
        let bad_env = serde_json::json!({"v": 1, "mac": "0".repeat(64), "data": data});
        let Ok(bad_bytes) = serde_json::to_vec(&bad_env) else { panic!("bad env") };
        let _ = fs::write(&man_p, bad_bytes);
        let _ = fs::set_permissions(&man_p, fs::Permissions::from_mode(0o600));
        assert!(enroll_user_honey_decoys(uid, &base, 64).is_empty());
        let _ = key_p.as_os_str().len();
        let _ = std::fs::File::open(&base).map(|f| f.as_raw_fd());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_checkpoint_round_trips_same_boot_and_fails_closed_otherwise() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let state = std::env::temp_dir().join(format!("hearth-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let _ = fs::create_dir_all(&state);
        let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o700));
        let Ok(st) = fs::metadata(&state) else { panic!("state metadata") };
        let uid = st.uid();
        let Some(master) = load_or_create_mesh_master_key(&state, uid) else {
            panic!("master key creation failed");
        };
        assert_eq!(
            fs::metadata(state.join(MESH_CKPT_KEY_FILE)).map(|m| m.mode() & 0o777).ok(),
            Some(0o600)
        );
        let key_boot_a = derive_boot_ckpt_key(&master, "boot-aaa");
        let key_boot_b = derive_boot_ckpt_key(&master, "boot-bbb");
        let mut src = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let t0 = 10 * hearth_abi::SECOND;
        let _ = src.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Integrity,
            tactic: Tactic::PrivEsc,
            e_value: 20.0,
            pid: 55,
            start_ns: 100,
            lineage_id: 0xDEAD_0001,
            hard_invariant: true,
            ..Default::default()
        });
        assert!(src.learning_frozen());
        assert!(save_mesh_checkpoint(&src, &state, uid, &key_boot_a, t0 + 1_000_000));
        let ckpt_path = state.join(MESH_CKPT_FILE);
        assert_eq!(fs::metadata(&ckpt_path).map(|m| m.mode() & 0o777).ok(), Some(0o600));

        // Same boot ID restores latched hard_integrity freeze.
        let mut dst = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        assert!(load_mesh_checkpoint(&mut dst, &state, uid, &key_boot_a, t0 + 2_000_000));
        assert!(dst.learning_frozen());

        // Different boot ID fails closed without mutating fresh engine.
        let mut other_boot = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        assert!(!load_mesh_checkpoint(&mut other_boot, &state, uid, &key_boot_b, t0 + 2_000_000));
        assert!(!other_boot.learning_frozen());

        // Group-readable mode fails closed.
        let _ = fs::set_permissions(&ckpt_path, fs::Permissions::from_mode(0o644));
        let mut bad_mode = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        assert!(!load_mesh_checkpoint(&mut bad_mode, &state, uid, &key_boot_a, t0 + 2_000_000));
        assert!(!bad_mode.learning_frozen());

        // Missing key while checkpoint exists fails closed.
        let _ = fs::set_permissions(&ckpt_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_file(state.join(MESH_CKPT_KEY_FILE));
        assert!(load_or_create_mesh_master_key(&state, uid).is_none());

        // Symlinked checkpoint fails closed.
        let real = state.join("real.ckpt");
        let _ = fs::rename(&ckpt_path, &real);
        let _ = symlink(&real, &ckpt_path);
        let mut sym = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        assert!(!load_mesh_checkpoint(&mut sym, &state, uid, &key_boot_a, t0 + 2_000_000));
        let _ = fs::remove_dir_all(&state);
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! Zero-PII HMAC-SHA256 authenticated cross-reboot checkpoint for `HearthMesh v2`.
//!
//! Envelope (`<= 32_768` bytes, `DESIGN_CONTRACT.md` §7):
//! `b"HMESHV2\0"` (8 B) | `version: u32 LE = 2` | `boot_offset_ns: u64 LE` |
//! `saved_boottime_ns: u64 LE` | `payload_len: u32 LE` | `payload_bytes` |
//! `hmac_sha256: [u8; 32]`.
//!
//! Contains strictly keyed numeric identifiers, timestamps, flags, latched
//! `CauseSlot`s, hot `inode_bridge` tokens, and `SessionCluster` summaries —
//! zero raw paths, IPs, hostnames, usernames, or command lines.
//!
//! Implemented in pure zero-dependency `#![forbid(unsafe_code)]` Rust using
//! FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 with constant-time MAC check.

use super::cluster::{
    ClusterContrib, SessionCluster, CLUSTER_CONTRIB_SLOTS, MAX_CLUSTERS,
    MAX_CLUSTER_CONTRIB_PER_PID,
};
use super::efuse::{
    CauseSlot, EntityState, Plane, Tactic, CALIBRATOR_MAX_MULT, CALIBRATOR_MIN_MULT,
    CALIBRATOR_SLOTS, CAUSE_RING_SLOTS, MAX_PLANE_E, PLANE_COUNT,
};
use super::{BridgeEntry, MeshEngine};

/// Maximum tolerated forward clock skew (`60 s`) for `saved_boottime_ns` (`RC2-06`).
pub const CHECKPOINT_MAX_FUTURE_SKEW_NS: u64 = 60_000_000_000;

/// 8-byte envelope header magic.
pub const CHECKPOINT_MAGIC: [u8; 8] = *b"HMESHV2\0";
/// Envelope format version (strictly fail-closed on mismatch).
pub const CHECKPOINT_VERSION: u32 = 2;
/// Maximum total serialized checkpoint size (`32 KiB`).
pub const CHECKPOINT_MAX_BYTES: usize = 32_768;
/// Header length (`magic + version + boot_offset_ns + saved_boottime_ns + payload_len`).
pub const CHECKPOINT_HEADER_LEN: usize = 32;
/// HMAC-SHA256 trailer length.
pub const CHECKPOINT_MAC_LEN: usize = 32;
/// Minimum required HMAC key length in bytes matching Python (`RC-08`).
pub const CHECKPOINT_MIN_KEY_LEN: usize = 16;
/// Maximum payload bytes inside `CHECKPOINT_MAX_BYTES`.
const MAX_PAYLOAD_LEN: usize = CHECKPOINT_MAX_BYTES - CHECKPOINT_HEADER_LEN - CHECKPOINT_MAC_LEN;

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Pure safe FIPS 180-4 SHA-256 hash.
pub(crate) fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            let base = i * 4;
            let bytes = [
                chunk.get(base).copied().unwrap_or(0),
                chunk.get(base + 1).copied().unwrap_or(0),
                chunk.get(base + 2).copied().unwrap_or(0),
                chunk.get(base + 3).copied().unwrap_or(0),
            ];
            if let Some(dst) = w.get_mut(i) {
                *dst = u32::from_be_bytes(bytes);
            }
        }
        for i in 16..64 {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(dst) = w.get_mut(i) {
                *dst = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let ki = SHA256_K.get(i).copied().unwrap_or(0);
            let wi = w.get(i).copied().unwrap_or(0);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for (dst, v) in h.iter_mut().zip(add.iter()) {
            *dst = dst.wrapping_add(*v);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let base = i * 4;
        if let Some(dst) = out.get_mut(base..base + 4) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

/// Pure safe RFC 2104 HMAC-SHA256.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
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
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    let (head, tail) = outer.split_at_mut(64);
    head.copy_from_slice(&opad);
    tail.copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Constant-time 32-byte MAC equality check.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("checkpoint overflow")?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or("checkpoint truncated")?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        let s = self.take(1)?;
        s.first().copied().ok_or("checkpoint truncated")
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let s = self.take(2)?;
        let arr: [u8; 2] = s.try_into().map_err(|_| "checkpoint truncated")?;
        Ok(u16::from_le_bytes(arr))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let s = self.take(4)?;
        let arr: [u8; 4] = s.try_into().map_err(|_| "checkpoint truncated")?;
        Ok(u32::from_le_bytes(arr))
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        let s = self.take(8)?;
        let arr: [u8; 8] = s.try_into().map_err(|_| "checkpoint truncated")?;
        Ok(u64::from_le_bytes(arr))
    }

    fn f64_pos(&mut self, allow_zero: bool) -> Result<f64, &'static str> {
        let bits = self.u64()?;
        let val = f64::from_bits(bits);
        if !val.is_finite() || (allow_zero && val < 0.0) || (!allow_zero && val <= 0.0) {
            return Err("checkpoint invalid float");
        }
        Ok(val)
    }
}

fn tactic_from_u8(v: u8) -> Result<Tactic, &'static str> {
    match v {
        0 => Ok(Tactic::Recon),
        1 => Ok(Tactic::InitialAccess),
        2 => Ok(Tactic::Execution),
        3 => Ok(Tactic::Persistence),
        4 => Ok(Tactic::PrivEsc),
        5 => Ok(Tactic::DefenseEvasion),
        6 => Ok(Tactic::Credential),
        7 => Ok(Tactic::Lateral),
        8 => Ok(Tactic::ExfilC2),
        9 => Ok(Tactic::Impact),
        _ => Err("checkpoint invalid tactic"),
    }
}

fn rebase_ts(ts: u64, saved_bt: u64, now_bt: u64) -> u64 {
    if ts == 0 {
        return 0;
    }
    let age = saved_bt.saturating_sub(ts);
    now_bt.saturating_sub(age).max(1)
}

/// Encode a zero-PII HMAC-SHA256 authenticated checkpoint (`<= 32 KiB`).
pub(super) fn export_checkpoint(
    engine: &MeshEngine,
    key: &[u8],
    boot_offset_ns: u64,
    saved_boottime_ns: u64,
) -> Result<Vec<u8>, &'static str> {
    if key.len() < CHECKPOINT_MIN_KEY_LEN {
        return Err("checkpoint key must be >= 16 bytes");
    }
    let mut payload = Vec::with_capacity(4096);

    // 1. Entities (latched + cold, sorted with latched/hard invariants & highest peak_log_e_q first, matching Python).
    let mut entities: Vec<&EntityState> = engine
        .latch
        .values()
        .chain(engine.cold.map.values().map(|(_, v)| v))
        .collect();
    entities.sort_by_key(|b| std::cmp::Reverse((b.latched, b.latch_priority())));
    let mut ent_bytes = Vec::new();
    let mut ent_count = 0u16;
    for ent in entities {
        if ent.entity_key == 0 {
            continue;
        }
        let mut slots: Vec<&CauseSlot> = ent
            .cause_ring
            .iter()
            .filter(|s| s.cause_key != 0 && s.peak_e.is_finite() && s.peak_e > 1.05 && s.plane < PLANE_COUNT as u8)
            .collect();
        slots.truncate(CAUSE_RING_SLOTS);
        if slots.is_empty()
            && !ent.hard_canary
            && !ent.hard_integrity
            && !ent.discount_revoked
            && !ent.esys_protected
        {
            continue;
        }
        let rec_len = 18 + slots.len() * 27;
        // Reserve room for counts (6 B) and minimal bridge/cluster sections.
        if ent_bytes.len().saturating_add(rec_len).saturating_add(6) > MAX_PAYLOAD_LEN - 4096 {
            break;
        }
        let flags = u8::from(ent.hard_canary)
            | (u8::from(ent.hard_integrity) << 1)
            | (u8::from(ent.discount_revoked) << 2)
            | (u8::from(ent.latched) << 3)
            | (u8::from(ent.esys_protected) << 4);
        ent_bytes.extend_from_slice(&ent.entity_key.to_le_bytes());
        ent_bytes.extend_from_slice(&ent.last_seen_ns.to_le_bytes());
        ent_bytes.push(flags);
        ent_bytes.push(slots.len() as u8);
        for s in slots {
            // Pack `primary_tactic` (0..10 encoded as 1..10, 0 = unset) in bits 12..16 (`RC2-03`).
            let pt_bits = if s.primary_tactic < 10 {
                (u16::from(s.primary_tactic) + 1) << 12
            } else {
                0
            };
            let tactics_wire = (s.tactics_mask & 0x03FF) | pt_bits;
            ent_bytes.extend_from_slice(&s.cause_key.to_le_bytes());
            ent_bytes.extend_from_slice(&s.peak_e.min(MAX_PLANE_E).to_le_bytes());
            ent_bytes.extend_from_slice(&s.last_ts_ns.to_le_bytes());
            ent_bytes.extend_from_slice(&tactics_wire.to_le_bytes());
            ent_bytes.push(s.plane);
        }
        ent_count = ent_count.saturating_add(1);
    }

    // 2. Hot inode_bridge entries.
    let mut ino_bytes = Vec::new();
    let mut ino_count = 0u16;
    let remaining_after_ent = MAX_PAYLOAD_LEN
        .saturating_sub(6)
        .saturating_sub(ent_bytes.len());
    let ino_budget = remaining_after_ent / 2;
    for (&ino, entry) in engine.inode_bridge.hot_iter() {
        if !entry.e_val.is_finite() || entry.e_val <= 1.0 {
            continue;
        }
        if ino_bytes.len().saturating_add(42) > ino_budget {
            break;
        }
        ino_bytes.extend_from_slice(&ino.to_le_bytes());
        ino_bytes.extend_from_slice(&entry.src_entity.to_le_bytes());
        ino_bytes.extend_from_slice(&entry.ts_ns.to_le_bytes());
        ino_bytes.extend_from_slice(&entry.cause_key.to_le_bytes());
        ino_bytes.extend_from_slice(&entry.e_val.min(MAX_PLANE_E).to_le_bytes());
        ino_bytes.push(entry.plane as u8);
        ino_bytes.push(entry.tactic as u8);
        ino_count = ino_count.saturating_add(1);
    }

    // 4. Optional trailing calibrator section (omitted when all slots are neutral 1.0).
    let mut cal_bytes = Vec::new();
    let mut cal_count = 0u8;
    for (idx, &mult) in engine.calibrator.multipliers().iter().enumerate() {
        if mult.is_finite() && (mult - 1.0).abs() > 1e-12 {
            cal_bytes.push(idx as u8);
            cal_bytes.extend_from_slice(&mult.clamp(CALIBRATOR_MIN_MULT, CALIBRATOR_MAX_MULT).to_le_bytes());
            cal_count = cal_count.saturating_add(1);
        }
    }
    let cal_overhead = if cal_count > 0 { 1 + cal_bytes.len() } else { 0 };

    // 3. SessionCluster summaries (hot first).
    let mut cl_bytes = Vec::new();
    let mut cl_count = 0u16;
    let cl_budget = MAX_PAYLOAD_LEN
        .saturating_sub(6)
        .saturating_sub(ent_bytes.len())
        .saturating_sub(ino_bytes.len())
        .saturating_sub(cal_overhead);
    for cluster in engine.clusters.iter_prioritized() {
        if cluster.session_key == 0 {
            continue;
        }
        let contribs: Vec<&ClusterContrib> = cluster
            .contribs
            .iter()
            .filter(|c| c.pid != 0 && c.log_e.is_finite() && c.log_e > 0.0 && c.plane < PLANE_COUNT as u8 && c.tactic < 10)
            .take(CLUSTER_CONTRIB_SLOTS)
            .collect();
        if contribs.is_empty() {
            continue;
        }
        let rec_len = 18 + contribs.len() * 30;
        if cl_bytes.len().saturating_add(rec_len) > cl_budget {
            break;
        }
        cl_bytes.extend_from_slice(&cluster.session_key.to_le_bytes());
        cl_bytes.extend_from_slice(&cluster.last_seen_ns.to_le_bytes());
        cl_bytes.push(u8::from(cluster.latched));
        cl_bytes.push(contribs.len() as u8);
        for c in contribs {
            cl_bytes.extend_from_slice(&c.cause_key.to_le_bytes());
            cl_bytes.extend_from_slice(&c.pid.to_le_bytes());
            cl_bytes.push(c.plane);
            cl_bytes.push(c.tactic);
            cl_bytes.extend_from_slice(&c.log_e.to_le_bytes());
            cl_bytes.extend_from_slice(&c.ts_ns.to_le_bytes());
        }
        cl_count = cl_count.saturating_add(1);
    }

    payload.extend_from_slice(&ent_count.to_le_bytes());
    payload.extend_from_slice(&ent_bytes);
    payload.extend_from_slice(&ino_count.to_le_bytes());
    payload.extend_from_slice(&ino_bytes);
    payload.extend_from_slice(&cl_count.to_le_bytes());
    payload.extend_from_slice(&cl_bytes);
    if cal_count > 0 {
        payload.push(cal_count);
        payload.extend_from_slice(&cal_bytes);
    }

    if payload.len() > MAX_PAYLOAD_LEN {
        return Err("checkpoint exceeds 32 KiB limit");
    }

    let mut out = Vec::with_capacity(CHECKPOINT_HEADER_LEN + payload.len() + CHECKPOINT_MAC_LEN);
    out.extend_from_slice(&CHECKPOINT_MAGIC);
    out.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
    out.extend_from_slice(&boot_offset_ns.to_le_bytes());
    out.extend_from_slice(&saved_boottime_ns.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    let mac = hmac_sha256(key, &out);
    out.extend_from_slice(&mac);
    Ok(out)
}

/// Strictly verify and import a zero-PII HMAC-SHA256 checkpoint (fail-closed before mutation).
pub(super) fn import_checkpoint(
    engine: &mut MeshEngine,
    blob: &[u8],
    key: &[u8],
    now_boottime_ns: u64,
) -> Result<(), &'static str> {
    if key.len() < CHECKPOINT_MIN_KEY_LEN {
        return Err("checkpoint key must be >= 16 bytes");
    }
    if blob.len() < CHECKPOINT_HEADER_LEN + CHECKPOINT_MAC_LEN || blob.len() > CHECKPOINT_MAX_BYTES {
        return Err("checkpoint bad size");
    }
    let body_len = blob.len() - CHECKPOINT_MAC_LEN;
    let body = blob.get(..body_len).ok_or("checkpoint truncated")?;
    let mac_slice = blob.get(body_len..).ok_or("checkpoint truncated")?;
    let expected_mac: [u8; 32] = mac_slice.try_into().map_err(|_| "checkpoint bad mac")?;
    let actual_mac = hmac_sha256(key, body);
    if !ct_eq_32(&actual_mac, &expected_mac) {
        return Err("checkpoint mac mismatch");
    }

    let mut r = Reader::new(body);
    let magic = r.take(8)?;
    if magic != CHECKPOINT_MAGIC {
        return Err("checkpoint bad magic");
    }
    let version = r.u32()?;
    if version != CHECKPOINT_VERSION {
        return Err("checkpoint unsupported version");
    }
    let _boot_offset_ns = r.u64()?;
    let saved_bt = r.u64()?;
    if saved_bt > now_boottime_ns.saturating_add(CHECKPOINT_MAX_FUTURE_SKEW_NS) {
        return Err("checkpoint timestamp in future");
    }
    let payload_len = r.u32()? as usize;
    if payload_len != body_len - CHECKPOINT_HEADER_LEN || payload_len > MAX_PAYLOAD_LEN {
        return Err("checkpoint payload length mismatch");
    }

    // Parse & validate ENTIRE payload before mutating engine state.
    let ent_count = r.u16()? as usize;
    let mut parsed_ents: Vec<EntityState> = Vec::with_capacity(ent_count.min(256));
    for _ in 0..ent_count {
        let entity_key = r.u64()?;
        if entity_key == 0 {
            return Err("checkpoint zero entity_key");
        }
        let last_seen_raw = r.u64()?;
        let flags = r.u8()?;
        let slot_count = r.u8()? as usize;
        if slot_count > CAUSE_RING_SLOTS {
            return Err("checkpoint slot_count out of bounds");
        }
        let mut ent = EntityState::new(entity_key, rebase_ts(last_seen_raw, saved_bt, now_boottime_ns));
        ent.hard_canary = (flags & 1) != 0;
        ent.hard_integrity = (flags & 2) != 0;
        ent.discount_revoked = (flags & 4) != 0;
        ent.latched = (flags & 8) != 0;
        ent.esys_protected = (flags & 16) != 0;
        for sidx in 0..slot_count {
            let ck = r.u64()?;
            let peak_e = r.f64_pos(false)?;
            let ts_raw = r.u64()?;
            let tactics_wire = r.u16()?;
            let raw_pt = (tactics_wire >> 12) & 0x0F;
            if (tactics_wire & 0x0C00) != 0 || raw_pt > 10 {
                return Err("checkpoint invalid tactic");
            }
            let tactics_mask = tactics_wire & 0x03FF;
            let primary_tactic = if raw_pt == 0 {
                0xFF
            } else {
                (raw_pt - 1) as u8
            };
            let plane_u8 = r.u8()?;
            if Plane::from_u8(plane_u8).is_none() {
                return Err("checkpoint invalid plane");
            }
            if ck == 0 || peak_e > MAX_PLANE_E * 2.0 {
                return Err("checkpoint invalid cause slot");
            }
            if let Some(dst) = ent.cause_ring.get_mut(sidx) {
                *dst = CauseSlot {
                    cause_key: ck,
                    peak_e: peak_e.min(MAX_PLANE_E),
                    last_ts_ns: rebase_ts(ts_raw, saved_bt, now_boottime_ns),
                    tactics_mask,
                    seq: (sidx + 1) as u16,
                    plane: plane_u8,
                    primary_tactic,
                };
            }
        }
        let (le, am, _) = ent.compute_fusion(now_boottime_ns.max(ent.last_seen_ns));
        ent.active_planes_cached = am.count_ones() as u8;
        ent.peak_log_e_q = (le.clamp(0.0, 60.0) * 1000.0) as u16;
        parsed_ents.push(ent);
    }

    let ino_count = r.u16()? as usize;
    let mut parsed_inos: Vec<(u64, BridgeEntry)> = Vec::with_capacity(ino_count.min(128));
    for _ in 0..ino_count {
        let ino = r.u64()?;
        let src_entity = r.u64()?;
        let ts_raw = r.u64()?;
        let cause_key = r.u64()?;
        let e_val = r.f64_pos(false)?;
        let plane = Plane::from_u8(r.u8()?).ok_or("checkpoint invalid plane")?;
        let tactic = tactic_from_u8(r.u8()?)?;
        if ino == 0 || e_val > MAX_PLANE_E * 2.0 {
            return Err("checkpoint invalid inode entry");
        }
        parsed_inos.push((
            ino,
            BridgeEntry {
                src_entity,
                ts_ns: rebase_ts(ts_raw, saved_bt, now_boottime_ns),
                cause_key,
                e_val: e_val.min(MAX_PLANE_E),
                plane,
                tactic,
            },
        ));
    }

    let cl_count = r.u16()? as usize;
    if cl_count > MAX_CLUSTERS {
        return Err("checkpoint cluster count out of bounds");
    }
    let mut parsed_clusters: Vec<SessionCluster> = Vec::with_capacity(cl_count.min(MAX_CLUSTERS));
    for _ in 0..cl_count {
        let session_key = r.u64()?;
        if session_key == 0 {
            return Err("checkpoint zero session_key");
        }
        let last_seen_raw = r.u64()?;
        let latched = r.u8()? != 0;
        let contrib_count = r.u8()? as usize;
        if contrib_count > CLUSTER_CONTRIB_SLOTS {
            return Err("checkpoint contrib_count out of bounds");
        }
        let mut cluster = SessionCluster::new(
            session_key,
            rebase_ts(last_seen_raw, saved_bt, now_boottime_ns),
        );
        cluster.latched = latched;
        for cidx in 0..contrib_count {
            let cause_key = r.u64()?;
            let pid = r.u32()?;
            let plane_u8 = r.u8()?;
            let tactic_u8 = r.u8()?;
            if Plane::from_u8(plane_u8).is_none() {
                return Err("checkpoint invalid cluster plane");
            }
            let _ = tactic_from_u8(tactic_u8)?;
            let log_e = r.f64_pos(true)?;
            let ts_raw = r.u64()?;
            if pid <= 1 {
                return Err("checkpoint invalid cluster pid");
            }
            if !log_e.is_finite() || !(0.0..=MAX_CLUSTER_CONTRIB_PER_PID).contains(&log_e) {
                return Err("checkpoint invalid cluster log_e");
            }
            if let Some(dst) = cluster.contribs.get_mut(cidx) {
                *dst = ClusterContrib {
                    cause_key,
                    ts_ns: rebase_ts(ts_raw, saved_bt, now_boottime_ns),
                    log_e,
                    pid,
                    plane: plane_u8,
                    tactic: tactic_u8,
                    reserved: 0,
                };
            }
        }
        parsed_clusters.push(cluster);
    }

    let mut parsed_cal: Vec<(u8, f64)> = Vec::new();
    if r.pos < body_len {
        let cal_count = r.u8()? as usize;
        if cal_count == 0 || cal_count > CALIBRATOR_SLOTS {
            return Err("checkpoint calibrator count out of bounds");
        }
        for _ in 0..cal_count {
            let slot = r.u8()?;
            let mult = r.f64_pos(false)?;
            if usize::from(slot) >= CALIBRATOR_SLOTS || !(CALIBRATOR_MIN_MULT..=CALIBRATOR_MAX_MULT).contains(&mult) {
                return Err("checkpoint invalid calibrator entry");
            }
            parsed_cal.push((slot, mult));
        }
    }
    if r.pos != body_len {
        return Err("checkpoint trailing bytes");
    }

    // All validation passed — commit state atomically.
    engine.last_global_ts = engine.last_global_ts.max(now_boottime_ns);
    for ent in parsed_ents {
        let promote = ent.latched || ent.hard_integrity || ent.hard_canary;
        if ent.hard_integrity {
            engine.hard_integrity_frozen = true;
            engine.learning_frozen = true;
        }
        engine.store_entity(ent, promote);
    }
    for (ino, entry) in parsed_inos {
        engine.inode_bridge.insert(ino, entry, now_boottime_ns);
    }
    let mode_r3 = engine.mode.thresholds().2;
    for cluster in parsed_clusters {
        engine.clusters.store_with_thresh(cluster, now_boottime_ns, mode_r3);
    }
    for (slot, mult) in parsed_cal {
        engine.calibrator.set_multiplier(slot, mult);
    }
    Ok(())
}

// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-memory, zero-eviction decaying streaming sketches for HearthWall v2.
//!
//! Combines:
//! - **Tier-A0 Pre-SLRU Shadow Sketch (`ShadowSketch`)**: `2 x 2048` compact
//!   cells (~64 KiB) with lazy continuous-time `6 hr` Cohen-Strauss decay
//!   (ACM PODS 2003). Prevents massive spoofed SYN floods from evicting a slow
//!   scanner's first-probe history before probe #2 arrives.
//! - **Tier-B Prefix Sweep Sketch (`PrefixSketch`)**: `4 x 1024` decaying
//!   Count-Min cells (Cormode & Muthukrishnan 2005) + 64-bit source/port
//!   cardinality bitmaps indexed via Kirsch-Mitzenmacher double-hashing
//!   (~128 KiB). Catches coordinated `/24` IPv4 and `/64` IPv6 distributed
//!   sweeps where each single IP sends only 1 probe.

use super::siphash::{ip_bytes, port_bit, port_fingerprint, siphash24, PrefixKey, SipKey};
use hearth_abi::SECOND;
use std::net::IpAddr;

const SHADOW_COLS: usize = 2048;
const SHADOW_MASK: usize = SHADOW_COLS - 1;
const SKETCH_ROWS: usize = 4;
const SKETCH_COLS: usize = 1024;
const SKETCH_MASK: usize = SKETCH_COLS - 1;

const TAU_SLOW_S: f64 = 21_600.0; // 6-hour slow-scan continuous-time half-life
const TAU_PREFIX_S: f64 = 1_800.0; // 30-minute distributed-prefix half-life

#[derive(Clone, Copy, Default)]
struct ShadowCell {
    mass: f32,
    last_ns: u64,
    port_fp: u16,
    hits: u8,
    _pad: u8,
}

/// Pre-SLRU `2 x 2048` zero-eviction decaying host shadow sketch.
pub(super) struct ShadowSketch {
    key: SipKey,
    rows: [Box<[ShadowCell; SHADOW_COLS]>; 2],
}

/// Summary returned from a shadow sketch query/update prior to the current probe.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ShadowPrior {
    pub mass: f64,
    pub hits: u16,
    pub port_changed: bool,
}

impl ShadowSketch {
    /// Allocate a fixed-capacity zero-growth shadow sketch on the heap once.
    pub(super) fn new(base_key: SipKey) -> Self {
        let row0 = vec![ShadowCell::default(); SHADOW_COLS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        let row1 = vec![ShadowCell::default(); SHADOW_COLS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self {
            key: base_key.derive(0x5348_4144_4f57_0001),
            rows: [row0, row1],
        }
    }

    /// Clear all cells in place without reallocating.
    pub(super) fn clear(&mut self) {
        for row in &mut self.rows {
            for cell in row.iter_mut() {
                *cell = ShadowCell::default();
            }
        }
    }

    /// Exact fixed storage footprint in bytes.
    #[must_use]
    pub(super) fn storage_bytes(&self) -> usize {
        2 * SHADOW_COLS * std::mem::size_of::<ShadowCell>()
    }

    /// Query prior decayed mass/hits and lazily update with the current closed-port probe.
    pub(super) fn query_and_update(
        &mut self,
        src_ip: IpAddr,
        dst_port: u16,
        ts_ns: u64,
        step: f64,
    ) -> ShadowPrior {
        let raw = ip_bytes(src_ip);
        let hv = siphash24(self.key, &raw);
        let idx0 = (hv as usize) & SHADOW_MASK;
        let idx1 = ((hv >> 16) as usize) & SHADOW_MASK;
        let pfp = port_fingerprint(dst_port);

        let mut prior_mass = f64::INFINITY;
        let mut prior_hits = u16::MAX;
        let mut port_changed = true;

        for (r_idx, col) in [(0usize, idx0), (1usize, idx1)] {
            let Some(cell) = self.rows.get_mut(r_idx).and_then(|row| row.get_mut(col)) else {
                continue;
            };
            if cell.last_ns > 0 && ts_ns > cell.last_ns {
                let dt_s = (ts_ns - cell.last_ns) as f64 / SECOND as f64;
                let factor = (-dt_s / TAU_SLOW_S).exp2();
                cell.mass = (f64::from(cell.mass) * factor) as f32;
                if dt_s > 43_200.0 {
                    cell.hits = 0;
                    cell.port_fp = 0;
                }
            }
            let cur_m = f64::from(cell.mass);
            if cur_m < prior_mass {
                prior_mass = cur_m;
            }
            let cur_h = u16::from(cell.hits);
            if cur_h < prior_hits {
                prior_hits = cur_h;
            }
            if cell.port_fp == pfp {
                port_changed = false;
            }
            cell.last_ns = cell.last_ns.max(ts_ns);
            if cell.port_fp != pfp {
                cell.mass = (cur_m + step).min(30.0) as f32;
                cell.hits = cell.hits.saturating_add(1).min(63);
                cell.port_fp = pfp;
            } else {
                cell.mass = (cur_m + 0.10).min(30.0) as f32;
            }
        }

        if !prior_mass.is_finite() {
            prior_mass = 0.0;
        }
        if prior_hits == u16::MAX {
            prior_hits = 0;
        }
        ShadowPrior {
            mass: prior_mass,
            hits: prior_hits,
            port_changed,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PrefixCell {
    decayed_mass: f32,
    _pad: u32,
    last_ns: u64,
    src_mask: u64,
    port_mask: u64,
}

/// Decaying `4 x 1024` Count-Min + cardinality sketch over `/24` IPv4 and `/64` IPv6 prefixes.
pub(super) struct PrefixSketch {
    prefix_key: SipKey,
    host_key: SipKey,
    rows: [Box<[PrefixCell; SKETCH_COLS]>; SKETCH_ROWS],
}

/// Aggregated closed-port sweep estimate for a `/24` or `/64` prefix.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PrefixEstimate {
    pub mass: f64,
    pub distinct_sources: u32,
    pub distinct_ports: u32,
}

impl PrefixSketch {
    /// Allocate the fixed `4 x 1024` prefix sketch once.
    pub(super) fn new(base_key: SipKey) -> Self {
        let make_row = || -> Box<[PrefixCell; SKETCH_COLS]> {
            vec![PrefixCell::default(); SKETCH_COLS]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!())
        };
        Self {
            prefix_key: base_key.derive(0x5052_4546_4958_0001),
            host_key: base_key.derive(0x484f_5354_4249_5402),
            rows: [make_row(), make_row(), make_row(), make_row()],
        }
    }

    /// Clear all prefix cells in place without reallocating.
    pub(super) fn clear(&mut self) {
        for row in &mut self.rows {
            for cell in row.iter_mut() {
                *cell = PrefixCell::default();
            }
        }
    }

    /// Exact fixed storage footprint in bytes (`4 * 1024 * 32 = 131,072 B = 128 KiB`).
    #[must_use]
    pub(super) fn storage_bytes(&self) -> usize {
        SKETCH_ROWS * SKETCH_COLS * std::mem::size_of::<PrefixCell>()
    }

    /// Record one closed-port unsolicited probe using Kirsch-Mitzenmacher double-hashing.
    pub(super) fn record(
        &mut self,
        src_ip: IpAddr,
        dst_port: u16,
        ts_ns: u64,
        weight: f64,
    ) -> PrefixEstimate {
        let pkey = PrefixKey::of(src_ip).as_bytes();
        let ph = siphash24(self.prefix_key, &pkey);
        let h1 = (ph as usize) & SKETCH_MASK;
        let h2 = (((ph >> 16) as usize) & SKETCH_MASK) | 1;

        let sh = siphash24(self.host_key, &ip_bytes(src_ip));
        let src_bit = 1u64 << (sh & 63);
        let p_bit = port_bit(dst_port);

        let mut min_mass = f64::INFINITY;
        let mut min_srcs = u32::MAX;
        let mut min_ports = u32::MAX;
        let mut col = h1;

        for row in &mut self.rows {
            if let Some(cell) = row.get_mut(col) {
                if cell.last_ns > 0 && ts_ns > cell.last_ns {
                    let dt_s = (ts_ns - cell.last_ns) as f64 / SECOND as f64;
                    let factor = (-dt_s / TAU_PREFIX_S).exp2();
                    cell.decayed_mass = (f64::from(cell.decayed_mass) * factor) as f32;
                    if dt_s > 3_600.0 {
                        cell.src_mask = 0;
                        cell.port_mask = 0;
                    }
                }
                cell.last_ns = cell.last_ns.max(ts_ns);
                let next_mass = (f64::from(cell.decayed_mass) + weight).min(200.0);
                cell.decayed_mass = next_mass as f32;
                cell.src_mask |= src_bit;
                cell.port_mask |= p_bit;

                if next_mass < min_mass {
                    min_mass = next_mass;
                }
                let sc = cell.src_mask.count_ones();
                let pc = cell.port_mask.count_ones();
                if sc < min_srcs {
                    min_srcs = sc;
                }
                if pc < min_ports {
                    min_ports = pc;
                }
            }
            col = col.wrapping_add(h2) & SKETCH_MASK;
        }

        PrefixEstimate {
            mass: if min_mass.is_finite() { min_mass } else { 0.0 },
            distinct_sources: if min_srcs == u32::MAX { 0 } else { min_srcs },
            distinct_ports: if min_ports == u32::MAX { 0 } else { min_ports },
        }
    }
}

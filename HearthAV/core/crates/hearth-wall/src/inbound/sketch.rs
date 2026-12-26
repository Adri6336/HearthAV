// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-memory, zero-eviction decaying streaming sketches for HearthWall v2.
//!
//! Combines:
//! - **Tier-A0 Pre-SLRU Shadow Sketch (`ShadowSketch`)**: `2 x 2048` compact
//!   cells (`64 KiB`) with `24 hr` lazy continuous-time Cohen-Strauss decay and
//!   per-boot keyed port fingerprints. Prevents massive spoofed SYN floods from
//!   evicting a slow scanner's first-probe memory.
//! - **Tier-B Dual-Granularity Prefix Sweep Sketch (`PrefixSketch`)**:
//!   - Fine `4 x 512` cells (`64 KiB`) over `/24` IPv4 & `/64` IPv6 prefixes with
//!     `6 hr` slow continuous-time decay (catching slow distributed sweeps spaced
//!     minutes apart across hours — closing `RC-07`).
//!   - Coarse `2 x 512` cells (`32 KiB`) over `/20` IPv4 & `/48` IPv6 aggregate
//!     prefixes catching coordinated multi-`/24` or `/56`->`/64` split sweeps!
//!   - All port bitmaps use per-boot SipHash-2-4 keyed projections (closing `RC-01`).

use super::siphash::{
    ip_bytes, keyed_port_bit, keyed_port_fingerprint, siphash24, PrefixKey, SipKey,
};
use hearth_abi::SECOND;
use std::net::IpAddr;

const SHADOW_COLS: usize = 2048;
const SHADOW_MASK: usize = SHADOW_COLS - 1;

const FINE_ROWS: usize = 4;
const FINE_COLS: usize = 512;
const FINE_MASK: usize = FINE_COLS - 1;

const COARSE_ROWS: usize = 2;
const COARSE_COLS: usize = 512;
const COARSE_MASK: usize = COARSE_COLS - 1;

const TAU_SLOW_S: f64 = 86_400.0; // 24-hour slow-scan half-life (closes RC-08 5h/12h blind spots)
const TAU_PREFIX_SLOW_S: f64 = 21_600.0; // 6-hour distributed prefix half-life (closes RC-07)
const SHADOW_STALE_RESET_S: f64 = 7.0 * 86_400.0; // 7-day inactivity soft reset (no 12h cliff!)
const PREFIX_STALE_RESET_S: f64 = 43_200.0; // 12-hour prefix bitmap reset

#[derive(Clone, Copy, Default)]
struct ShadowCell {
    mass: f32,
    last_ns: u64,
    port_fp: u16,
    hits: u8,
    _pad: u8,
}

/// Pre-SLRU `2 x 2048` zero-eviction decaying host shadow sketch (`64 KiB`).
pub(super) struct ShadowSketch {
    host_key: SipKey,
    port_key: SipKey,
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
    /// Allocate a fixed-capacity zero-growth shadow sketch once.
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
            host_key: base_key.derive(0x5348_4144_4f57_0001),
            port_key: base_key.derive(0x504f_5254_5348_0002),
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

    /// Exact fixed storage footprint in bytes (`65,536 B = 64 KiB`).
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
        let hv = siphash24(self.host_key, &raw);
        let idx0 = (hv as usize) & SHADOW_MASK;
        let idx1 = ((hv >> 16) as usize) & SHADOW_MASK;
        let pfp = keyed_port_fingerprint(self.port_key, dst_port);

        let mut prior_mass = f64::INFINITY;
        let mut prior_hits = u16::MAX;
        let mut port_changed = true;

        const MAX_VALID_TS_NS: u64 = u64::MAX - 600 * SECOND;
        let ts_valid = ts_ns <= MAX_VALID_TS_NS;

        for (r_idx, col) in [(0usize, idx0), (1usize, idx1)] {
            let Some(cell) = self.rows.get_mut(r_idx).and_then(|row| row.get_mut(col)) else {
                continue;
            };
            if ts_valid && cell.last_ns > 0 && ts_ns > cell.last_ns {
                let dt_s = (ts_ns - cell.last_ns) as f64 / SECOND as f64;
                let factor = (-dt_s / TAU_SLOW_S).exp2();
                cell.mass = (f64::from(cell.mass) * factor) as f32;
                if dt_s > SHADOW_STALE_RESET_S {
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
            if ts_valid {
                cell.last_ns = cell.last_ns.max(ts_ns);
            }
            if cell.port_fp != pfp {
                cell.mass = (cur_m + step).min(40.0) as f32;
                cell.hits = cell.hits.saturating_add(1).min(63);
                cell.port_fp = pfp;
            } else {
                cell.mass = (cur_m + 0.10).min(40.0) as f32;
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

/// Dual-granularity decaying Count-Min + cardinality sketch over
/// fine (`/24` IPv4, `/64` IPv6) and coarse (`/20` IPv4, `/48` IPv6) prefixes.
pub(super) struct PrefixSketch {
    prefix_key: SipKey,
    coarse_key: SipKey,
    host_key: SipKey,
    port_key: SipKey,
    fine: [Box<[PrefixCell; FINE_COLS]>; FINE_ROWS],
    coarse: [Box<[PrefixCell; COARSE_COLS]>; COARSE_ROWS],
}

/// Aggregated closed-port sweep estimate across fine and coarse prefix tiers.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PrefixEstimate {
    pub fine_mass: f64,
    pub fine_sources: u32,
    pub fine_ports: u32,
    pub coarse_mass: f64,
    pub coarse_sources: u32,
    pub coarse_ports: u32,
}

impl PrefixEstimate {
    /// Returns `true` if either fine (`/24`/`/64`) or coarse (`/20`/`/48`) closed-port sweep tripped.
    #[must_use]
    pub(super) fn is_sweep(self) -> bool {
        let fine_hit = self.fine_mass >= 12.0 && self.fine_sources >= 6 && self.fine_ports >= 6;
        let coarse_hit =
            self.coarse_mass >= 18.0 && self.coarse_sources >= 12 && self.coarse_ports >= 10;
        fine_hit || coarse_hit
    }
}

impl PrefixSketch {
    /// Allocate fixed fine (`64 KiB`) + coarse (`32 KiB`) prefix sketches once.
    pub(super) fn new(base_key: SipKey) -> Self {
        let make_fine = || -> Box<[PrefixCell; FINE_COLS]> {
            vec![PrefixCell::default(); FINE_COLS]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!())
        };
        let make_coarse = || -> Box<[PrefixCell; COARSE_COLS]> {
            vec![PrefixCell::default(); COARSE_COLS]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!())
        };
        Self {
            prefix_key: base_key.derive(0x5052_4546_4958_0001),
            coarse_key: base_key.derive(0x434f_4152_5345_0003),
            host_key: base_key.derive(0x484f_5354_4249_5402),
            port_key: base_key.derive(0x504f_5254_4249_5404),
            fine: [make_fine(), make_fine(), make_fine(), make_fine()],
            coarse: [make_coarse(), make_coarse()],
        }
    }

    /// Clear all prefix cells in place without reallocating.
    pub(super) fn clear(&mut self) {
        for row in &mut self.fine {
            for cell in row.iter_mut() {
                *cell = PrefixCell::default();
            }
        }
        for row in &mut self.coarse {
            for cell in row.iter_mut() {
                *cell = PrefixCell::default();
            }
        }
    }

    /// Exact fixed storage footprint in bytes (`64 KiB + 32 KiB = 96 KiB`).
    #[must_use]
    pub(super) fn storage_bytes(&self) -> usize {
        (FINE_ROWS * FINE_COLS + COARSE_ROWS * COARSE_COLS) * std::mem::size_of::<PrefixCell>()
    }

    /// Record one closed-port unsolicited probe in both fine (`/24`/`/64`) and coarse (`/20`/`/48`) tiers.
    pub(super) fn record(
        &mut self,
        src_ip: IpAddr,
        dst_port: u16,
        ts_ns: u64,
        weight: f64,
    ) -> PrefixEstimate {
        let sh = siphash24(self.host_key, &ip_bytes(src_ip));
        let src_bit = 1u64 << (sh & 63);
        let p_bit = keyed_port_bit(self.port_key, dst_port);

        let fkey = PrefixKey::of(src_ip).as_bytes();
        let fh = siphash24(self.prefix_key, &fkey);
        let (fine_mass, fine_sources, fine_ports) =
            Self::update_rows(&mut self.fine, FINE_MASK, fh, src_bit, p_bit, ts_ns, weight);

        let ckey = PrefixKey::coarse_of(src_ip).as_bytes();
        let ch = siphash24(self.coarse_key, &ckey);
        let (coarse_mass, coarse_sources, coarse_ports) =
            Self::update_rows(&mut self.coarse, COARSE_MASK, ch, src_bit, p_bit, ts_ns, weight);

        PrefixEstimate {
            fine_mass,
            fine_sources,
            fine_ports,
            coarse_mass,
            coarse_sources,
            coarse_ports,
        }
    }

    fn update_rows<const COLS: usize>(
        rows: &mut [Box<[PrefixCell; COLS]>],
        mask: usize,
        hash_val: u64,
        src_bit: u64,
        port_bit: u64,
        ts_ns: u64,
        weight: f64,
    ) -> (f64, u32, u32) {
        let h1 = (hash_val as usize) & mask;
        let h2 = (((hash_val >> 16) as usize) & mask) | 1;

        let mut min_mass = f64::INFINITY;
        let mut min_srcs = u32::MAX;
        let mut min_ports = u32::MAX;
        let mut col = h1;

        const MAX_VALID_TS_NS: u64 = u64::MAX - 600 * SECOND;
        let ts_valid = ts_ns <= MAX_VALID_TS_NS;

        for row in rows.iter_mut() {
            if let Some(cell) = row.get_mut(col) {
                if ts_valid && cell.last_ns > 0 && ts_ns > cell.last_ns {
                    let dt_s = (ts_ns - cell.last_ns) as f64 / SECOND as f64;
                    let factor = (-dt_s / TAU_PREFIX_SLOW_S).exp2();
                    cell.decayed_mass = (f64::from(cell.decayed_mass) * factor) as f32;
                    if dt_s > PREFIX_STALE_RESET_S {
                        cell.src_mask = 0;
                        cell.port_mask = 0;
                    }
                }
                if ts_valid {
                    cell.last_ns = cell.last_ns.max(ts_ns);
                }
                let next_mass = (f64::from(cell.decayed_mass) + weight).min(200.0);
                cell.decayed_mass = next_mass as f32;
                cell.src_mask |= src_bit;
                cell.port_mask |= port_bit;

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
            col = col.wrapping_add(h2) & mask;
        }

        (
            if min_mass.is_finite() { min_mass } else { 0.0 },
            if min_srcs == u32::MAX { 0 } else { min_srcs },
            if min_ports == u32::MAX { 0 } else { min_ports },
        )
    }
}

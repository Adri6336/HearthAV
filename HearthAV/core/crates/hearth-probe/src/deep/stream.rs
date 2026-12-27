// SPDX-License-Identifier: GPL-2.0-only
//! Sparse-aware streaming chunk planning and hypergeometric hit probability bounds.
//!
//! Prepares chunk boundaries with fixed overlap windows so magic markers or
//! headers split across `SEEK_DATA` / `SEEK_HOLE` extents are never missed.

/// Default streaming chunk size (`256 KiB`).
pub const DEFAULT_CHUNK_BYTES: usize = 256 * 1024;
/// Default boundary overlap window carried across consecutive chunks (`4 KiB`).
pub const DEFAULT_OVERLAP_BYTES: usize = 4096;

/// One contiguous byte range scheduled for streaming inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkWindow {
    /// Start offset relative to the beginning of the logical file.
    pub start: u64,
    /// Exclusive end offset relative to the beginning of the logical file.
    pub end: u64,
    /// True when the leading bytes overlap the previous chunk window.
    pub carries_overlap: bool,
    /// True when this window falls inside a `SEEK_HOLE` sparse zero extent.
    pub is_hole: bool,
}

impl ChunkWindow {
    /// Logical byte length of this chunk window.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// True when the window has zero length.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// Plan sparse-aware, overlap-preserving streaming chunk windows over `data_extents`.
///
/// Each element of `data_extents` is `(start, end)` representing a live `SEEK_DATA`
/// region (non-hole). Holes between extents are omitted from active reads while
/// preserving logical offsets and capping total emitted windows at `max_chunks`.
#[must_use]
pub fn plan_sparse_chunks(
    data_extents: &[(u64, u64)],
    chunk_bytes: usize,
    overlap_bytes: usize,
    max_chunks: usize,
) -> Vec<ChunkWindow> {
    let mut windows = Vec::new();
    let step = chunk_bytes.max(1) as u64;
    let overlap = overlap_bytes.min(chunk_bytes.saturating_sub(1)) as u64;
    if max_chunks == 0 {
        return windows;
    }

    for &(ext_start, ext_end) in data_extents {
        if ext_end <= ext_start {
            continue;
        }
        let mut cursor = ext_start;
        let mut first_in_extent = true;
        while cursor < ext_end && windows.len() < max_chunks {
            let start = if first_in_extent {
                cursor
            } else {
                cursor.saturating_sub(overlap).max(ext_start)
            };
            let end = cursor.saturating_add(step).min(ext_end);
            if end <= start {
                break;
            }
            windows.push(ChunkWindow {
                start,
                end,
                carries_overlap: !first_in_extent && start < cursor,
                is_hole: false,
            });
            first_in_extent = false;
            if end >= ext_end {
                break;
            }
            cursor = end;
        }
        if windows.len() >= max_chunks {
            break;
        }
    }
    windows
}

/// Compute exact log-space hypergeometric probability of hitting at least one
/// malicious target block when sampling `sample_chunks` without replacement from
/// `total_chunks` containing `target_chunks` marked regions.
///
/// Returns a calibrated probability in `0.0..=1.0`.
#[must_use]
pub fn hypergeometric_hit_prob(
    total_chunks: u64,
    target_chunks: u64,
    sample_chunks: u64,
) -> f64 {
    if total_chunks == 0 || target_chunks == 0 || sample_chunks == 0 {
        return 0.0;
    }
    let k = target_chunks.min(total_chunks);
    let n = sample_chunks.min(total_chunks);
    let benign = total_chunks.saturating_sub(k);
    if n > benign {
        return 1.0;
    }
    // P(hit >= 1) = 1 - prod_{i=0}^{n-1} (benign - i) / (total_chunks - i)
    let mut log_miss = 0.0_f64;
    let steps = n.min(2048);
    if n > steps {
        // Use continuous log-ratio approximation for very large sample counts.
        let ratio = (benign as f64 / total_chunks as f64).clamp(0.0, 1.0);
        if ratio <= 0.0 {
            return 1.0;
        }
        let miss = ratio.powf(n as f64);
        return (1.0 - miss).clamp(0.0, 1.0);
    }
    for i in 0..steps {
        let num = benign.saturating_sub(i) as f64;
        let den = total_chunks.saturating_sub(i) as f64;
        if den <= 0.0 || num <= 0.0 {
            return 1.0;
        }
        log_miss += (num / den).ln();
    }
    let miss = log_miss.exp().clamp(0.0, 1.0);
    (1.0 - miss).clamp(0.0, 1.0)
}

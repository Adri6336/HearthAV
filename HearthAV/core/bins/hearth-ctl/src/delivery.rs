// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;

const ORIGINAL: [&str; 24] = [
    "generation",
    "udp_observer",
    "udp_candidates",
    "udp_matched",
    "udp_nested",
    "udp_expired",
    "udp_changed",
    "preview_socket",
    "preview_packet",
    "preview_queued",
    "preview_received",
    "preview_grouped",
    "preview_invalid",
    "socket_denied",
    "packet_denied",
    "queued",
    "all_ring_drops",
    "received",
    "grouped",
    "invalid",
    "published",
    "sent",
    "evicted_unsent",
    "snapshot_failures",
];
const TRACKING: [&str; 5] = [
    "udp_store_fail",
    "udp_output",
    "udp_returned",
    "udp_overflow",
    "udp_lost",
];

pub(super) fn validated(text: &str) -> super::Result<String> {
    if text.len() > 2048 {
        return Err("oversized delivery counters".into());
    }
    let counts = serde_json::from_str::<BTreeMap<String, u64>>(text)?;
    // During an upgrade a new client can still be talking to the old daemon.
    // Do not invent zeroes for counters which were never recorded.
    let extended = counts.len() == ORIGINAL.len() + TRACKING.len()
        && TRACKING.iter().all(|k| counts.contains_key(*k));
    if !(extended || counts.len() == ORIGINAL.len())
        || !ORIGINAL.iter().all(|k| counts.contains_key(*k))
    {
        return Err("invalid delivery counters".into());
    }
    Ok(serde_json::to_string(&counts)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_both_complete_schemas_including_maximum_counts() -> super::super::Result<()> {
        let mut counts = BTreeMap::from(ORIGINAL.map(|k| (k, u64::MAX)));
        for extra in TRACKING {
            let text = serde_json::to_string(&counts)?;
            if counts.len() == ORIGINAL.len() {
                assert_eq!(validated(&text)?, text);
            } else {
                assert!(validated(&text).is_err());
            }
            counts.insert(extra, u64::MAX);
        }
        let text = serde_json::to_string(&counts)?;
        assert_eq!(validated(&text)?, text);
        assert!(validated(&text.replacen("udp_matched", "other", 1)).is_err());
        assert!(validated(&text.replacen("udp_lost", "other", 1)).is_err());
        assert!(validated(&text.replacen(&u64::MAX.to_string(), "-1", 1)).is_err());
        assert!(validated(&format!("{text:>2049}")).is_err());
        Ok(())
    }
}

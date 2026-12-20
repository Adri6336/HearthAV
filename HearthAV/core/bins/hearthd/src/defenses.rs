// SPDX-License-Identifier: GPL-2.0-only
//! The v3 endpoint has its own per-account queue. Clients which only know
//! earlier versions still get their original contiguous timeline.
use super::*;

const LIMIT: usize = 256;

fn review(rule: &str) -> bool {
    matches!(rule, "gate.review" | "wall.review" | "wall.gate_review")
}

pub(super) fn separate(rule: &str) -> bool {
    rule.starts_with("gate.")
        || rule.starts_with("wall.")
        || matches!(rule, "coverage.gate" | "coverage.wall")
}

type Row = (u64, String, u32, u64);

#[derive(Default)]
pub(super) struct Notices {
    serial: u64,
    acknowledged: u64,
    delivered: u64,
    missed: u64,
    rows: VecDeque<Row>,
}

impl Notices {
    pub(super) fn push(&mut self, rule: &str, pid: u32, ts: u64) {
        if self.rows.len() >= LIMIT {
            // An old reader may still need a previously delivered notice.
            // Retain acknowledged rows until their capacity is needed.
            if self.rows.front().is_some_and(|r| r.0 <= self.acknowledged) {
                self.rows.pop_front();
            } else {
                self.missed = self.missed.saturating_add(1);
                if let Some(index) = self.rows.iter().position(|r| review(&r.1)) {
                    self.rows.remove(index);
                } else if review(rule) {
                    return;
                } else {
                    self.rows.pop_front();
                }
            }
        }
        self.serial = self.serial.saturating_add(1);
        self.rows.push_back((self.serial, rule.to_owned(), pid, ts));
    }

    // Read-only status queries use (0, 0). The monitor acknowledges the last
    // processed serial on its next poll. Neither a pending send nor a stale
    // generation can mark an unseen row as read.
    fn cursor(&mut self, generation: u64, body: &[u8]) -> Option<u64> {
        let (first, last) = body.split_at_checked(8)?;
        let epoch = u64::from_le_bytes(first.try_into().ok()?);
        let seen = u64::from_le_bytes(last.try_into().ok()?);
        if epoch != generation {
            return Some(0);
        }
        if seen > self.delivered {
            return None;
        }
        self.acknowledged = self.acknowledged.max(seen);
        Some(seen)
    }

    fn summary(&self, cursor: u64) -> Value {
        let rows = self
            .rows
            .iter()
            .filter(|r| r.0 > cursor)
            .collect::<Vec<_>>();
        json!({"missed":self.missed, "rows":rows})
    }

    pub(super) fn serve(
        &mut self,
        peer: OwnedFd,
        generation: u64,
        mut status: Value,
        wall: Value,
        gate: Value,
    ) -> Result<bool> {
        let Ok((packet, _)) = ipc::receive(&peer, false) else {
            return Ok(false);
        };
        let Some(cursor) = self.cursor(generation, &packet) else {
            return Ok(false);
        };
        status
            .as_array_mut()
            .ok_or("invalid defense status")?
            .push(json!({"wall":wall, "gate":gate, "notices":self.summary(cursor)}));
        let bytes = serde_json::to_vec(&status)?;
        let sent = bytes.len() <= 32768 && ipc::send(&peer, &bytes, None).is_ok();
        if sent {
            self.delivered = self.serial;
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(epoch: u64, through: u64) -> Vec<u8> {
        [epoch.to_le_bytes(), through.to_le_bytes()].concat()
    }

    #[test]
    fn never_mark_future_or_unsent_rows_seen() {
        let mut notices = Notices::default();
        notices.push("gate.denied", 1, 2);
        for body in [vec![], query(1, 1), vec![0; 17]] {
            assert_eq!(notices.cursor(1, &body), None);
        }
        notices.delivered = 1;
        assert_eq!(notices.cursor(1, &query(0, 1)), Some(0));
        assert_eq!(notices.acknowledged, 0);
        assert_eq!(notices.cursor(1, &query(1, 1)), Some(1));
        assert_eq!(notices.acknowledged, 1);
        assert_eq!(notices.cursor(1, &query(1, 0)), Some(0));
        assert_eq!(notices.acknowledged, 1);
        assert_eq!(notices.rows.len(), 1);
    }

    #[test]
    fn reviews_cannot_displace_unread_blocks() {
        let mut notices = Notices::default();
        for _ in 0..LIMIT {
            notices.push("wall.blocked", 1, 2);
        }
        notices.push("gate.review", 1, 2);
        assert_eq!(notices.missed, 1);
        assert!(notices.rows.iter().all(|r| r.1 == "wall.blocked"));
        notices.delivered = LIMIT as u64;
        notices.cursor(1, &query(1, 1));
        notices.push("wall.review", 2, 3);
        assert_eq!(notices.missed, 1);
        notices.push("gate.denied", 3, 4);
        assert_eq!(notices.missed, 2);
        assert_eq!(notices.rows.len(), LIMIT);
        assert_eq!(notices.rows.front().map(|r| r.0), Some(2));
        assert_eq!(notices.rows.back().map(|r| &*r.1), Some("gate.denied"));
        assert_eq!(
            notices.summary(LIMIT as u64),
            json!({"missed":2, "rows":[[258,"gate.denied",3,4]]})
        );
    }

    #[test]
    fn a_correlated_review_cannot_replace_unread_denials() {
        let mut notices = Notices::default();
        for _ in 0..LIMIT {
            notices.push("gate.denied", 1, 2);
        }
        notices.push("wall.gate_review", 1, 3);
        assert_eq!(notices.missed, 1);
        assert!(notices.rows.iter().all(|r| r.1 == "gate.denied"));
    }

    #[test]
    fn a_full_private_queue_stays_within_the_packet_budget() -> Result<()> {
        let mut notices = Notices {
            serial: u64::MAX - 300,
            ..Default::default()
        };
        for _ in 0..LIMIT {
            notices.push("wall.throttled", i32::MAX as u32, u64::MAX);
        }
        let packet = serde_json::to_vec(&notices.summary(0))?;
        assert!(packet.len() < 24576);
        assert!(separate("coverage.gate") && separate("wall.throttled"));
        assert!(!separate("fw.uncategorized") && !separate("coverage.ledger"));
        Ok(())
    }
}

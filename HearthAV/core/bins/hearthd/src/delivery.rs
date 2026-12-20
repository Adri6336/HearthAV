// SPDX-License-Identifier: GPL-2.0-only
//! Generation-local Preview and denial counters. Snapshot reads are
//! authenticated, but repeated reads are neither acknowledgments nor new rows.
use super::*;

const RULE: &str = "fw.uncategorized";

#[derive(Default)]
pub(super) struct Queue {
    received: u64,
    grouped: u64,
    invalid: u64,
    preview_received: u64,
    preview_grouped: u64,
    preview_invalid: u64,
}

impl Queue {
    pub(super) fn observe(&mut self, frame: &[u8], cards: Option<&[Card]>) {
        if hearth_abi::Event::denial_tag(frame) {
            self.received += 1;
            match cards {
                None => self.invalid += 1,
                Some(rows) if !rows.iter().any(|row| row.rule == RULE) => self.grouped += 1,
                _ => (),
            }
        } else if hearth_abi::Event::preview_tag(frame) {
            self.preview_received += 1;
            match cards {
                None => self.preview_invalid += 1,
                Some(rows) if !rows.iter().any(|row| row.rule == "fw.shadow") => {
                    self.preview_grouped += 1
                }
                _ => (),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Reports {
    published: u64,
    sent: u64,
    evicted: u64,
    failures: u64,
    through: u64,
}

impl Reports {
    pub(super) fn publish(&mut self, rule: &str) {
        self.published += u64::from(rule == RULE);
    }

    pub(super) fn evict(&mut self, serial: u64, rule: &str) {
        self.evicted += u64::from(serial > self.through && rule == RULE);
    }

    pub(super) fn snapshot(&mut self, sent: bool, serial: u64) {
        if sent {
            self.through = serial;
            self.sent = self.published - self.evicted;
        } else {
            self.failures += 1;
        }
    }
}

impl Host {
    pub(super) fn delivery_summary(&self) -> Result<String> {
        let plane = self.plane.as_ref().ok_or("no kernel provider")?;
        let counts = plane.delivery()?;
        let mut total = Reports::default();
        for client in self.clients.values() {
            total.published += client.reports.published;
            total.sent += client.reports.sent;
            total.evicted += client.reports.evicted;
            total.failures += client.reports.failures;
        }
        Ok(json!({
            "generation":self.gen,
            "udp_observer":u8::from(plane.udp_reporting()),
            "udp_candidates":counts.udp_candidates,
            "udp_matched":counts.udp_matched,
            "udp_nested":counts.udp_nested,
            "udp_expired":counts.udp_expired,
            "udp_changed":counts.udp_changed,
            "udp_store_fail":counts.udp_store_fail,
            "udp_output":counts.udp_output,
            "udp_returned":counts.udp_returned,
            "udp_overflow":counts.udp_overflow,
            "udp_lost":counts.udp_lost,
            "preview_socket":counts.preview_socket,
            "preview_packet":counts.preview_packet,
            "preview_queued":counts.preview_queued,
            "preview_received":self.delivery.preview_received,
            "preview_grouped":self.delivery.preview_grouped,
            "preview_invalid":self.delivery.preview_invalid,
            "socket_denied":counts.socket_denied,
            "packet_denied":counts.packet_denied,
            "queued":counts.queued,
            "all_ring_drops":counts.drops,
            "received":self.delivery.received,
            "grouped":self.delivery.grouped,
            "invalid":self.delivery.invalid,
            "published":total.published,
            "sent":total.sent,
            "evicted_unsent":total.evicted,
            "snapshot_failures":total.failures
        })
        .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_rows_are_counted_once_across_status_sockets() {
        let mut reports = Reports::default();
        reports.publish(RULE);
        reports.publish("fw.shadow");
        reports.snapshot(false, 2);
        assert_eq!(reports.sent, 0);
        reports.snapshot(true, 2);
        reports.snapshot(true, 2);
        reports.evict(1, RULE);
        reports.publish(RULE);
        reports.evict(3, RULE);
        reports.publish(RULE);
        reports.snapshot(true, 4);
        assert_eq!((reports.sent, reports.evicted, reports.failures), (2, 1, 1));
        assert_eq!(reports.published, 3);
    }

    #[test]
    fn count_the_real_fusion_cooldown_separately_from_invalid_frames() -> Result<()> {
        let mut pipeline = Pipeline::default();
        let mut queue = Queue::default();
        let mut frame = [0u8; 128];
        frame[124] = hearth_abi::Reason::Uncategorized as u8;
        queue.observe(&frame, pipeline.feed(&frame).as_deref().ok());
        frame[0] = 1;
        frame[8] = 1;
        frame[48] = 1;
        frame[60] = hearth_abi::Kind::Sendmsg as u8;
        frame[64] = hearth_abi::Class::Udp as u8;
        frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
        for _ in 0..2 {
            queue.observe(&frame, Some(&pipeline.feed(&frame)?));
        }
        frame[124] = hearth_abi::Reason::Shadow as u8;
        queue.observe(&frame, None);
        queue.observe(&frame, Some(&pipeline.feed(&frame)?));
        frame[124] = hearth_abi::Reason::PacketShadow as u8;
        frame[104..108].copy_from_slice(&[198, 51, 100, 2]);
        frame[120..122].copy_from_slice(&4321u16.to_le_bytes());
        frame[122] = 2;
        frame[123] = 17;
        queue.observe(&frame, Some(&pipeline.feed(&frame)?));
        assert_eq!(
            (
                queue.preview_received,
                queue.preview_grouped,
                queue.preview_invalid
            ),
            (3, 1, 1)
        );
        assert_eq!((queue.received, queue.grouped, queue.invalid), (3, 1, 1));
        Ok(())
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! Parse only bounded protocol headers. All peer-supplied data is untrusted.
//! No application content, names, or fingerprints cross the decision API.
//! Missing, malformed and incomplete records do not produce evidence.

mod dns;
mod profile;
mod tcp;

use crate::{identity::Actor, policy::Signal, scope::Role, slots::Slots, Flow, Stats};
use hearth_abi::{WallSample, SECOND};

const STREAM_MAX: usize = 4096;
const STREAM_SLOTS: usize = 1024;

#[derive(Default)]
pub(super) struct Inspector {
    tcp: Slots<(Flow, bool), tcp::Stream, STREAM_SLOTS>,
    dns: dns::Cache,
    profiles: profile::Profiles,
    next_expiry: u64,
}

impl Inspector {
    pub fn expire(&mut self, now: u64) {
        if now >= self.next_expiry {
            self.next_expiry = now.saturating_add(SECOND);
            self.tcp.retain(|stream| !stream.expired(now));
            self.profiles.expire(now);
        }
    }

    pub fn observe(&mut self, a: Actor, s: &WallSample, stats: &mut Stats) -> Option<Signal> {
        if s.protocol == 6 {
            let id = (Flow::new(a, s), s.ingress);
            if s.tcp_flags & 0x04 != 0 {
                self.tcp.remove(&id);
                self.tcp.remove(&(id.0, !id.1));
                return None;
            }
            let fin = s.tcp_flags & 1 != 0;
            if s.payload_len == 0 && s.tcp_flags & 2 == 0 {
                if fin {
                    self.tcp.remove(&id);
                }
                return None;
            }
            let stream = self
                .tcp
                .entry(id, &mut stats.state_evictions, tcp::Stream::default)?;
            let observation = stream.inspect(a, s, &mut self.dns, &mut self.profiles, stats);
            if fin {
                self.tcp.remove(&id);
            }
            return observation;
        }
        if s.payload.is_empty() || s.payload.len() != s.payload_len as usize {
            return None;
        }
        if s.port == 53 {
            return self.dns.inspect(a, s, &s.payload, stats);
        }
        if !s.ingress && initial(&s.payload).is_some() {
            stats.quic = stats.quic.saturating_add(1);
            return encrypted_resolver(a, s.port, None);
        }
        None
    }

    pub fn clear(&mut self) {
        self.tcp.clear();
        self.dns.clear();
        self.profiles.clear();
        self.next_expiry = 0;
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        // A TCP parser owns either ClientHelloTap or a non-growing prefix.
        self.tcp.bytes() + STREAM_SLOTS * STREAM_MAX + self.dns.bytes() + self.profiles.bytes()
    }
}

fn encrypted_resolver(a: Actor, port: u16, host: Option<&str>) -> Option<Signal> {
    if matches!(a.effective_role(), Role::Dns | Role::Browser | Role::Vpn)
        || (!a.risky() && a.zone == 0)
    {
        return None;
    }
    // SNI is a hint. It cannot prove a DoH request or authorize traffic.
    if port == 853
        || host.is_some_and(|name| {
            matches!(
                name,
                "dns.google"
                    | "cloudflare-dns.com"
                    | "dns.quad9.net"
                    | "dns.adguard-dns.com"
                    | "doh.opendns.com"
                    | "dns.nextdns.io"
                    | "dns.mullvad.net"
                    | "doh.mullvad.net"
            )
        })
    {
        Some(Signal::ENCRYPTED_RESOLVER)
    } else {
        None
    }
}

/// Parse only the public long-header fields of a client QUIC v1/v2 Initial.
/// Never derive keys or inspect protected fields. The classification is a
/// counter, not authentication of the protocol or a positive trust signal.
fn initial(data: &[u8]) -> Option<()> {
    if data.len() < 1200 {
        return None;
    }
    let mut r = Reader::new(data);
    let first = r.byte()? & 0xf0;
    match (first, r.u32()?) {
        (0xc0, 1) | (0xd0, 0x6b33_43cf) => (),
        _ => return None,
    }
    let dst = r.byte()?;
    if !(8..=20).contains(&dst) {
        return None;
    }
    r.take(usize::from(dst))?;
    let src = r.byte()?;
    if src > 20 {
        return None;
    }
    r.take(usize::from(src))?;
    let token = r.varint()?;
    r.take(token)?;
    let length = r.varint()?;
    if length < 17 {
        return None;
    }
    r.take(length)?;
    Some(())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let result = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(result)
    }
    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn varint(&mut self) -> Option<usize> {
        let first = self.byte()?;
        let n = 1usize << (first >> 6);
        let mut value = usize::from(first & 0x3f);
        for &byte in self.take(n - 1)? {
            value = value.checked_mul(256)?.checked_add(usize::from(byte))?;
        }
        Some(value)
    }
    fn done(&self) -> bool {
        self.pos == self.data.len()
    }
}

#[cfg(test)]
mod tests;

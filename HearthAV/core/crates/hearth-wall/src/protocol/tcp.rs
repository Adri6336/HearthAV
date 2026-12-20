// SPDX-License-Identifier: GPL-2.0-only
//! A single bounded, ordered prefix per socket, endpoint and direction.
use super::profile::{Kind, Profiles};
use super::{
    dns, encrypted_resolver, Actor, Reader, Role, Signal, Stats, WallSample, SECOND, STREAM_MAX,
};
use crate::recent;
use hearth_netlink::tls::{ClientHello, ClientHelloTap};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
enum Parser {
    #[default]
    Start,
    Client(ClientHelloTap),
    Server(Zeroizing<Vec<u8>>),
    Dns(Zeroizing<Vec<u8>>),
    Ssh(Zeroizing<Vec<u8>>, Option<usize>),
    Done,
}

#[derive(Default)]
pub(super) struct Stream {
    parser: Parser,
    next: Option<u32>,
    first: u64,
}

impl Stream {
    pub fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.first) > 30 * SECOND
    }

    pub fn inspect(
        &mut self,
        a: Actor,
        s: &WallSample,
        dns: &mut dns::Cache,
        profiles: &mut Profiles,
        stats: &mut Stats,
    ) -> Option<Signal> {
        if matches!(self.parser, Parser::Done) {
            return None;
        }
        if self.first == 0 {
            self.first = s.ts
        }
        if !recent(s.ts, self.first, 30 * SECOND) {
            self.parser = Parser::Done;
            return None;
        }
        let seq = s.seq.wrapping_add(u32::from(s.tcp_flags & 2 != 0));
        if let Some(next) = self.next {
            if seq != next {
                // Ignore complete retransmissions. Never splice a gap or a
                // partial overlap into an apparently valid ClientHello.
                if next.wrapping_sub(seq) < (1 << 31) && next.wrapping_sub(seq) >= s.payload_len {
                    return None;
                }
                stats.gaps = stats.gaps.saturating_add(1);
                self.parser = Parser::Done;
                return None;
            }
        }
        self.next = Some(seq.wrapping_add(s.payload_len));
        if s.payload_len == 0 {
            return None;
        }
        if matches!(self.parser, Parser::Start) {
            let prefix = || Zeroizing::new(Vec::with_capacity(STREAM_MAX));
            self.parser = match (s.port, s.payload.first(), s.ingress) {
                (53, _, _) => Parser::Dns(prefix()),
                (_, Some(22), false) => Parser::Client(ClientHelloTap::default()),
                (_, Some(22), true) => Parser::Server(prefix()),
                (_, Some(b'S'), _) => Parser::Ssh(prefix(), None),
                _ => Parser::Done,
            };
        }
        let observation = match &mut self.parser {
            Parser::Client(tap) => {
                let result = tap.push(&s.payload);
                if tap.done() {
                    self.parser = Parser::Done
                }
                result.and_then(|hello| {
                    stats.tls = stats.tls.saturating_add(1);
                    let ja4 = Zeroizing::new(hello.ja4(|data| Sha256::digest(data).into()));
                    profiles.record(a, s, Kind::Tls, ja4.as_bytes(), stats);
                    tls(hello, a, s, dns, &ja4)
                })
            }
            Parser::Dns(bytes) | Parser::Server(bytes) | Parser::Ssh(bytes, _) => {
                let remaining = STREAM_MAX.saturating_sub(bytes.len());
                bytes.extend(s.payload.iter().take(remaining));
                let full = bytes.len() == STREAM_MAX;
                let (done, signal) = match &mut self.parser {
                    Parser::Dns(bytes) => dns_tcp(a, s, dns, bytes, stats),
                    Parser::Server(bytes) => {
                        let (done, ja4s) = server_hello(bytes, stats);
                        if let Some(profile) = ja4s {
                            profiles.record(a, s, Kind::Tls, profile.as_bytes(), stats);
                        }
                        (done, None)
                    }
                    Parser::Ssh(bytes, offset) => ssh(a, s, bytes, offset, profiles, stats),
                    _ => (true, None),
                };
                if done || full {
                    self.parser = Parser::Done
                }
                signal
            }
            _ => None,
        };
        if s.payload.len() < s.payload_len as usize && !matches!(self.parser, Parser::Done) {
            stats.gaps = stats.gaps.saturating_add(1);
            self.parser = Parser::Done;
        }
        observation
    }
}

fn tls(
    mut hello: ClientHello,
    a: Actor,
    s: &WallSample,
    dns: &dns::Cache,
    fingerprint: &str,
) -> Option<Signal> {
    let host = hello.sni.as_deref();
    let mut signal = encrypted_resolver(a, s.port, host);
    if s.port == 22 {
        Signal::TLS_ON_SSH.offer(&mut signal);
    }
    // An obsolete protocol version and very small extension set are weak
    // stack evidence only when the executable was independently verified.
    if a.role == Role::Browser
        && matches!(fingerprint.as_bytes().get(..3), Some(b"t10" | b"t11"))
        && fingerprint
            .as_bytes()
            .get(6..8)
            .is_some_and(|count| count < b"04".as_slice())
    {
        Signal::TLS_STACK_MISMATCH.offer(&mut signal);
    }
    if s.port == 443 && a.risky() && hello.ech {
        Signal::OUTER_HELLO.offer(&mut signal);
    }
    if !hello.ech && host.is_some_and(|name| dns.mismatch(a, s, name)) {
        Signal::DNS_NAME_MISMATCH.offer(&mut signal);
    }
    if let Some(name) = &mut hello.sni {
        name.zeroize()
    }
    signal
}

fn server_hello(bytes: &[u8], stats: &mut Stats) -> (bool, Option<Zeroizing<String>>) {
    let mut r = Reader::new(bytes);
    if bytes.len() < 5 {
        return (false, None);
    }
    if r.take(2) != Some(&[22, 3]) || !matches!(r.byte(), Some(0..=3)) {
        return (true, None);
    }
    let Some(len) = r.u16().map(usize::from) else {
        return (true, None);
    };
    if !(42..=STREAM_MAX - 5).contains(&len) {
        return (true, None);
    }
    let Some(record) = r.take(len) else {
        return (false, None);
    };
    let profile = server_fields(record);
    if profile.is_some() {
        stats.tls_server = stats.tls_server.saturating_add(1);
    } else {
        stats.malformed = stats.malformed.saturating_add(1);
    }
    (true, profile)
}

/// Validate one public ServerHello without interpreting subsequent records.
/// Reject ambiguous negotiation fields and duplicate extensions. Neither a
/// selected protocol nor a server-supplied value is an enforcement signal.
fn server_fields(record: &[u8]) -> Option<Zeroizing<String>> {
    let mut stream = Reader::new(record);
    if stream.take(2)? != [2, 0] {
        return None;
    }
    let len = usize::from(stream.u16()?);
    let mut hello = Reader::new(stream.take(len)?);
    let mut version = match hello.u16()? {
        0x0300 => "s3",
        0x0301 => "10",
        0x0302 => "11",
        0x0303 => "12",
        _ => return None,
    };
    hello.take(32)?;
    let session_id = usize::from(hello.byte()?);
    if session_id > 32 {
        return None;
    }
    hello.take(session_id)?;
    let cipher = hello.u16()?;
    let [hi, lo] = cipher.to_be_bytes();
    if cipher == 0 || (hi == lo && lo & 15 == 10) || hello.byte()? != 0 {
        return None;
    }
    let size = if hello.done() {
        0
    } else {
        usize::from(hello.u16()?)
    };
    let mut alpn = ('0', '0');
    let mut wire = String::with_capacity(128 * 5);
    let mut count = 0usize;
    let mut extensions = Reader::new(hello.take(size)?);
    if !hello.done() {
        return None;
    }
    let mut ids = [0u16; 128];
    let mut used = 0;
    while !extensions.done() {
        let id = extensions.u16()?;
        if ids.get(..used)?.contains(&id) {
            return None;
        }
        *ids.get_mut(used)? = id;
        used += 1;
        let length = usize::from(extensions.u16()?);
        let value = extensions.take(length)?;
        let [hi, lo] = id.to_be_bytes();
        if hi == lo && lo & 15 == 10 {
            continue;
        }
        // JA4S keeps the public extension identifiers in wire order.
        if count != 0 {
            wire.push(',');
        }
        write!(wire, "{id:04x}").ok()?;
        count += 1;
        match id {
            0 if !value.is_empty() => return None,
            43 if value == [3, 4] => version = "13",
            43 => return None,
            16 => {
                let mut list = Reader::new(value);
                let size = usize::from(list.u16()?);
                let name = usize::from(list.byte()?);
                if name == 0 || name + 1 != size {
                    return None;
                }
                let protocol = list.take(name)?;
                let first = *protocol.first()?;
                let last = *protocol.last()?;
                if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                    alpn = (char::from(first), char::from(last));
                }
                if !list.done() {
                    return None;
                }
            }
            _ => {}
        }
    }
    let mut profile = Zeroizing::new(String::with_capacity(25));
    write!(
        profile,
        "t{version}{:02}{}{}_{cipher:04x}_",
        count.min(99),
        alpn.0,
        alpn.1
    )
    .ok()?;
    if wire.is_empty() {
        profile.push_str("000000000000");
    } else {
        for byte in Sha256::digest(wire.as_bytes()).iter().take(6) {
            write!(profile, "{byte:02x}").ok()?;
        }
    }
    Some(profile)
}

fn dns_tcp(
    a: Actor,
    s: &WallSample,
    dns: &mut dns::Cache,
    bytes: &[u8],
    stats: &mut Stats,
) -> (bool, Option<Signal>) {
    let mut r = Reader::new(bytes);
    let Some(len) = r.u16().map(usize::from) else {
        return (false, None);
    };
    if !(12..=STREAM_MAX - 2).contains(&len) {
        return (true, None);
    }
    let Some(message) = r.take(len) else {
        return (false, None);
    };
    (true, dns.inspect(a, s, message, stats))
}

fn ssh(
    a: Actor,
    s: &WallSample,
    bytes: &[u8],
    offset: &mut Option<usize>,
    profiles: &mut Profiles,
    stats: &mut Stats,
) -> (bool, Option<Signal>) {
    let mut signal = None;
    if offset.is_none() {
        if !bytes.starts_with(b"SSH-") && !b"SSH-".starts_with(bytes) {
            return (true, None);
        }
        let Some(end) = bytes.iter().take(255).position(|&v| v == b'\n') else {
            return (bytes.len() >= 255, None);
        };
        let Some(line) = bytes.get(..end) else {
            return (true, None);
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(name) = line
            .strip_prefix(b"SSH-2.0-")
            .or_else(|| line.strip_prefix(b"SSH-1.99-"))
        else {
            return (true, None);
        };
        if !name.first().is_some_and(u8::is_ascii_graphic)
            || name.iter().any(|b| !(32..=126).contains(b))
        {
            return (true, None);
        }
        *offset = Some(end + 1);
        stats.ssh = stats.ssh.saturating_add(1);
        if !s.ingress && matches!(s.port, 80 | 443 | 853) && a.effective_role() != Role::Ssh {
            signal = Some(Signal::SSH_ON_WEB);
        }
    }
    let body = bytes.get(offset.unwrap_or_default()..).unwrap_or_default();
    let mut r = Reader::new(body);
    let Some(len) = r.u32().map(|n| n as usize) else {
        return (false, signal);
    };
    if !(62..=STREAM_MAX - 4).contains(&len) || !(len + 4).is_multiple_of(8) {
        return (true, signal);
    }
    let Some(packet) = r.take(len) else {
        return (false, signal);
    };
    if let Some(profile) = kexinit(packet, s.ingress) {
        profiles.record(a, s, Kind::Ssh, profile.as_slice(), stats);
        stats.ssh_kex = stats.ssh_kex.saturating_add(1);
        if !s.ingress && matches!(a.role, Role::Browser | Role::Updater | Role::Offline) {
            Signal::SSH_STACK_MISMATCH.offer(&mut signal);
        }
    }
    (true, signal)
}

/// Check the first SSH_MSG_KEXINIT's ten name lists, flags and padding.
/// Neither the algorithm names nor the cookie leave this function.
/// HearthWall uses a SHA-256 prefix over the directional HASSH name lists.
fn kexinit(packet: &[u8], ingress: bool) -> Option<Zeroizing<[u8; 16]>> {
    let mut r = Reader::new(packet);
    let pad = usize::from(r.byte()?);
    if pad < 4 || r.byte()? != 20 {
        return None;
    }
    r.take(16)?;
    let mut signature = Sha256::new();
    let direction = usize::from(ingress);
    for n in 0..10 {
        let size = r.u32()? as usize;
        let list = r.take(size)?;
        if list.is_empty() && n >= 8 {
            continue;
        }
        if n == 0 {
            signature.update(list);
        } else if [2 + direction, 4 + direction, 6 + direction].contains(&n) {
            signature.update(b";");
            signature.update(list);
        }
        for item in list.split(|b| *b == b',') {
            if item.is_empty() || item.len() > 64 || !item.iter().all(u8::is_ascii_graphic) {
                return None;
            }
        }
    }
    if r.byte()? > 1 || r.u32()? != 0 {
        return None;
    }
    r.take(pad)?;
    if !r.done() {
        return None;
    }
    let digest = signature.finalize();
    Some(Zeroizing::new(*digest.first_chunk::<16>()?))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::protocol::tests::{server_wire, ssh_wire};

    #[test]
    fn server_profile_keeps_wire_order_and_ignores_grease() {
        let v13 = server_wire(0x1301, &[0x1a, 0x1a, 0, 0, 0, 43, 0, 2, 3, 4]);
        assert_eq!(
            &**server_fields(&v13[5..]).unwrap(),
            "t130100_1301_b9a491fefe05"
        );
        let v12 = server_wire(0xc02f, &[0, 0, 0, 0, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
        assert_eq!(
            &**server_fields(&v12[5..]).unwrap(),
            "t1202h2_c02f_a2cf1a00988d"
        );
        let plain = server_wire(0xc02f, &[]);
        assert_eq!(
            &**server_fields(&plain[5..]).unwrap(),
            "t120000_c02f_000000000000"
        );
    }

    #[test]
    fn ssh_profiles_hash_only_negotiation_lists() {
        let wire = ssh_wire(b'c', b'd');
        let end = wire.iter().position(|&v| v == b'\n').unwrap() + 1;
        let packet = &wire[end + 4..];
        for (ingress, expected) in [
            (false, "b793daa8b480d17b04c927e484213c80"),
            (true, "7afb2597c223bc74d2086ca7793970c2"),
        ] {
            let profile = kexinit(packet, ingress).unwrap();
            let got = profile
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert_eq!(got, expected);
        }
    }
}

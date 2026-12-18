// SPDX-License-Identifier: GPL-2.0-only
//! Best-effort local enrichment of an already ordered, gap-free TLS/TCP stream.
//! Never treat a fingerprint, an outer name or a parse failure as a verdict.
//! There is deliberately no capture, logging or serialization in this module.
use std::{collections::BTreeSet, net::IpAddr};

const LIMIT: usize = 4096;

/// One instance per connection, starting at byte zero of the first TLS record.
/// The wire budget counts every record header, even with one-byte fragments.
#[derive(Default)]
pub struct ClientHelloTap {
    header: [u8; 5],
    header_len: usize,
    record_left: usize,
    seen: usize,
    handshake: Vec<u8>,
    target: usize,
    done: bool,
}

impl ClientHelloTap {
    pub fn done(&self) -> bool {
        self.done
    }

    /// Return at most one observation. None means either more bytes are needed
    /// or the stream was discarded. In the latter case done() returns true.
    pub fn push(&mut self, fragment: &[u8]) -> Option<ClientHello> {
        if self.done {
            return None;
        }
        for &byte in fragment.iter().take(LIMIT.saturating_sub(self.seen)) {
            self.seen += 1;
            if self.record_left == 0 {
                *self.header.get_mut(self.header_len)? = byte;
                self.header_len += 1;
                if self.header_len == 5 {
                    let [kind, major, minor, a, b] = self.header;
                    self.header_len = 0;
                    self.record_left = u16::from_be_bytes([a, b]) as usize;
                    if kind != 22
                        || major != 3
                        || minor > 3
                        || self.record_left == 0
                        || self.record_left > LIMIT - self.seen
                    {
                        self.finish();
                        return None;
                    }
                }
                continue;
            }
            if self.handshake.capacity() == 0 {
                // Keep one bounded allocation per active tap. Growing a vector
                // repeatedly would leave previous prefixes in freed buffers.
                self.handshake.reserve_exact(LIMIT - self.header.len());
            }
            self.record_left = self.record_left.checked_sub(1)?;
            self.handshake.push(byte);
            if let [kind, high, a, b] = self.handshake.as_slice() {
                let payload = u16::from_be_bytes([*a, *b]) as usize;
                if *kind != 1 || *high != 0 || payload == 0 || payload > LIMIT - self.seen {
                    self.finish();
                    return None;
                }
                self.target = payload + 4;
            }
            if self.handshake.len() == self.target {
                // Never retain a trailing application record or inspect a
                // second handshake. Ambiguous framing yields no observation.
                let parsed = if self.record_left == 0 {
                    self.handshake.get(4..).and_then(parse)
                } else {
                    None
                };
                self.finish();
                return parsed;
            }
        }
        if self.seen == LIMIT {
            self.finish();
        }
        None
    }
    fn finish(&mut self) {
        self.done = true;
        self.handshake.fill(0);
        self.handshake = Vec::new();
    }
}

impl Drop for ClientHelloTap {
    fn drop(&mut self) {
        self.handshake.fill(0);
    }
}

/// Only the outer, unverified metadata. Never use an outer SNI to grant access.
/// Debug and Serialize are intentionally absent to reduce accidental disclosure.
pub struct ClientHello {
    pub sni: Option<String>,
    /// Presence of the ECH extension, including possible GREASE.
    pub ech: bool,
    version: u16,
    alpn: [char; 2],
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    signatures: Vec<u16>,
}

impl ClientHello {
    /// TCP JA4 as described by FoxIO. Supply the existing SHA-256 implementation
    /// from the caller, e.g. |b| Sha256::digest(b).into(). Raw SNI is never hashed.
    pub fn ja4(&self, sha256: impl Fn(&[u8]) -> [u8; 32]) -> String {
        let version = match self.version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            _ => "00",
        };
        let domain = if self.sni.is_some() { 'd' } else { 'i' };
        let hash = |input: &str| {
            if input.is_empty() {
                return "000000000000".to_string();
            }
            let mut out = String::with_capacity(12);
            for byte in sha256(input.as_bytes()).into_iter().take(6) {
                out.push_str(&format!("{byte:02x}"));
            }
            out
        };
        let ciphers = hexlist(self.ciphers.iter().copied());
        let mut extensions = hexlist(
            self.extensions
                .iter()
                .copied()
                .filter(|&id| id != 0 && id != 16),
        );
        if !self.signatures.is_empty() {
            extensions.push('_');
            extensions.push_str(&hexlist(self.signatures.iter().copied()));
        }
        let [first, last] = self.alpn;
        format!(
            "t{version}{domain}{:02}{:02}{first}{last}_{}_{}",
            self.ciphers.len().min(99),
            self.extensions.len().min(99),
            hash(&ciphers),
            hash(&extensions)
        )
    }
}

fn hexlist(ids: impl Iterator<Item = u16>) -> String {
    let mut out = String::new();
    for id in ids {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&format!("{id:04x}"));
    }
    out
}

fn take<'a>(data: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (first, rest) = data.split_at_checked(size)?;
    *data = rest;
    Some(first)
}
fn word(data: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(data, 2)?.try_into().ok()?))
}
fn short<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = *take(data, 1)?.first()? as usize;
    take(data, len)
}
fn long<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = word(data)? as usize;
    take(data, len)
}
fn grease(id: u16) -> bool {
    let [a, b] = id.to_be_bytes();
    a == b && a & 15 == 10
}
fn codes(mut bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return None;
    }
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let id = word(&mut bytes)?;
        if !grease(id) {
            result.push(id);
        }
    }
    Some(result)
}

fn server_name(mut data: &[u8]) -> Option<String> {
    if take(&mut data, 1)? != [0] {
        return None;
    }
    let host = std::str::from_utf8(long(&mut data)?).ok()?;
    if !data.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return None;
        }
    }
    Some(host.to_ascii_lowercase())
}

fn alpn(mut data: &[u8]) -> Option<[char; 2]> {
    let mut prefix = None;
    while !data.is_empty() {
        let protocol = short(&mut data)?;
        let a = *protocol.first()?;
        let b = *protocol.last()?;
        if protocol.len() == 2 && grease(u16::from_be_bytes([a, b])) {
            continue;
        }
        if prefix.is_none() {
            prefix = Some(if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() {
                [a as char, b as char]
            } else {
                let hex = b"0123456789abcdef";
                [
                    *hex.get((a >> 4) as usize)? as char,
                    *hex.get((b & 15) as usize)? as char,
                ]
            });
        }
    }
    Some(prefix.unwrap_or(['0', '0']))
}

fn parse(mut data: &[u8]) -> Option<ClientHello> {
    let mut version = word(&mut data)?;
    take(&mut data, 32)?; // random
    if short(&mut data)?.len() > 32 {
        return None;
    }
    let mut ciphers = codes(long(&mut data)?)?;
    ciphers.sort_unstable();
    if short(&mut data)?.is_empty() {
        return None;
    }
    let mut ext = if data.is_empty() {
        &[][..]
    } else {
        long(&mut data)?
    };
    if !data.is_empty() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut names = None;
    let mut protocol = ['0', '0'];
    let mut signatures = Vec::new();
    while !ext.is_empty() {
        let id = word(&mut ext)?;
        let mut value = long(&mut ext)?;
        if grease(id) {
            continue;
        }
        if !seen.insert(id) {
            return None;
        }
        match id {
            0 => names = Some(server_name(long(&mut value)?)?),
            13 => signatures = codes(long(&mut value)?)?,
            16 => protocol = alpn(long(&mut value)?)?,
            43 => version = codes(short(&mut value)?)?.into_iter().max()?,
            _ => continue, // ECH payloads and key shares are opaque.
        }
        if !value.is_empty() {
            return None;
        }
    }
    Some(ClientHello {
        sni: names,
        ech: seen.contains(&0xfe0d),
        version,
        alpn: protocol,
        ciphers,
        extensions: seen.into_iter().collect(),
        signatures,
    })
}

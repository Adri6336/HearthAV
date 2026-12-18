// SPDX-License-Identifier: GPL-2.0-only
//! A single validated question and one in-order chain in a single UDP answer.
//! No recursive lookups, records from other owners, glue or extra sections.

use super::{bad, valid, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

const MAX_ALIASES: usize = 8;
pub(super) const MAX_ADDRESSES: usize = 8;
pub(super) const MAX_TTL: u32 = 3600;
pub(super) const MAX_PACKET: usize = 512;

struct Reader<'a> {
    packet: &'a [u8],
    pos: usize,
    // Store decoded suffixes only at label boundaries in completed names.
    // A pointer can't reference itself, the header, IP bytes or a future name.
    suffixes: BTreeMap<usize, String>,
}

impl<'a> Reader<'a> {
    fn new(packet: &'a [u8]) -> Result<Self> {
        if !(12..=MAX_PACKET).contains(&packet.len()) {
            return Err(bad());
        }
        Ok(Self {
            packet,
            pos: 0,
            suffixes: BTreeMap::new(),
        })
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(size).ok_or_else(bad)?;
        let data = self.packet.get(self.pos..end).ok_or_else(bad)?;
        self.pos = end;
        Ok(data)
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| bad())
    }

    fn number(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.bytes()?))
    }

    fn name(&mut self) -> Result<String> {
        let mut labels = Vec::new();
        let mut suffix = loop {
            let start = self.pos;
            let [len] = self.bytes()?;
            match len {
                0 => {
                    self.suffixes.insert(start, String::new());
                    break String::new();
                }
                1..=63 => {
                    let label = self.take(usize::from(len))?;
                    if label.contains(&b'.') || !label.is_ascii() {
                        return Err(bad());
                    }
                    labels.push((start, std::str::from_utf8(label).map_err(|_| bad())?));
                }
                0xc0..=0xff => {
                    let [low] = self.bytes()?;
                    let target = usize::from(u16::from_be_bytes([len & 0x3f, low]));
                    let suffix = self.suffixes.get(&target).ok_or_else(bad)?.clone();
                    self.suffixes.insert(start, suffix.clone());
                    break suffix;
                }
                _ => return Err(bad()),
            }
        };
        while let Some((pos, label)) = labels.pop() {
            let label = label.to_ascii_lowercase();
            suffix = if suffix.is_empty() {
                label
            } else {
                format!("{label}.{suffix}")
            };
            if suffix.len() > 253 {
                return Err(bad());
            }
            self.suffixes.insert(pos, suffix.clone());
        }
        if !valid(&suffix) {
            return Err(bad());
        }
        Ok(suffix)
    }

    fn question(&mut self) -> Result<(String, u16)> {
        let name = self.name()?;
        let kind = self.number()?;
        if !matches!(kind, 1 | 28) || self.number()? != 1 {
            return Err(bad());
        }
        Ok((name, kind))
    }
}

pub(super) fn question(packet: &[u8]) -> Result<(String, u16)> {
    let mut reader = Reader::new(packet)?;
    reader.take(2)?;
    if reader.number()? & !0x0100 != 0 || reader.bytes()? != [0, 1, 0, 0, 0, 0, 0, 0] {
        return Err(bad());
    }
    let result = reader.question()?;
    if reader.pos != packet.len() {
        return Err(bad());
    }
    Ok(result)
}

pub(super) fn upstream(query: &[u8], packet: &[u8]) -> Result<Vec<(IpAddr, u32)>> {
    let mut reader = Reader::new(packet)?;
    if query.get(..2) != Some(reader.take(2)?)
        // Only QR, AA, RD, RA and AD may be set. In particular TC and RCODE must be zero.
        || reader.number()? & !0x05a0 != 0x8000
        || reader.number()? != 1
    {
        return Err(bad());
    }
    let count = usize::from(reader.number()?);
    if count > MAX_ALIASES + MAX_ADDRESSES || reader.bytes()? != [0; 4] {
        return Err(bad());
    }
    let (mut expected, kind) = reader.question()?;
    if query.get(12..) != packet.get(12..reader.pos) {
        return Err(bad());
    }
    let mut seen = BTreeSet::from([expected.clone()]);
    let mut addresses = Vec::new();
    let mut ttl = MAX_TTL;
    for _ in 0..count {
        if reader.name()? != expected {
            return Err(bad());
        }
        let rr_type = reader.number()?;
        if reader.number()? != 1 {
            return Err(bad());
        }
        let life = u32::from_be_bytes(reader.bytes()?);
        if life == 0 || life > i32::MAX as u32 {
            return Err(bad());
        }
        ttl = ttl.min(life);
        let size = usize::from(reader.number()?);
        if rr_type == 5 {
            if !addresses.is_empty() || seen.len() > MAX_ALIASES {
                return Err(bad());
            }
            let start = reader.pos;
            expected = reader.name()?;
            if start.checked_add(size) != Some(reader.pos) || !seen.insert(expected.clone()) {
                return Err(bad());
            }
        } else {
            if rr_type != kind || addresses.len() >= MAX_ADDRESSES {
                return Err(bad());
            }
            let ip = match (kind, size) {
                (1, 4) => IpAddr::from(reader.bytes::<4>()?),
                (28, 16) => IpAddr::from(reader.bytes::<16>()?),
                _ => return Err(bad()),
            };
            addresses.push(ip);
        }
    }
    if reader.pos != packet.len() || (count != 0 && addresses.is_empty()) {
        return Err(bad());
    }
    // Synthesized answers omit the aliases. No member may outlive the chain
    // that authorized it or the shortest lifetime of its own address RRset.
    Ok(addresses.into_iter().map(|ip| (ip, ttl)).collect())
}

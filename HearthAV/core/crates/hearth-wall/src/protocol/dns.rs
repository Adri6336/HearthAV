// SPDX-License-Identifier: GPL-2.0-only
//! Passive DNS. No address grants. Only a complete response paired with the
//! same socket, endpoint, transaction and question can inform a later hint.
//! Persistent state uses keyed hashes of names and never stores their text.
use super::{Actor, Flow, Reader, Role, Signal, Slots, Stats, WallSample, SECOND, STREAM_MAX};
use crate::{identity::Subject, recent, scope::canonical};
use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
};
use zeroize::Zeroizing;

const RR_LIMIT: usize = 32;
const ADDRESS_LIMIT: usize = 8;
const MAX_LINKS: usize = 8;
const TTL_CAP: u32 = 3600;
const QUERY_WINDOW: u64 = 10 * SECOND;

type Name = Zeroizing<Vec<u8>>;
type Digest = u64;

#[derive(Default)]
pub(super) struct Cache {
    key: RandomState,
    pending: Slots<(Flow, u16), Query, 2048>,
    answers: Slots<(Subject, Digest, bool, u16), Binding, 4096>,
    domains: Slots<(Subject, Digest), Activity, 1024>,
    nxdomain: Slots<Subject, Activity, 512>,
}

#[derive(Clone, Copy, Default)]
struct Query {
    ts: u64,
    kind: u16,
    name: Digest,
    apex: Digest,
    suspicious: bool,
}

#[derive(Clone, Copy)]
struct Address {
    address: IpAddr,
    ttl: u32,
}

#[derive(Default)]
struct Binding {
    ts: u64,
    received: u64,
    addresses: [Option<Address>; ADDRESS_LIMIT],
}

#[derive(Default)]
struct Activity {
    start: u64,
    names: [u64; 24],
    count: usize,
    suspicious: u8,
}

impl Activity {
    fn add(&mut self, ts: u64, name: u64, suspicious: bool) -> bool {
        if ts < self.start {
            return false;
        }
        if !recent(ts, self.start, 60 * SECOND) {
            *self = Self {
                start: ts,
                ..Self::default()
            };
        }
        if self
            .names
            .get(..self.count)
            .is_some_and(|seen| seen.contains(&name))
        {
            return false;
        }
        if self.count == self.names.len() {
            // Start a fresh batch instead of saturating this window.
            *self = Self {
                start: ts,
                ..Self::default()
            };
        }
        if let Some(slot) = self.names.get_mut(self.count) {
            *slot = name;
            self.count += 1;
            self.suspicious += u8::from(suspicious);
        }
        self.count >= 12 && usize::from(self.suspicious) * 4 >= self.count * 3
    }
}

impl Cache {
    pub fn mismatch(&self, actor: Actor, sample: &WallSample, name: &str) -> bool {
        let subject = Subject::for_sample(actor, sample);
        let name = self.key.hash_one(name.as_bytes());
        let v4 = sample.remote.is_ipv4();
        let mut active = false;
        // A service binding can coexist with a direct A/AAAA answer. Do
        // not manufacture a mismatch by overwriting either kind of record.
        for kind in [if v4 { 1 } else { 28 }, 64, 65] {
            let Some(row) = self.answers.get(&(subject, name, v4, kind)) else {
                continue;
            };
            for entry in row.addresses.iter().flatten() {
                let expiry = row.ts.saturating_add(u64::from(entry.ttl) * SECOND);
                if row.received <= sample.ts && sample.ts < expiry {
                    if canonical(sample.remote) == canonical(entry.address) {
                        return false;
                    }
                    active = true;
                }
            }
        }
        active
    }

    pub fn inspect(
        &mut self,
        actor: Actor,
        s: &WallSample,
        data: &[u8],
        stats: &mut Stats,
    ) -> Option<Signal> {
        let Some(msg) = parse(data, s.ingress, &self.key) else {
            stats.malformed = stats.malformed.saturating_add(1);
            return None;
        };
        stats.dns = stats.dns.saturating_add(1);
        let subject = Subject::for_sample(actor, s);
        let transaction = (Flow::new(actor, s), msg.id);
        let name = self.key.hash_one(msg.question.as_slice());
        let trusted = matches!(actor.effective_role(), Role::Dns | Role::Vpn | Role::Cloud);
        if !s.ingress {
            if self.pending.get(&transaction).is_some_and(|q| q.ts > s.ts) {
                return None;
            }
            let (apex, sub) = split_domain(&msg.question);
            let query = Query {
                ts: s.ts,
                kind: msg.kind,
                name,
                apex: self.key.hash_one(apex),
                suspicious: encoded(apex.split(|&v| v == b'.').next().unwrap_or_default()),
            };
            let mut signal = None;
            if !sub.is_empty() && !trusted {
                let encoded = encoded(sub)
                    || (sub.len() >= 24 && matches!(msg.kind, 10 | 16))
                    || (sub.len() >= 40 && sub.iter().filter(|&&v| v == b'.').count() >= 3);
                let group = self.domains.entry(
                    (subject, query.apex),
                    &mut stats.state_evictions,
                    Activity::default,
                )?;
                if group.add(s.ts, name, encoded) {
                    signal = Some(Signal::new("wall.dns_tunnel", 38));
                }
            }
            *self
                .pending
                .entry(transaction, &mut stats.state_evictions, Query::default)? = query;
            return signal;
        }
        let Some(query) =
            self.pending.get(&transaction).copied().filter(|q| {
                q.kind == msg.kind && q.name == name && recent(s.ts, q.ts, QUERY_WINDOW)
            })
        else {
            stats.unmatched_dns = stats.unmatched_dns.saturating_add(1);
            return None;
        };
        self.pending.remove(&transaction);
        if msg.rcode == 3 && !trusted {
            let entry =
                self.nxdomain
                    .entry(subject, &mut stats.state_evictions, Activity::default)?;
            return entry
                .add(s.ts, query.apex, query.suspicious)
                .then_some(Signal::new("wall.dns_name_burst", 29));
        }
        if msg.rcode != 0 {
            return None;
        }
        let (terminal, ttl) = msg.follow(name)?;
        for v4 in [true, false] {
            if !matches!((msg.kind, v4), (1, true) | (28, false) | (64 | 65, _)) {
                continue;
            }
            let key = (subject, name, v4, msg.kind);
            if self.answers.get(&key).is_some_and(|old| old.ts > query.ts) {
                continue;
            }
            let mut result = Binding {
                ts: query.ts,
                received: s.ts,
                ..Binding::default()
            };
            let mut addresses = msg
                .addresses
                .iter()
                .filter(|(owner, a)| *owner == terminal && a.address.is_ipv4() == v4)
                .map(|(_, a)| Address {
                    address: a.address,
                    ttl: a.ttl.min(ttl),
                });
            for dst in &mut result.addresses {
                *dst = addresses.next()
            }
            // Never turn a partially stored or superseded set into a mismatch.
            if addresses.next().is_some() || result.addresses.iter().all(Option::is_none) {
                self.answers.remove(&key);
                continue;
            }
            let slot = self
                .answers
                .entry(key, &mut stats.state_evictions, Binding::default)?;
            if result.ts >= slot.ts {
                *slot = result
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.answers.clear();
        self.domains.clear();
        self.nxdomain.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.pending.bytes() + self.answers.bytes() + self.domains.bytes() + self.nxdomain.bytes()
    }
}

struct Message {
    id: u16,
    rcode: u16,
    question: Name,
    kind: u16,
    aliases: Vec<(Digest, Digest, u32)>,
    addresses: Vec<(Digest, Address)>,
}

impl Message {
    fn follow(&self, mut name: Digest) -> Option<(Digest, u32)> {
        let mut ttl = TTL_CAP;
        for _ in 0..=MAX_LINKS {
            let mut next = self.aliases.iter().filter(|(owner, _, _)| *owner == name);
            let Some((_, alias, limit)) = next.next() else {
                return Some((name, ttl));
            };
            if next.next().is_some() || self.addresses.iter().any(|(owner, _)| *owner == name) {
                return None;
            }
            name = *alias;
            ttl = ttl.min(*limit);
        }
        None
    }

    fn address(&mut self, owner: Digest, data: &[u8], ttl: u32) -> Option<()> {
        if self.addresses.len() == RR_LIMIT {
            return None;
        }
        let address = match data.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
            16 => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
            _ => return None,
        };
        self.addresses.push((
            owner,
            Address {
                address,
                ttl: ttl.min(TTL_CAP),
            },
        ));
        Some(())
    }
}

/// Remember only label boundaries. A backwards offset into the middle of
/// some earlier field must never be interpreted as another name.
type LabelMap = [u64; STREAM_MAX / 64];

fn read_name(r: &mut Reader<'_>, labels: &mut LabelMap, compression: bool) -> Option<Name> {
    let mut out = Zeroizing::new(Vec::with_capacity(253));
    let mut resume = None;
    let mut limit = r.pos;
    let mut jumps = 0;
    loop {
        let start = r.pos;
        let size = r.byte()?;
        *labels.get_mut(start / 64)? |= 1u64 << (start % 64);
        if size == 0 {
            if let Some(pos) = resume {
                r.pos = pos
            }
            return Some(out);
        }
        if size & 0xc0 == 0xc0 {
            jumps += 1;
            let offset = (usize::from(size & 0x3f) << 8) | usize::from(r.byte()?);
            if !compression
                || jumps > 16
                || offset < 12
                || offset >= limit
                || *labels.get(offset / 64)? & (1u64 << (offset % 64)) == 0
            {
                return None;
            }
            resume.get_or_insert(r.pos);
            limit = offset;
            r.pos = offset;
            continue;
        }
        if size > 63 {
            return None;
        }
        let label = r.take(usize::from(size))?;
        if label
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-_".contains(b))
        {
            return None;
        }
        if out.len() + usize::from(!out.is_empty()) + label.len() > 253 {
            return None;
        }
        if !out.is_empty() {
            out.push(b'.')
        }
        out.extend(label.iter().map(u8::to_ascii_lowercase));
    }
}

fn parse(data: &[u8], reply: bool, key: &RandomState) -> Option<Message> {
    let mut r = Reader::new(data);
    let id = r.u16()?;
    let flags = r.u16()?;
    let rcode = flags & 0x0f;
    if flags & 0x7a40 != 0
        || (flags & 0x8000 != 0) != reply
        || (!reply && (rcode != 0 || flags & 0x0480 != 0))
        || r.u16()? != 1
    {
        return None;
    }
    let answers = usize::from(r.u16()?);
    let authority = usize::from(r.u16()?);
    let total = answers + authority + usize::from(r.u16()?);
    if total > RR_LIMIT || (!reply && answers + authority != 0) {
        return None;
    }
    let mut labels: LabelMap = [0; STREAM_MAX / 64];
    let question = read_name(&mut r, &mut labels, false)?;
    let kind = r.u16()?;
    if question.is_empty() || r.u16()? != 1 {
        return None;
    }
    let mut msg = Message {
        id,
        rcode,
        question,
        kind,
        aliases: Vec::new(),
        addresses: Vec::new(),
    };
    for n in 0..total {
        let owner = key.hash_one(read_name(&mut r, &mut labels, true)?.as_slice());
        let typ = r.u16()?;
        let class = r.u16()?;
        let ttl = r.u32()?;
        let size = usize::from(r.u16()?);
        let end = r.pos.checked_add(size)?;
        let answer = n < answers && class == 1;
        match typ {
            1 | 28 => {
                if size != if typ == 1 { 4 } else { 16 } {
                    return None;
                }
                let bytes = r.take(size)?;
                if answer && typ == kind {
                    msg.address(owner, bytes, ttl)?
                }
            }
            2 | 5 | 12 => {
                let alias = read_name(&mut r, &mut labels, true)?;
                if alias.is_empty() {
                    return None;
                }
                if answer && typ == 5 {
                    msg.aliases
                        .push((owner, key.hash_one(alias.as_slice()), ttl))
                }
            }
            64 | 65 if answer && kind == typ => {
                let priority = r.u16()?;
                let target = read_name(&mut r, &mut labels, false)?;
                if priority == 0 {
                    if target.is_empty() || r.pos != end {
                        return None;
                    }
                    msg.aliases
                        .push((owner, key.hash_one(target.as_slice()), ttl));
                } else {
                    let mut previous = None;
                    while r.pos < end {
                        let id = r.u16()?;
                        if previous.is_some_and(|before| before >= id) {
                            return None;
                        }
                        previous = Some(id);
                        let len = usize::from(r.u16()?);
                        let value = r.take(len)?;
                        if id == 4 || id == 6 {
                            let width = if id == 4 { 4 } else { 16 };
                            if len == 0 || len % width != 0 {
                                return None;
                            }
                            for bytes in value.chunks_exact(width) {
                                msg.address(owner, bytes, ttl)?
                            }
                        }
                    }
                }
            }
            _ => {
                r.take(size)?;
            }
        }
        if r.pos != end {
            return None;
        }
    }
    r.done().then_some(msg)
}

fn split_domain(name: &[u8]) -> (&[u8], &[u8]) {
    let mut dots = name
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(i, &b)| (b == b'.').then_some(i));
    let Some(second) = dots.nth(1) else {
        return (name, &[]);
    };
    let suffix = name.get(second + 1..).unwrap_or_default();
    let boundary = if matches!(
        suffix,
        b"co.uk"
            | b"com.au"
            | b"co.jp"
            | b"co.nz"
            | b"com.br"
            | b"github.io"
            | b"appspot.com"
            | b"pages.dev"
            | b"cloudfront.net"
    ) {
        let Some(third) = dots.next() else {
            return (name, &[]);
        };
        third
    } else {
        second
    };
    (
        name.get(boundary + 1..).unwrap_or_default(),
        name.get(..boundary).unwrap_or_default(),
    )
}

fn encoded(bytes: &[u8]) -> bool {
    if bytes.len() < 15 {
        return false;
    }
    let mut counts = [0u8; 128];
    let mut digits = 0;
    for &byte in bytes {
        if byte.is_ascii_digit() {
            digits += 1
        }
        if let Some(count) = counts.get_mut(usize::from(byte)) {
            *count = count.saturating_add(1);
        }
    }
    let entropy = counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / bytes.len() as f64;
            -p * p.log2()
        })
        .sum::<f64>();
    entropy >= 3.6 || (digits >= 15 && digits * 4 >= bytes.len() * 3)
}

//! Network-only input format. No hostname resolution, URLs, shell or nft syntax.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const MAX_PREFIXES: usize = 250_000;
pub const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn host(net: IpAddr) -> Self {
        Self {
            net,
            bits: if net.is_ipv4() { 32 } else { 128 },
        }
    }
    pub fn addr(self) -> IpAddr {
        self.net
    }
    pub fn prefix(self) -> u8 {
        self.bits
    }
    fn mask(self) -> u128 {
        let width = if self.net.is_ipv4() { 32 } else { 128 };
        u128::MAX
            .checked_shl(width - u32::from(self.bits))
            .unwrap_or_default()
    }
    fn value(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(v) => u128::from(u32::from(v)),
            IpAddr::V6(v) => u128::from(v),
        }
    }
    pub fn contains(self, addr: IpAddr) -> bool {
        self.net.is_ipv4() == addr.is_ipv4()
            && Self::value(addr) & self.mask() == Self::value(self.net)
    }
    fn split(self) -> Result<(Self, Self), String> {
        if self.bits >= Self::host(self.net).bits {
            return Err("Cannot split a host address".into());
        }
        let bits = self.bits + 1;
        let upper = match self.net {
            IpAddr::V4(v) => IpAddr::V4(Ipv4Addr::from(u32::from(v) | (1 << (32 - bits)))),
            IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from(u128::from(v) | (1 << (128 - bits)))),
        };
        Ok((
            Self {
                net: self.net,
                bits,
            },
            Self { net: upper, bits },
        ))
    }
    fn validate_feed(self) -> Result<(), String> {
        if self.bits < if self.net.is_ipv4() { 8 } else { 16 } {
            return Err("Prefix is too broad for a threat feed".into());
        }
        Ok(())
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.bits)
    }
}
impl From<Cidr> for String {
    fn from(cidr: Cidr) -> Self {
        cidr.to_string()
    }
}
impl TryFrom<String> for Cidr {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl FromStr for Cidr {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split('/');
        let net = parts
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| "Invalid IP address")?;
        let mut cidr = Self::host(net);
        if let Some(raw) = parts.next() {
            let bits = raw.parse().map_err(|_| "Invalid prefix")?;
            if bits > cidr.bits || raw.starts_with('+') || parts.next().is_some() {
                return Err("Invalid prefix".into());
            }
            cidr.bits = bits;
        }
        if !cidr.contains(net) {
            return Err("Prefix contains nonzero host bits".into());
        }
        Ok(cidr)
    }
}

// These are exemptions from threat intelligence, not a grant of inbound access.
pub fn reserved() -> Vec<Cidr> {
    let v4 = |octets: [u8; 4], bits| Cidr {
        net: IpAddr::from(octets),
        bits,
    };
    let v6 = |segments: [u16; 8], bits| Cidr {
        net: IpAddr::from(segments),
        bits,
    };
    vec![
        v4([0, 0, 0, 0], 8),
        v4([10, 0, 0, 0], 8),
        v4([100, 64, 0, 0], 10),
        v4([127, 0, 0, 0], 8),
        v4([169, 254, 0, 0], 16),
        v4([172, 16, 0, 0], 12),
        v4([192, 168, 0, 0], 16),
        v4([224, 0, 0, 0], 4),
        v4([240, 0, 0, 0], 4),
        Cidr::host(Ipv6Addr::UNSPECIFIED.into()),
        Cidr::host(Ipv6Addr::LOCALHOST.into()),
        v6([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
        v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
        v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
        v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
    ]
}

fn disjoint(input: &[Cidr]) -> Vec<Cidr> {
    let mut ordered = input.to_vec();
    ordered.sort_unstable();
    let mut result = Vec::new();
    for prefix in ordered {
        if !result
            .last()
            .is_some_and(|previous: &Cidr| previous.contains(prefix.net))
        {
            result.push(prefix);
        }
    }
    result
}

fn subtract(prefix: Cidr, holes: &[Cidr], output: &mut Vec<Cidr>) -> Result<(), String> {
    if holes.is_empty() {
        if output.len() >= MAX_PREFIXES {
            return Err("Threat set too large".into());
        }
        output.push(prefix);
    } else if holes.first() != Some(&prefix) {
        let (left, right) = prefix.split()?;
        let cut = holes.partition_point(|c| c.net < right.net);
        let (low, high) = holes
            .split_at_checked(cut)
            .ok_or("Invalid exclusion partition")?;
        subtract(left, low, output)?;
        subtract(right, high, output)?;
    }
    Ok(())
}

/// Split instead of dropping a whole threat range when one protected host overlaps.
/// Each input collection is sorted once. Disjoint CIDRs are either nested or separate.
pub fn carve(networks: &[Cidr], protected: &[Cidr]) -> Result<Vec<Cidr>, String> {
    if networks.len() > MAX_PREFIXES || protected.len() > MAX_PREFIXES {
        return Err("Network list too large".into());
    }
    let mut output = Vec::new();
    let holes = disjoint(protected);
    for prefix in disjoint(networks) {
        let first = holes.partition_point(|hole| hole.net < prefix.net);
        let (before, enclosed) = holes
            .split_at_checked(first)
            .ok_or("Invalid protected range")?;
        if before.last().is_some_and(|c| c.contains(prefix.net))
            || enclosed
                .first()
                .is_some_and(|c| c.net == prefix.net && c.bits <= prefix.bits)
        {
            continue;
        }
        let end = enclosed.partition_point(|hole| prefix.contains(hole.net));
        subtract(
            prefix,
            enclosed.get(..end).ok_or("Invalid protected range")?,
            &mut output,
        )?;
    }
    Ok(output)
}

pub(crate) fn filtered(networks: &[Cidr], protected: &[Cidr]) -> Result<Vec<Cidr>, String> {
    for prefix in networks {
        prefix.validate_feed()?;
    }
    let mut exclusions = reserved();
    exclusions.extend_from_slice(protected);
    carve(networks, &exclusions)
}

pub fn sanitize_feed(
    text: &str,
    previous: &[Cidr],
    protected: &[Cidr],
) -> Result<Vec<Cidr>, String> {
    if text.len() > MAX_FEED_BYTES || previous.len() > MAX_PREFIXES {
        return Err("Feed exceeds resource limits".into());
    }
    let mut networks = Vec::new();
    for line in text.lines() {
        let value = line.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        if networks.len() == MAX_PREFIXES || value.len() > 64 {
            return Err("Feed exceeds resource limits".into());
        }
        networks.push(value.parse()?);
    }
    let next = filtered(&networks, protected)?;
    validate_change(previous, &next)?;
    Ok(next)
}

const SMALL_FEED_MIN: usize = 20;
const SMALL_FEED_MAX: usize = 2000;

/// Recheck at the privileged receiver, independently of worker validation.
pub fn validate_change(previous: &[Cidr], next: &[Cidr]) -> Result<(), String> {
    if next.is_empty() || next.len() > MAX_PREFIXES || previous.len() > MAX_PREFIXES {
        return Err("Empty or oversized threat snapshot".into());
    }
    if !previous.is_empty() {
        let old: BTreeSet<_> = previous.iter().collect();
        let new: BTreeSet<_> = next.iter().collect();
        let diff = old.symmetric_difference(&new).count();
        if (SMALL_FEED_MIN..=SMALL_FEED_MAX).contains(&old.len()) && new.len() <= SMALL_FEED_MAX {
            if new.len() * 10 < old.len() {
                return Err("More than 90% of the small threat feed was wiped".into());
            }
            if diff * 10 > old.len() * 8 {
                return Err("More than 80% of the small threat feed changed".into());
            }
        } else if diff * 10 > old.len() * 3 {
            return Err("More than 30% of the threat feed changed".into());
        }
    }
    Ok(())
}

const HEADER: &[u8; 4] = b"HAF1";
const RECORD: usize = 18;

pub fn encode_feed(networks: &[Cidr]) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    if networks.len() > MAX_PREFIXES {
        return Vec::new();
    }
    for prefix in networks {
        bytes.push(if prefix.net.is_ipv4() { 4 } else { 6 });
        bytes.push(prefix.bits);
        bytes.extend(Cidr::value(prefix.net).to_be_bytes());
    }
    bytes
}

pub fn decode_feed(bytes: &[u8]) -> Result<Vec<Cidr>, String> {
    let body = bytes.strip_prefix(HEADER).ok_or("Invalid feed version")?;
    if body.is_empty() || body.len() % RECORD != 0 || body.len() > MAX_PREFIXES * RECORD {
        return Err("Invalid feed length".into());
    }
    let mut networks = Vec::with_capacity(body.len() / RECORD);
    for row in body.chunks_exact(RECORD) {
        let [family, bits, address @ ..] = row else {
            return Err("Short feed record".into());
        };
        let bits = *bits;
        let n = u128::from_be_bytes(address.try_into().map_err(|_| "Invalid address length")?);
        let net = match *family {
            4 if bits <= 32 && n <= u32::MAX as u128 => IpAddr::V4(Ipv4Addr::from(n as u32)),
            6 if bits <= 128 => IpAddr::V6(Ipv6Addr::from(n)),
            _ => return Err("Invalid feed record".into()),
        };
        let cidr = Cidr { net, bits };
        if !cidr.contains(net) {
            return Err("Non-canonical feed prefix".into());
        }
        networks.push(cidr);
    }
    if filtered(&networks, &[])? != networks {
        return Err("Overlapping, protected, or unordered threat addresses".into());
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cidrs(start: u32, count: u32) -> Result<Vec<Cidr>, String> {
        (start..start + count)
            .map(|n| {
                let c = (n / 256) % 256;
                let d = n % 256;
                format!("198.18.{c}.{d}").parse::<Cidr>()
            })
            .collect()
    }

    #[test]
    fn small_c2_feed_allows_legitimate_high_churn_but_blocks_wipes() -> Result<(), String> {
        let old = sample_cidrs(0, 100)?;
        // 30 removed + 30 added = 60% symmetric difference -> allowed for small C2 feeds.
        let churn_60 = sample_cidrs(30, 100)?;
        assert!(validate_change(&old, &churn_60).is_ok());

        // 40 removed + 40 added = 80% symmetric difference -> boundary allowed.
        let churn_80 = sample_cidrs(40, 100)?;
        assert!(validate_change(&old, &churn_80).is_ok());

        // 41 removed + 41 added = 82% symmetric difference -> rejected.
        let churn_82 = sample_cidrs(41, 100)?;
        assert!(validate_change(&old, &churn_82).is_err());

        // Catastrophic >90% wipe -> rejected.
        let wiped = sample_cidrs(0, 9)?;
        assert!(validate_change(&old, &wiped).is_err());

        // Empty snapshot -> rejected.
        assert!(validate_change(&old, &[]).is_err());
        Ok(())
    }

    #[test]
    fn large_feed_keeps_strict_30_percent_guardrail() -> Result<(), String> {
        let old = sample_cidrs(0, 2100)?;
        // 300 removed + 300 added = 600 / 2100 = 28.5% -> allowed.
        let ok_next = sample_cidrs(300, 2100)?;
        assert!(validate_change(&old, &ok_next).is_ok());

        // 350 removed + 350 added = 700 / 2100 = 33.3% > 30% -> rejected.
        let too_much = sample_cidrs(350, 2100)?;
        assert!(validate_change(&old, &too_much).is_err());
        Ok(())
    }
}

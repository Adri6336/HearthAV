// SPDX-License-Identifier: GPL-2.0-only
//! Offline publisher-side conversion. No network, command execution, private
//! key or signing capability. Host-only lists may never broaden a port IOC
//! or a malformed row to a whole network.
use super::{tier, Result};
use hearth_policy::{encode_feed, sanitize_feed, Cidr, MAX_FEED_BYTES};
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr},
};

fn range(line: &str) -> Result<Cidr> {
    let row = line.split_whitespace().collect::<Vec<_>>();
    let [first, last, count, rest @ ..] = row.as_slice() else {
        return Err("expected DShield address range".into());
    };
    let start = u32::from(first.parse::<Ipv4Addr>()?);
    let end = u32::from(last.parse::<Ipv4Addr>()?);
    let length = end
        .checked_sub(start)
        .and_then(|n| n.checked_add(1))
        .ok_or("invalid range")?;
    if length != count.parse::<u32>()?
        || !length.is_power_of_two()
        || start % length != 0
        || rest.len() > 4
        || rest.iter().any(|field| field.parse::<u64>().is_err())
    {
        return Err("invalid address count, alignment or statistics".into());
    }
    Ok(format!("{first}/{}", 32 - length.trailing_zeros()).parse()?)
}

fn indicator(source: &str, line: &str) -> Result<Cidr> {
    match source {
        "feodo" | "sslbl" | "blocklist.de" | "cins" => {
            let ip = line.parse::<IpAddr>()?;
            if ip.to_canonical() != ip {
                return Err("mapped address".into());
            }
            Ok(Cidr::host(ip))
        }
        "spamhaus" => {
            let (network, reference) = line
                .split_once(';')
                .ok_or("expected DROP network and SBL number")?;
            let number = reference
                .trim()
                .strip_prefix("SBL")
                .ok_or("invalid SBL reference")?;
            if !network.contains('/')
                || number.is_empty()
                || !number.bytes().all(|x| x.is_ascii_digit())
            {
                return Err("invalid DROP row".into());
            }
            Ok(network.trim().parse()?)
        }
        "dshield" => range(line),
        // Network-only exports, never evaluate Snort, STIX or other rules.
        "custom" | "firehol" | "et-open" | "taxii" | "crowdsec" => Ok(line.parse()?),
        _ => Err("unsupported format".into()),
    }
}

/// Return the exact bytes to review and sign offline. A recipient applies its
/// own route exclusions, previous-snapshot check and confirmation deadline.
pub fn prepare(source: &str, consent: &str, expires: u64, now: u64, text: &str) -> Result<Vec<u8>> {
    tier(source, consent)?;
    if text.len() > MAX_FEED_BYTES || !text.is_ascii() || expires <= now || expires - now > 86400 {
        return Err("invalid export size, encoding or expiry".into());
    }
    let mut list = String::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with('#')
            || (source == "spamhaus" && line.starts_with(';'))
        {
            continue;
        }
        if line.len() > 512 {
            return Err("oversized indicator".into());
        }
        let prefix = indicator(source, line)?;
        if prefix.addr() != prefix.addr().to_canonical() {
            return Err("mapped address".into());
        }
        writeln!(&mut list, "{prefix}")?;
        if list.len() > MAX_FEED_BYTES {
            return Err("oversized export".into());
        }
    }
    let prefixes = sanitize_feed(&list, &[], &[])?;
    let mut body = format!("hearth-feed-v1 {source}\n").into_bytes();
    body.extend(expires.to_be_bytes());
    body.extend(encode_feed(&prefixes));
    if body.len() + 64 > MAX_FEED_BYTES {
        return Err("oversized feed".into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mirror;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn exports_roundtrip_through_recipient() -> Result<()> {
        let signing = SigningKey::from_bytes(&[28; 32]);
        let key = signing
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>();
        for (source, consent, raw, expected) in [
            (
                "feodo",
                "mirror",
                "# host\n203.0.113.7\n192.168.1.1",
                "203.0.113.7/32",
            ),
            ("blocklist.de", "mirror", "2001:db8::5", "2001:db8::5/128"),
            (
                "spamhaus",
                "license-accepted",
                "; DROP\n203.0.113.0/24 ; SBL123",
                "203.0.113.0/24",
            ),
            (
                "dshield",
                "license-accepted",
                "203.0.113.0\t203.0.113.255\t256\t99",
                "203.0.113.0/24",
            ),
            (
                "custom",
                "license-accepted",
                "2001:db8::/64",
                "2001:db8::/64",
            ),
        ] {
            let body = prepare(source, consent, 300, 200, raw)?;
            let mut signed = signing.sign(&body).to_bytes().to_vec();
            signed.extend(body);
            let config = format!("{source} {consent} https://mirror.invalid/list {key}");
            let mirror = Mirror::parse(&config)?;
            assert_eq!(
                mirror.verify(&signed, 250)?,
                vec![expected.parse::<Cidr>()?]
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_partial_or_broadened_exports() {
        for (src, consent, raw) in [
            ("sslbl", "mirror", "203.0.113.7,443"),
            ("feodo", "mirror", "203.0.113.0/24"),
            ("feodo", "mirror", "203.0.113.7\ninvalid"),
            ("custom", "mirror", "203.0.113.7"),
            ("custom", "license-accepted", "0.0.0.0/0"),
            (
                "dshield",
                "license-accepted",
                "203.0.113.0 203.0.113.255 16",
            ),
            ("dshield", "license-accepted", "203.0.113.1 203.0.113.4 4"),
            ("spamhaus", "license-accepted", "203.0.113.0/24 ; active"),
            ("firehol", "license-accepted", "127.0.0.1"),
            ("taxii", "license-accepted", "::ffff:203.0.113.7"),
        ] {
            assert!(prepare(src, consent, 201, 200, raw).is_err())
        }
        assert!(prepare("feodo", "mirror", 86401, 0, "203.0.113.9").is_err());
    }
}

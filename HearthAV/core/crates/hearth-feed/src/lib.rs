// SPDX-License-Identifier: GPL-2.0-only
//! The signature covers the canonical binary list, its source and expiry.
//! An unprivileged downloader cannot change the recipient's confidence tier.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use hearth_policy::{decode_feed, Cidr, MAX_FEED_BYTES};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
mod prepare;
pub use prepare::prepare;
fn tier(source: &str, consent: &str) -> Result<&'static str> {
    let kind = match (source, consent) {
        ("feodo" | "sslbl", "mirror") => "c2",
        ("blocklist.de" | "et-open", "mirror") => "inbound",
        (
            "dshield" | "cins" | "firehol" | "spamhaus" | "crowdsec" | "taxii" | "custom",
            "license-accepted",
        ) => "inbound",
        _ => return Err("invalid source or missing license acknowledgement".into()),
    };
    Ok(kind)
}
pub struct Mirror<'a> {
    source: &'a str,
    pub url: &'a str,
    key: VerifyingKey,
    pub kind: &'static str,
}
impl<'a> Mirror<'a> {
    pub fn parse(config: &'a str) -> Result<Self> {
        let fields = config.split_whitespace().collect::<Vec<_>>();
        let [source, consent, url, key] = fields.as_slice() else {
            return Err("expected source consent url key".into());
        };
        let kind = tier(source, consent)?;
        if !url.starts_with("https://")
            || url.contains(['@', '#', '?'])
            || key.len() != 64
            || !key.is_ascii()
        {
            return Err("bad mirror configuration".into());
        }
        let mut bytes = [0; 32];
        for (i, x) in bytes.iter_mut().enumerate() {
            *x = u8::from_str_radix(&key[2 * i..2 * i + 2], 16)?
        }
        Ok(Self {
            source,
            url,
            key: VerifyingKey::from_bytes(&bytes)?,
            kind,
        })
    }
    pub fn verify(&self, data: &[u8], now: u64) -> Result<Vec<Cidr>> {
        Ok(self.snapshot(data, now)?.0)
    }
    pub fn snapshot(&self, data: &[u8], now: u64) -> Result<(Vec<Cidr>, u64)> {
        if !(82..=MAX_FEED_BYTES).contains(&data.len()) {
            return Err("invalid feed length".into());
        }
        let (sig, signed) = data.split_at(64);
        self.key
            .verify_strict(signed, &Signature::from_slice(sig)?)?;
        let payload = signed
            .strip_prefix(format!("hearth-feed-v1 {}\n", self.source).as_bytes())
            .ok_or("wrong feed source")?;
        let (stamp, body) = payload
            .split_first_chunk::<8>()
            .ok_or("invalid feed header")?;
        let expires = u64::from_be_bytes(*stamp);
        if expires <= now || expires - now > 86400 {
            return Err("invalid feed lifetime".into());
        }
        let ranges = decode_feed(body)?;
        if matches!(self.source, "feodo" | "sslbl" | "blocklist.de" | "cins")
            && ranges.iter().any(|c| *c != Cidr::host(c.addr()))
        {
            return Err("host-only feed contains a prefix".into());
        }
        Ok((ranges, expires))
    }
}
#[test]
fn signature_domain_and_lifetime() {
    use ed25519_dalek::{Signer, SigningKey};
    let signing = SigningKey::from_bytes(&[7; 32]);
    let hex = signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let config = format!("feodo mirror https://example.invalid/list {hex}");
    let mirror = Mirror::parse(&config).unwrap();
    let mut text = b"hearth-feed-v1 feodo\n".to_vec();
    text.extend(100u64.to_be_bytes());
    text.extend(hearth_policy::encode_feed(&["93.184.216.34"
        .parse()
        .unwrap()]));
    let mut data = signing.sign(&text).to_bytes().to_vec();
    data.extend(text);
    assert!(matches!(mirror.snapshot(&data, 99), Ok((_, 100))));
    assert!(mirror.verify(&data, 100).is_err());
    assert!(Mirror::parse(&config.replace("feodo", "sslbl"))
        .unwrap()
        .verify(&data, 99)
        .is_err());
    let mut broad = b"hearth-feed-v1 feodo\n".to_vec();
    broad.extend(100u64.to_be_bytes());
    broad.extend(hearth_policy::encode_feed(&["203.0.113.0/24"
        .parse()
        .unwrap()]));
    let mut signed = signing.sign(&broad).to_bytes().to_vec();
    signed.extend(broad);
    assert!(mirror.verify(&signed, 99).is_err());
    data[70] ^= 1;
    assert!(mirror.verify(&data, 99).is_err());
    assert_eq!(
        Mirror::parse(&config.replace("feodo", "blocklist.de"))
            .unwrap()
            .kind,
        "inbound"
    );
    assert!(Mirror::parse(&config.replace("feodo", "taxii")).is_err());
}

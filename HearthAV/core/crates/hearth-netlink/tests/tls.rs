// SPDX-License-Identifier: GPL-2.0-only
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use hearth_netlink::tls::ClientHelloTap;

fn vector(value: &[u8]) -> Vec<u8> {
    let mut out = (value.len() as u16).to_be_bytes().to_vec();
    out.extend(value);
    out
}
fn extension(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend(vector(data));
    out
}
fn sni(host: &[u8]) -> Vec<u8> {
    let mut value = vec![0];
    value.extend(vector(host));
    extension(0, &vector(&value))
}
fn handshake(ext: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3]; // legacy TLS 1.2
    body.extend([0; 32]);
    body.push(0);
    body.extend(vector(&[0xda, 0xda, 0x13, 2, 0x13, 1]));
    body.extend([1, 0]);
    body.extend(vector(ext));
    let mut hs = vec![1, 0];
    hs.extend(vector(&body));
    hs
}
fn record(data: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 3, 1];
    out.extend(vector(data));
    out
}
fn large_hello(padding: usize) -> Vec<u8> {
    let mut ext = extension(0x7a7a, &[]);
    ext.extend(extension(0xfe0d, &[0; 40]));
    ext.extend(extension(43, &[6, 0xfa, 0xfa, 3, 3, 3, 4]));
    ext.extend(extension(13, &vector(&[8, 4, 0xea, 0xea, 4, 3])));
    ext.extend(extension(16, &vector(b"\x02h2\x08http/1.1")));
    // Simulate the size of an opaque post-quantum key share. No cryptographic material.
    let mut share = vec![0x11, 0xec];
    share.extend(vector(&vec![0; padding]));
    ext.extend(extension(51, &vector(&share)));
    ext.extend(sni(b"OUTER.Example"));
    handshake(&ext)
}

// Known SHA-256 prefixes generated independently with Python hashlib.
// Check both exact inputs to the supplied digest and the resulting fingerprint.
fn digest(input: &[u8]) -> [u8; 32] {
    let mut result = [0; 32];
    let prefix = match input {
        b"1301,1302" => &[0x62, 0xed, 0x6f, 0x6c, 0xa7, 0xad],
        b"000d,002b,0033,fe0d_0804,0403" => &[0x88, 0x32, 0xdc, 0x80, 0xdd, 0xeb],
        _ => panic!("unexpected fingerprint input"),
    };
    for (dst, src) in result.iter_mut().zip(prefix) {
        *dst = *src;
    }
    result
}

#[test]
fn split_records_and_single_byte_stream_fragments() -> Result<(), &'static str> {
    let hs = large_hello(1900);
    let (first, rest) = hs.split_at_checked(2).ok_or("short header")?;
    let (second, third) = rest.split_at_checked(1497).ok_or("short body")?;
    let wire = [record(first), record(second), record(third)].concat();
    let mut tap = ClientHelloTap::default();
    let (last, first) = wire.split_last().ok_or("missing final byte")?;
    for byte in first {
        assert!(tap.push(std::slice::from_ref(byte)).is_none());
        assert!(!tap.done());
    }
    let info = tap
        .push(std::slice::from_ref(last))
        .ok_or("missing final hello")?;
    assert_eq!(info.sni.as_deref(), Some("outer.example"));
    assert!(info.ech);
    assert_eq!(info.ja4(digest), "t13d0206h2_62ed6f6ca7ad_8832dc80ddeb");
    assert!(tap.done());
    assert!(tap.push(&wire).is_none());
    Ok(())
}

#[test]
fn any_tcp_split_or_truncation() -> Result<(), &'static str> {
    let wire = record(&large_hello(1600));
    for end in 0..wire.len() {
        let mut tap = ClientHelloTap::default();
        let (first, last) = wire.split_at_checked(end).ok_or("bad split")?;
        assert!(tap.push(first).is_none());
        assert!(!tap.done());
        let info = tap.push(last).ok_or("missing hello")?;
        assert!(info.ech);
        assert_eq!(info.ja4(digest), "t13d0206h2_62ed6f6ca7ad_8832dc80ddeb");
    }
    Ok(())
}

#[test]
fn total_wire_budget_includes_headers() -> Result<(), &'static str> {
    let room = 4096 - record(&large_hello(0)).len();
    let exact = large_hello(room);
    let mut wire = record(&exact);
    assert_eq!(wire.len(), 4096);
    wire.extend([0xff; 8192]); // The next record is never examined.
    assert!(ClientHelloTap::default().push(&wire).is_some());
    let mut tap = ClientHelloTap::default();
    assert!(tap.push(&record(&large_hello(room + 1))).is_none());
    assert!(tap.done());
    let mut tap = ClientHelloTap::default();
    let (first, last) = exact.split_at_checked(100).ok_or("short record")?;
    let fragmented = [record(first), record(last)].concat();
    assert!(tap.push(&fragmented).is_none());
    assert!(tap.done());
    Ok(())
}

#[test]
fn malformed_framing_and_unusable_names_produce_no_observation() {
    let invalid = vec![
        vec![23, 3, 3, 0, 1, 0],
        vec![22, 3, 3, 0, 0],
        vec![22, 3, 3, 255, 255],
        record(&[1, 1, 0, 0]),
        record(&[2, 0, 0, 1, 1]),
        record(&handshake(&extension(43, &[1, 3]))),
        record(&handshake(&extension(13, &[0, 2, 8]))),
        record(&handshake(&extension(16, &[0, 1, 255]))),
        record(&handshake(
            &[sni(b"first.example"), sni(b"second.example")].concat(),
        )),
    ];
    for wire in invalid {
        let mut tap = ClientHelloTap::default();
        assert!(tap.push(&wire).is_none());
        assert!(tap.done());
    }
    for host in [
        "localhost\n",
        "a..b",
        ".host",
        "host.",
        "127.0.0.1",
        "::1",
        "xn--bad-",
        "non ASCII ü",
        "\0key",
        "a@b",
        "host/path",
    ] {
        assert!(ClientHelloTap::default()
            .push(&record(&handshake(&sni(host.as_bytes()))))
            .is_none());
    }
}

#[test]
fn no_sni_binary_alpn_and_missing_extensions() -> Result<(), &'static str> {
    let info = ClientHelloTap::default()
        .push(&record(&handshake(&[])))
        .ok_or("missing hello")?;
    assert_eq!(info.sni, None);
    assert!(!info.ech);
    assert_eq!(info.ja4(digest), "t12i020000_62ed6f6ca7ad_000000000000");
    let ext = extension(16, &vector(&[2, 0xab, 0xcd]));
    let info = ClientHelloTap::default()
        .push(&record(&handshake(&ext)))
        .ok_or("missing hello")?;
    assert_eq!(info.ja4(digest), "t12i0201ad_62ed6f6ca7ad_000000000000");
    Ok(())
}

#[test]
fn mutated_lengths_are_bounded() -> Result<(), &'static str> {
    let sample = record(&large_hello(32));
    for offset in 0..sample.len() {
        let mut wire = sample.clone();
        for byte in [0u8, 1, 127, 128, 255] {
            *wire.get_mut(offset).ok_or("bad offset")? = byte;
            let mut tap = ClientHelloTap::default();
            let _ = tap.push(&wire);
            let _ = tap.push(&[0; 4096]);
            assert!(tap.done());
        }
    }
    Ok(())
}

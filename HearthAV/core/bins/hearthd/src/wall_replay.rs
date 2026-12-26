// SPDX-License-Identifier: GPL-2.0-only
//! Replay never opens the live plane, reads packages or applies responses.
//! "v2" accepts the original fixed-length stream. For a mix of observations
//! each record starts with a tag (0 event, 1 sample, 2 xdp) and little-endian
//! u16 byte length. Validate every length before reading more input.
use super::{json, Read, Result, Write};
use hearth_abi::{
    Event, Kind, WallSample, XdpSample, V2_SIZE, WALL_CAPTURE, WALL_HEADER, XDP_OPEN_PORT,
    XDP_RECORD,
};

pub(super) fn run(mut src: impl Read, mut dst: impl Write, format: &str) -> Result<()> {
    let framed = match format {
        "v2" => false,
        "stream" => true,
        _ => return Err("expected v2 or stream".into()),
    };
    let mut engine = hearth_wall::Engine::default();
    let mut inbound = hearth_wall::inbound::InboundSentinel::new(
        hearth_wall::inbound::InboundMode::Shadow,
        hearth_wall::inbound::PowerProfile::Battery,
        hearth_wall::inbound::SipKey::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908),
    );
    let mut buffer = [0_u8; WALL_HEADER + WALL_CAPTURE];
    loop {
        let mut lead = [0];
        if src.read(&mut lead)? == 0 {
            return Ok(());
        }
        let (kind, record) = if framed {
            let [tag] = lead;
            let mut size = [0; 2];
            src.read_exact(&mut size)?;
            let len = usize::from(u16::from_le_bytes(size));
            if !matches!((tag, len), (0, V2_SIZE) | (1, WALL_HEADER..) | (2, XDP_RECORD)) {
                return Err("invalid replay record".into());
            }
            let bytes = buffer.get_mut(..len).ok_or("oversize replay record")?;
            src.read_exact(bytes)?;
            (tag, bytes)
        } else {
            let bytes = buffer.get_mut(..V2_SIZE).ok_or("bad event size")?;
            let (first, rest) = bytes.split_first_mut().ok_or("missing event")?;
            [*first] = lead;
            src.read_exact(rest)?;
            (0, bytes)
        };
        match kind {
            0 => {
                let event = Event::parse(record)?;
                if event.kind != Kind::Heartbeat {
                    engine.event(&event);
                }
            }
            1 => {
                let sample = WallSample::decode(record)?;
                engine.sample(&sample);
                if let Some(d) = hearth_wall::inbound::inspect_wall_sample(&mut inbound, &sample) {
                    writeln!(
                        dst,
                        "{}",
                        json!({
                            "uid":d.uid, "pid":d.pid, "ts":d.ts, "rule":d.rule, "score":d.score,
                            "factors":d.factors, "proposed":d.proposed as u8, "level":d.level as u8
                        })
                    )?;
                }
            }
            _ => {
                let ev = XdpSample::decode(record)?;
                if (ev.xdp_flags & XDP_OPEN_PORT) != 0 {
                    inbound.register_open_port(ev.protocol, ev.dst_port);
                }
                let v = hearth_wall::inbound::inspect_xdp_sample(&mut inbound, &ev);
                if v.level >= hearth_wall::Level::Observe && !v.rule.is_empty() {
                    writeln!(
                        dst,
                        "{}",
                        json!({
                            "uid":0, "pid":0, "ts":ev.ts, "rule":v.rule, "score":v.score,
                            "factors":[v.rule], "level":v.level as u8, "xdp":true
                        })
                    )?;
                }
            }
        }
        while let Some(d) = engine.pop() {
            writeln!(
                dst,
                "{}",
                json!({
                    "uid":d.uid, "pid":d.pid, "ts":d.ts, "rule":d.rule, "score":d.score,
                    "factors":d.factors, "proposed":d.proposed as u8, "level":d.level as u8
                })
            )?;
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn event() -> [u8; V2_SIZE] {
        let mut bytes = [0; V2_SIZE];
        bytes[0] = 2;
        bytes[8] = 1;
        bytes[48] = 28;
        bytes[60] = Kind::Connect as u8;
        bytes[64] = hearth_abi::Class::Tcp as u8;
        bytes[68..72].copy_from_slice(&1000_u32.to_le_bytes());
        bytes[72..78].copy_from_slice(b"secret");
        bytes[104..108].copy_from_slice(&[169, 254, 169, 254]);
        bytes[120] = 80;
        bytes[122] = 2;
        bytes[123] = 6;
        bytes
    }

    #[test]
    fn replay_matches_both_framings_without_disclosing_peer_or_name() -> Result<()> {
        let mut a = Vec::new();
        let mut b = Vec::new();
        run(&event()[..], &mut a, "v2")?;
        let bytes = [&[0, 128, 0][..], &event()].concat();
        run(&bytes[..], &mut b, "stream")?;
        assert_eq!(a, b);
        let text = String::from_utf8(a)?;
        assert!(!text.contains("169.254") && !text.contains("secret"));
        let report = serde_json::from_str::<serde_json::Value>(&text)?;
        assert_eq!(report["rule"], "wall.cloud_metadata");
        assert_eq!(report["level"], 1);
        Ok(())
    }

    #[test]
    fn bounded_framing_and_privileged_exclusion() {
        let mut privileged = event();
        privileged[68..72].fill(0);
        assert!(run(&privileged[..], Vec::new(), "v2").is_err());
        for bytes in [
            &[0][..],
            &[1, 0],
            &[1, 255, 255],
            &[0, 4, 0],
            &[2, 128, 0],
            &event()[..127],
        ] {
            assert!(run(bytes, Vec::new(), "stream").is_err());
            assert!(run(bytes, Vec::new(), "v2").is_err());
        }
    }

    #[test]
    fn packet_replay_bounds_and_redacts_payload() -> Result<()> {
        let mut bytes = [0; WALL_HEADER];
        for i in [0, 8, 16, 24, 60] {
            bytes[i] = 23;
        }
        bytes[56..60].copy_from_slice(&1000_u32.to_le_bytes());
        bytes[72..76].copy_from_slice(&[169, 254, 169, 254]);
        bytes[88..92].copy_from_slice(&[10, 0, 0, 4]);
        bytes[104] = 80;
        bytes[106] = 99;
        bytes[108] = 6;
        bytes[111] = 2;
        bytes[116] = 6;
        bytes[120] = 6;
        bytes[122] = 1;
        let stream = [&[1, 134, 0][..], &bytes, b"secret"].concat();
        let mut output = Vec::new();
        run(&stream[..], &mut output, "stream")?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("wall.cloud_metadata") && !text.contains("secret"));
        Ok(())
    }

    #[test]
    fn xdp_sample_replay_triggers_hearthwall_v2_slow_scan_and_cve_without_disclosing_payload(
    ) -> Result<()> {
        let mut stream = Vec::new();
        // 1. Closed-port slow APT scan across 4 distinct ports spaced 10 minutes apart
        for (idx, port) in [22u16, 445, 2375, 3389].iter().enumerate() {
            let mut raw = [0u8; XDP_RECORD];
            let ts = (1_000 + (idx as u64) * 600) * hearth_abi::SECOND;
            raw[0..8].copy_from_slice(&ts.to_le_bytes());
            raw[8..12].copy_from_slice(&[198, 51, 100, 88]);
            raw[24..28].copy_from_slice(&[10, 200, 0, 10]);
            raw[40..44].copy_from_slice(&2u32.to_le_bytes());
            raw[56..58].copy_from_slice(&(51_000 + idx as u16).to_le_bytes());
            raw[58..60].copy_from_slice(&port.to_le_bytes());
            raw[60..62].copy_from_slice(&60u16.to_le_bytes());
            raw[66..68].copy_from_slice(&1u16.to_le_bytes());
            raw[68] = 6;
            raw[69] = 2;
            raw[70] = 0x02; // SYN
            stream.push(2);
            stream.extend_from_slice(&(XDP_RECORD as u16).to_le_bytes());
            stream.extend_from_slice(&raw);
        }
        // 2. Open-port CVE probe tagged XDP_OPEN_PORT with secret canary in payload
        let payload = b"GET /.env?k=SECRET_REPLAY_CANARY HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut cve = [0u8; XDP_RECORD];
        cve[0..8].copy_from_slice(&(5_000 * hearth_abi::SECOND).to_le_bytes());
        cve[8..12].copy_from_slice(&[192, 0, 2, 91]);
        cve[24..28].copy_from_slice(&[10, 200, 0, 10]);
        cve[40..44].copy_from_slice(&2u32.to_le_bytes());
        cve[52..56].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        cve[56..58].copy_from_slice(&55_555u16.to_le_bytes());
        cve[58..60].copy_from_slice(&443u16.to_le_bytes());
        cve[60..62].copy_from_slice(&110u16.to_le_bytes());
        cve[62..64].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        cve[64..66].copy_from_slice(&XDP_OPEN_PORT.to_le_bytes());
        cve[66..68].copy_from_slice(&1u16.to_le_bytes());
        cve[68] = 6;
        cve[69] = 2;
        cve[70] = 0x18; // PSH|ACK
        cve[72..72 + payload.len()].copy_from_slice(payload);
        stream.push(2);
        stream.extend_from_slice(&(XDP_RECORD as u16).to_le_bytes());
        stream.extend_from_slice(&cve);

        let mut output = Vec::new();
        run(&stream[..], &mut output, "stream")?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("wall.slow_apt_recon"));
        assert!(text.contains("wall.service_cve_probe"));
        assert!(!text.contains("SECRET_REPLAY_CANARY"));
        assert!(!text.contains("192.0.2.91"));
        assert!(!text.contains("198.51.100.88"));
        Ok(())
    }
}

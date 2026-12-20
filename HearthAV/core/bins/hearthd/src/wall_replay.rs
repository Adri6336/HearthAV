// SPDX-License-Identifier: GPL-2.0-only
//! Replay never opens the live plane, reads packages or applies responses.
//! "v2" accepts the original fixed-length stream. For a mix of observations
//! each record starts with a tag (0 event, 1 sample) and little-endian u16
//! byte length. Validate every length before reading more input.
use super::{json, Read, Result, Write};
use hearth_abi::{Event, Kind, WallSample, V2_SIZE, WALL_CAPTURE, WALL_HEADER};

pub(super) fn run(mut src: impl Read, mut dst: impl Write, format: &str) -> Result<()> {
    let framed = match format {
        "v2" => false,
        "stream" => true,
        _ => return Err("expected v2 or stream".into()),
    };
    let mut engine = hearth_wall::Engine::default();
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
            if !matches!((tag, len), (0, V2_SIZE) | (1, WALL_HEADER..)) {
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
            _ => engine.sample(&WallSample::decode(record)?),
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
}

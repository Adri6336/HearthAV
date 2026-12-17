// SPDX-License-Identifier: GPL-2.0-only
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use hearth_fusion::{Card, Pipeline};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn record(c: &Card) -> Value {
    let mut value = json!({"uid":c.uid,"pid":c.pid,"start":c.start,"ts":c.ts,"zone":c.zone_id,"cgroup":c.cgroup,
        "lineage":c.lineage,"rule":c.rule,"major":c.major,"score":c.score,"p":c.p,"factors":c.factors});
    if let (Some(id), Some(map)) = (&c.external_id, value.as_object_mut()) {
        map.insert("external".into(), json!(id));
        map.insert("grouped".into(), json!(c.grouped));
    }
    value
}
fn replay(mut src: impl Read, mut dst: impl Write, size: usize) -> Result<()> {
    let mut pipeline = Pipeline::default();
    let mut frame = vec![0; size];
    while let Some((first, rest)) = frame.split_first_mut() {
        if src.read(std::slice::from_mut(first))? == 0 {
            break;
        }
        src.read_exact(rest)?;
        for card in pipeline.feed(&frame)? {
            writeln!(dst, "{}", record(&card))?;
        }
    }
    Ok(())
}
#[cfg(feature = "live")]
mod service;
fn main() -> Result<()> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd, abi] if cmd == "replay" && matches!(abi.as_str(), "v1" | "v2") => replay(
            io::stdin().lock(),
            io::stdout().lock(),
            if abi == "v1" { 88 } else { 128 },
        ),
        #[cfg(feature = "live")]
        [cmd] if cmd == "serve" => service::run(),
        _ => Err("use hearthd replay v1|v2 < frames, or start the packaged service".into()),
    }
}
#[test]
fn rejects_short_replays() {
    for size in [88, 128] {
        assert!(replay(&[0u8; 57][..], Vec::new(), size).is_err());
    }
}

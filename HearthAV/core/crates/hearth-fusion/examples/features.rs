// SPDX-License-Identifier: GPL-2.0-only
//! Opt-in, local transformation of an existing one-account stream. No tracing,
//! filenames, absolute timestamps, process IDs, stable hashes or endpoints.
#![forbid(unsafe_code)]
use hearth_abi::Event;
use hearth_fusion::{Context, Pipeline};
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut src = io::stdin().lock();
    let mut dst = io::BufWriter::new(io::stdout().lock());
    let size = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [flag, version] if flag == "--consent" && version == "v1" => 88,
        [flag, version] if flag == "--consent" && version == "v2" => 128,
        _ => {
            return Err("expected --consent v1|v2 and a single-account local trace on stdin".into())
        }
    };
    let mut p = Pipeline::default();
    let mut bytes = vec![0; size];
    let mut uid = None;
    writeln!(
        dst,
        "role,parent,verb,target,net,hour,idle,zone,logdt,lag1,lag2"
    )?;
    while src.read(&mut bytes[..1])? == 1 {
        src.read_exact(&mut bytes[1..])?;
        let event = Event::decode(&bytes)?;
        if *uid.get_or_insert(event.uid) != event.uid {
            return Err("mixed accounts".into());
        }
        let mut snapshot = None;
        p.feed_observed(&bytes, Context::default(), |features| {
            snapshot = Some(*features)
        })?;
        if let Some(f) = snapshot {
            writeln!(
                dst,
                "{},{},{},{},{},{},{},{},{},{},{}",
                f.actor_role,
                f.parent_role,
                f.action_verb,
                f.target_class,
                f.net_class,
                f.hour_bucket,
                f.idle_regime,
                u8::from(f.is_agent_zone),
                if f.previous[0] == 0 {
                    0
                } else {
                    f.log_dt_bucket
                },
                f.previous[0],
                f.previous[1]
            )?;
        }
    }
    dst.flush()?;
    Ok(())
}

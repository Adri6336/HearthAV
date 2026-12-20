// SPDX-License-Identifier: GPL-2.0-only
//! Full-byte cache for the pre-exec path. The scan generation is the
//! lifetime of this confined worker. A write, inode replacement or owner
//! change forces a miss, even on filesystems with coarse timestamps.
#![forbid(unsafe_code)]
use hearth_ipc::gate::Evidence;
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, fs::Metadata, io, os::unix::fs::MetadataExt};

const CAPACITY: usize = 1024;

#[derive(PartialEq, Eq)]
struct Key {
    uid: u32,
    dev: u64,
    ino: u64,
    ctime: (i64, i64),
    digest: [u8; 32],
}

#[derive(Default)]
pub(super) struct Cache(VecDeque<Key>);

impl Cache {
    pub(super) fn evaluate(
        &mut self,
        metadata: &Metadata,
        data: &[u8],
        scanner: &mut yara_x::Scanner,
        probe: &hearth_probe::ProbeEngine,
    ) -> io::Result<Evidence> {
        let key = Key {
            uid: metadata.uid(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            digest: Sha256::digest(data).into(),
        };
        if self.0.contains(&key) {
            return Ok(Evidence::Cached);
        }
        let finding = grade(data, key.digest, scanner, probe)?;
        if finding != Evidence::Clear {
            return Ok(finding);
        }
        if self.0.len() >= CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back(key);
        Ok(Evidence::Clear)
    }
}

fn grade(
    data: &[u8],
    digest: [u8; 32],
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<Evidence> {
    let result = scanner.scan(data).map_err(io::Error::other)?;
    let mut yara = false;
    for hit in result.matching_rules() {
        if hit.identifier() == "test_signature" {
            return Ok(Evidence::TestSignature);
        }
        yara = true;
    }
    // A heuristic YARA match alone is not sufficient to stop execution.
    // Keep the existing 3-state scan API separate from this stricter path.
    let verdict = probe.scan_bytes("", data);
    if verdict.incomplete {
        return Ok(Evidence::Incomplete);
    }
    if verdict.score >= 8.0 && !verdict.top_signal.is_empty() {
        return Ok(Evidence::High {
            rule: Sha256::digest(verdict.top_signal.as_bytes()).into(),
            content: digest,
            dual: yara && verdict.score >= 8.5,
        });
    }
    if yara || verdict.tier >= 2 {
        return Ok(Evidence::Review);
    }
    if verdict.detected {
        return Ok(Evidence::Low);
    }
    Ok(Evidence::Clear)
}

/// Exercise both decision paths after confinement. Do not advertise a
/// scanner whose built-in test control no longer produces a signature.
pub(super) fn self_test(
    scanner: &mut yara_x::Scanner,
    probe: &hearth_probe::ProbeEngine,
) -> io::Result<()> {
    for (data, expected) in [
        (&b"#!/bin/sh\nexit 0\n"[..], Evidence::Clear),
        (
            &b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"[..],
            Evidence::TestSignature,
        ),
    ] {
        if grade(data, Sha256::digest(data).into(), scanner, probe)? != expected {
            return Err(io::Error::other("gate startup control failed"));
        }
    }
    Ok(())
}

// SPDX-License-Identifier: GPL-2.0-only
//! Disposable offline guest fixture only. Never install this public test key
//! or its known seed on a real system. Accepts no paths, credentials or data.
use hearth_abi::{Class, Kind, SECOND, V2_SIZE};
use hearth_fusion::{
    checkpoint::{public_key, Store},
    Pipeline,
};
use std::{fs, os::unix::fs::PermissionsExt};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    let seed = [22; 32];
    let trust = format!("{} 1", public_key(&seed)?);
    let store = Store::open(temp.path(), &seed, &trust)?;
    let mut pipeline = Pipeline::default();
    for (at, kind) in [(1, Kind::Fork), (2, Kind::Exit), (86401, Kind::Fork)] {
        let mut frame = [0; V2_SIZE];
        frame[..8].copy_from_slice(&(at * SECOND).to_le_bytes());
        frame[8] = 1;
        frame[48] = 12;
        frame[60] = kind as u8;
        frame[64] = Class::Other as u8;
        frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
        frame[72..79].copy_from_slice(b"fixture");
        pipeline.feed(&frame)?;
    }
    store.save(&pipeline, 1000, 86403)?;
    let signed = fs::read(temp.path().join("learning-1000.signed"))?;
    println!("{trust}");
    println!("{}", hex::encode(signed));
    Ok(())
}

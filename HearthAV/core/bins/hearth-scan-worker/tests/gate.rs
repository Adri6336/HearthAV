// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the installed entry point over a real private descriptor channel.
use hearth_ipc::{self as ipc, gate::Evidence};
use std::{
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::FileExt,
    },
    process::{Command, Stdio},
};

#[test]
fn confined_worker_responds_to_exact_file_versions() -> Result<(), Box<dyn std::error::Error>> {
    let (client, server) = ipc::gate::channel()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_hearth-scan-worker"))
        .arg("--gate")
        .stdin(Stdio::from(server))
        .env_clear()
        .env("RAYON_NUM_THREADS", "1")
        .spawn()?;
    let receive = || -> io::Result<Vec<u8>> {
        let mut poll = libc::pollfd {
            fd: client.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized pollfd.
        if unsafe { libc::poll(&mut poll, 1, 15000) } < 1 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(ipc::receive(&client, false)?.0)
    };
    assert_eq!(receive()?, ipc::gate::READY);
    let mut sequence = 0u64;
    let mut scan = |file: &OwnedFd, confirm: bool| -> io::Result<Evidence> {
        sequence += 1;
        let request = ipc::gate::Scan {
            seq: sequence,
            accepted: if confirm { sequence - 1 } else { 0 },
        };
        ipc::send(&client, &request.encode(), Some(file))?;
        Evidence::decode(sequence, &receive()?).ok_or_else(|| io::ErrorKind::InvalidData.into())
    };
    // SAFETY: an anonymous test file with a constant nul-terminated name.
    let raw = unsafe { libc::memfd_create(c"gate-test".as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful memfd_create transferred one new descriptor.
    let mut writable = unsafe { File::from_raw_fd(raw) };
    let reader = OwnedFd::from(File::open(format!("/proc/self/fd/{raw}"))?);
    let marker = b"#!/bin/sh\n# EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\nexit 0\n";
    writable.write_all(&vec![b' '; marker.len()])?;
    assert_eq!(scan(&reader, false)?, Evidence::Clear);
    // A discarded clean response (for example after a timeout) is
    // ineligible for caching. Only the confirmed second scan can hit.
    assert_eq!(scan(&reader, false)?, Evidence::Clear);
    assert_eq!(scan(&reader, true)?, Evidence::Cached);
    writable.write_all_at(marker, 0)?;
    assert_eq!(scan(&reader, false)?, Evidence::TestSignature);
    assert_eq!(scan(&reader, false)?, Evidence::TestSignature);
    let review = b"#!/bin/sh\n# /dev/tcp/\n";
    writable.set_len(review.len() as u64)?;
    writable.write_all_at(review, 0)?;
    assert_eq!(scan(&reader, false)?, Evidence::Review);
    let high = b"Host *\n    ProxyCommand /bin/sh -c \"/tmp/.ssh_helper && nc %h %p\"\n";
    writable.set_len(high.len() as u64)?;
    writable.write_all_at(high, 0)?;
    let finding = scan(&reader, false)?;
    assert!(matches!(finding, Evidence::High { dual: false, .. }));
    assert_eq!(scan(&reader, false)?, finding);
    // A lone library path and unrelated marker can occur in documentation.
    let note = b"# /dev/tcp/\n/usr/lib/x86_64-linux-gnu/libext_compat.so.1\n";
    writable.set_len(note.len() as u64)?;
    writable.write_all_at(note, 0)?;
    assert_eq!(scan(&reader, false)?, Evidence::Review);
    // Inert settings in a never-executed anonymous file.
    let dual = b"# /dev/tcp/\nBASH_ENV=/dev/null\nPYTHONSTARTUP=/dev/null\n";
    writable.set_len(dual.len() as u64)?;
    writable.write_all_at(dual, 0)?;
    assert!(matches!(
        scan(&reader, false)?,
        Evidence::High { dual: true, .. }
    ));
    writable.set_len(4)?;
    writable.write_all_at(b"\x7fELF", 0)?;
    assert_eq!(scan(&reader, false)?, Evidence::Incomplete);
    writable.set_len(16 * 1024 * 1024 + 1)?;
    assert_eq!(scan(&reader, false)?, Evidence::Incomplete);
    // An oversized (>16 MiB) file with a payload at the tail must still trigger a positive verdict.
    let tail_eicar = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!";
    writable.write_all_at(tail_eicar, 16 * 1024 * 1024 + 1 - tail_eicar.len() as u64)?;
    assert_eq!(scan(&reader, false)?, Evidence::TestSignature);
    writable.set_len(4)?;
    assert_eq!(scan(&OwnedFd::from(writable), false)?, Evidence::Incomplete);
    child.kill()?;
    child.wait()?;
    Ok(())
}

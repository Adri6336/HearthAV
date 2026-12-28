// SPDX-License-Identifier: GPL-2.0-only
//! Unified HearthAV defense daemon (`serve`), HearthGate watcher (`gate-watch`), confined DNS worker (`dns-worker`), and offline event replay CLI.
//!
//! Runs under `hearthd.service` (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`) or `hearth-gate.service`
//! (`CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`), enforcing `SO_PEERCRED`-authenticated Unix SEQPACKET IPC
//! and Landlock/seccomp confinement on capability-free helper workers.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use hearth_fusion::{Card, Pipeline};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
mod wall_replay;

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
/// Capability-free child. The only inherited channel is a private socket
/// on stdin. Landlock and seccomp precede the handshake and all parsing.
#[cfg(feature = "live")]
fn dns_worker() -> io::Result<()> {
    use hearth_ipc as ipc;
    let channel = io::stdin();
    // SAFETY: getuid has no preconditions.
    if ipc::peer(&channel)? != unsafe { libc::getuid() } {
        return Err(io::Error::other("unexpected resolver peer"));
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        all(target_arch = "powerpc64", target_endian = "little")
    )))]
    return Err(io::Error::other("no DNS sandbox for this architecture"));
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        all(target_arch = "powerpc64", target_endian = "little")
    ))]
    {
        ipc::confine(false)?;
        #[cfg(test)]
        {
            assert!(std::fs::read("/proc/self/status").is_err());
            assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
            // SAFETY: getppid takes no arguments. The worker filter denies it.
            assert_eq!(unsafe { libc::syscall(libc::SYS_getppid) }, -1);
        }
        ipc::send(&channel, b"dns-v1", None)?;
        loop {
            let (message, fd) = ipc::receive(&channel, true)?;
            let (nonce, query) = message
                .split_at_checked(16)
                .ok_or_else(|| io::Error::other("short resolver request"))?;
            let file =
                std::fs::File::from(fd.ok_or_else(|| io::Error::other("missing resolver socket"))?);
            let mut response = nonce.to_vec();
            // A bare nonce is an explicit refusal, never a positive answer.
            if let Ok(records) = hearth_dns::worker_query(query, file) {
                response.extend(records);
            }
            ipc::send(&channel, &response, None)?;
        }
    }
}

fn main() -> Result<()> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd, wall, format] if cmd == "replay" && wall == "wall" => {
            wall_replay::run(io::stdin().lock(), io::stdout().lock(), format)
        }
        [cmd, abi] if cmd == "replay" && matches!(abi.as_str(), "v1" | "v2") => replay(
            io::stdin().lock(),
            io::stdout().lock(),
            if abi == "v1" { 88 } else { 128 },
        ),
        #[cfg(feature = "live")]
        [cmd] if cmd == "serve" => service::run(),
        #[cfg(feature = "live")]
        [cmd] if cmd == "gate-watch" => service::run_gate(),
        #[cfg(feature = "live")]
        [cmd] if cmd == "dns-worker" => Ok(dns_worker()?),
        _ => Err("use hearthd replay v1|v2, hearthd replay wall v2|stream, or start the packaged service".into()),
    }
}
#[test]
fn rejects_short_replays() {
    for size in [88, 128] {
        assert!(replay(&[0u8; 57][..], Vec::new(), size).is_err());
    }
}

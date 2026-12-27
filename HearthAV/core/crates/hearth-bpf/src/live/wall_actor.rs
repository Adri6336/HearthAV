// SPDX-License-Identifier: GPL-2.0-only
//! A targeted, read-only kernel snapshot for escalation to a dedicated
//! job scope. No procfs tick rounding, command names or PID-only matches.
use super::{bad, Plane, WallMode, ELF};
use libbpf_rs::{ObjectBuilder, OpenObject};
use std::{
    cell::OnceCell,
    fs::File,
    io::{Error, Read, Result},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};

const ROW: usize = 24;

#[derive(Default)]
pub(super) struct ActorProbe(OnceCell<Option<OwnedFd>>);

fn task_object() -> Result<OpenObject> {
    // Use only the read-only verifier from the same CO-RE object. A kernel
    // missing its fields or helpers can still run the ordinary Wall plane.
    let mut open = ObjectBuilder::default()
        .open_memory(ELF)
        .map_err(Error::other)?;
    for mut map in open.maps_mut() {
        // libbpf binds the ELF's immutable constants to every program.
        // This iterator needs no policy, telemetry or identity maps.
        if !map.name().to_str().is_some_and(|n| n.contains(".rodata")) {
            map.set_autocreate(false).map_err(Error::other)?;
        }
    }
    for mut program in open.progs_mut() {
        let enable = program.name() == "hw_verify_task";
        program.set_autoload(enable);
    }
    Ok(open)
}

fn load() -> Result<OwnedFd> {
    let obj = task_object()?.load().map_err(Error::other)?;
    let probe = obj
        .progs()
        .find(|p| p.name() == "hw_verify_task" && p.autoload())
        .ok_or_else(|| bad("missing HearthWall task iterator"))?;
    probe.as_fd().try_clone_to_owned()
}

fn snapshot(prog: &OwnedFd, pid: u32) -> Result<[u8; ROW]> {
    // SAFETY: pidfd_open accepts a process ID and zero flags. A successful
    // call returns a new owned descriptor. Do not signal the process.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as i32, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: the successful call above returned this new descriptor.
    let process = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // The task TID selector is bounded to precisely the group leader.
    // Keep a pidfd open and reject exit or replacement during the read.
    let mut selector = libbpf_sys::bpf_iter_link_info::default();
    selector.task.tid = pid;
    let opts = libbpf_sys::bpf_link_create_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_link_create_opts>() as _,
        iter_info: &mut selector,
        iter_info_len: std::mem::size_of_val(&selector) as _,
        ..Default::default()
    };
    // SAFETY: initialized options and selector, both live across this call.
    let link = unsafe {
        libbpf_sys::bpf_link_create(prog.as_raw_fd(), 0, libbpf_sys::BPF_TRACE_ITER, &opts)
    };
    if link < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: successful link creation returned a new owned descriptor.
    let link = unsafe { OwnedFd::from_raw_fd(link) };
    // SAFETY: the iterator link is live and remains owned until read.
    let iter = unsafe { libbpf_sys::bpf_iter_create(link.as_raw_fd()) };
    if iter < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: the iterator call returned a new owned descriptor.
    let mut reader = unsafe { File::from_raw_fd(iter) };
    let mut row = [0; ROW];
    reader.read_exact(&mut row)?;
    if reader.read(&mut [0; 1])? != 0 {
        return Err(bad("ambiguous HearthWall task identity"));
    }
    let mut poll = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized pollfd backed by a live pidfd.
    if unsafe { libc::poll(&mut poll, 1, 0) } != 0 {
        return Err(bad("HearthWall actor exited"));
    }
    Ok(row)
}

fn expected(uid: u32, pid: u32, start: u64, cgroup: u64) -> Result<[u8; ROW]> {
    if !hearth_abi::is_user_uid(uid)
        || !(2..=i32::MAX as u32).contains(&pid)
        || start == 0
        || cgroup <= 1
    {
        return Err(bad("invalid HearthWall task identity"));
    }
    let mut row = [0; ROW];
    row[..8].copy_from_slice(&start.to_ne_bytes());
    row[8..16].copy_from_slice(&cgroup.to_ne_bytes());
    row[16..20].copy_from_slice(&uid.to_ne_bytes());
    row[20..24].copy_from_slice(&pid.to_ne_bytes());
    Ok(row)
}

impl Plane {
    /// Check an enrolled leader's exact start, credentials and current
    /// cgroup in an active, unheld zone. This is a snapshot. The caller
    /// must independently pin and validate a dedicated leaf and use the
    /// result immediately, without authorizing future isolation from it.
    pub fn verify_wall_actor(
        &self,
        uid: u32,
        pid: u32,
        start: u64,
        cgroup: u64,
        zone: u32,
    ) -> Result<()> {
        let key = expected(uid, pid, start, cgroup)?;
        let wall = self
            .wall
            .as_ref()
            .filter(|w| w.mode == WallMode::Strict && self.users.contains_key(&uid))
            .ok_or_else(|| bad("inactive HearthWall job control"))?;
        self.verify_external(cgroup, zone, false)?;
        let probe = wall
            .actor_probe
            .0
            .get_or_init(|| load().ok())
            .as_ref()
            .ok_or_else(|| bad("HearthWall task verification unavailable"))?;
        if snapshot(probe, pid)? != key {
            return Err(bad("stale HearthWall task identity"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_probe_never_creates_application_maps_or_other_hooks() {
        let object = task_object().unwrap();
        let enabled: Vec<_> = object.progs().filter(|p| p.autoload()).collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].name(), "hw_verify_task");
        for map in object.maps().filter(|m| m.autocreate()) {
            assert!(map.initial_value().is_some());
            assert!(map.name().to_str().unwrap().contains(".rodata"));
        }
    }

    #[test]
    fn exact_leader_identity_rejects_privileged_or_recycled_subjects() {
        let key = expected(1000, 20, 1_000_000_001, 42).unwrap();
        assert_ne!(key, expected(1000, 20, 1_000_000_002, 42).unwrap());
        assert_ne!(key, expected(1000, 21, 1_000_000_001, 42).unwrap());
        assert_ne!(key, expected(1001, 20, 1_000_000_001, 42).unwrap());
        assert_ne!(key, expected(1000, 20, 1_000_000_001, 43).unwrap());
        assert!(expected(60513, 20, 1_000_000_001, 42).is_ok());
        for uid in [0, 999, 65534, u32::MAX] {
            assert!(expected(uid, 20, 1, 42).is_err());
        }
        for pid in [0, 1, u32::MAX] {
            assert!(expected(1000, pid, 1, 42).is_err());
        }
        assert!(expected(1000, 20, 0, 42).is_err());
        assert!(expected(1000, 20, 1, 1).is_err());
    }
}

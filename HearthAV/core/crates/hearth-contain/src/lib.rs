// SPDX-License-Identifier: GPL-2.0-only
//! A dedicated empty delegation must be provisioned before attaching a zone.
//! Never derive a freeze target from a PID, event label, or a peer-supplied path.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
const ROOT: &str = "/sys/fs/cgroup/hearth.slice/hearth-agent.slice";
pub fn scope_name(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(io::Error::other("invalid agent name"));
    }
    Ok(format!("hearth-agent-{name}.scope"))
}
pub struct Scope {
    pub id: u64,
    directory: File,
    freeze: File,
    pub isolated: bool,
}
impl Scope {
    pub fn open(name: &str) -> io::Result<Self> {
        let path = Path::new(ROOT).join(scope_name(name)?);
        if fs::canonicalize(&path)? != path {
            return Err(io::Error::other("unsafe group path"));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let dir = Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string());
        let id = directory.metadata()?.ino();
        let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs fills info on success and the open descriptor pins this group.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0
            || unsafe { info.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC
            || id <= 1
            || !fs::read_to_string(dir.join("cgroup.events"))?
                .lines()
                .any(|s| s == "populated 0")
            || fs::read_to_string(dir.join("cgroup.freeze"))?.trim() != "0"
        {
            return Err(io::Error::other(
                "expected an empty, unfrozen cgroup v2 delegation",
            ));
        }
        let freeze = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("cgroup.freeze"))?;
        Ok(Self {
            id,
            directory,
            freeze,
            isolated: false,
        })
    }
    pub fn freeze(&mut self, value: bool) -> io::Result<()> {
        if self.directory.metadata()?.ino() != self.id {
            return Err(io::Error::other("cgroup identity changed"));
        }
        self.freeze.write_all(if value { b"1" } else { b"0" })?;
        Ok(())
    }
}
#[test]
fn critical_groups_are_never_targets() {
    for s in [
        "",
        "..",
        "../session-1.scope",
        "init.scope",
        "/",
        "app-x.scope",
        "gnome-shell.service",
        "A\n",
    ] {
        assert!(scope_name(s).is_err())
    }
    assert_eq!(scope_name("model-2").unwrap(), "hearth-agent-model-2.scope");
}

// SPDX-License-Identifier: GPL-2.0-only
//! Optional, administrator-provisioned system service jobs. No caller-supplied
//! command, application path, cgroup path or target process can be selected.
use super::{Scope, ROOT};
use hearth_ipc as ipc;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Error, Read, Result, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const JOBS: &str = "/usr/local/lib/hearthav/jobs";
fn account(raw: &str) -> Result<u32> {
    raw.parse::<u32>()
        .ok()
        .filter(|uid| (1000..60000).contains(uid) && uid.to_string() == raw)
        .ok_or_else(|| Error::other("expected a dedicated non-root UID"))
}
fn path(uid: u32) -> PathBuf {
    Path::new(ROOT).join(format!("hearth-online@{uid}.service"))
}
fn procdir(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}
fn pinned(uid: u32, pid: u32) -> Result<File> {
    account(&uid.to_string())?;
    let expected = path(uid);
    if pid <= 1 || fs::canonicalize(&expected)? != expected {
        return Err(Error::other("unexpected dedicated service cgroup"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&expected)?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: writable statfs output is read only on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), st.as_mut_ptr()) } != 0
        || unsafe { st.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC
    {
        return Err(Error::other("cgroup v2 required"));
    }
    let dir = procdir(&file);
    for p in [&dir, &dir.join("cgroup.procs"), &dir.join("cgroup.threads")] {
        let m = fs::metadata(p)?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Error::other("delegated job group"));
        }
    }
    if fs::read_to_string(dir.join("cgroup.procs"))?.trim() != pid.to_string()
        || fs::read_to_string(dir.join("cgroup.type"))?.trim() != "domain"
        || fs::read_to_string(dir.join("cgroup.freeze"))?.trim() != "0"
        || !fs::read_to_string(dir.join("cgroup.stat"))?
            .lines()
            .any(|l| l == "nr_descendants 0")
        || file.metadata()?.ino() != expected.metadata()?.ino()
    {
        return Err(Error::other(
            "job helper must be alone in an unfrozen service cgroup",
        ));
    }
    Ok(file)
}

impl Scope {
    /// The trusted root preflight is the only task allowed during binding.
    /// The daemon independently verifies the exact systemd unit and the only
    /// cgroup control file delegated to its static account.
    pub fn job(uid: u32, inode: u64, pid: u32) -> Result<Self> {
        let directory = pinned(uid, pid)?;
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        let root = status.lines().any(|l| {
            l.strip_prefix("Uid:")
                .is_some_and(|v| v.split_whitespace().eq(["0", "0", "0", "0"]))
        });
        if !root || inode <= 1 || directory.metadata()?.ino() != inode {
            return Err(Error::other("invalid service admission"));
        }
        let freeze = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(procdir(&directory).join("cgroup.freeze"))?;
        let mode = freeze.metadata()?;
        if mode.uid() != ipc::account("hearthd")? || mode.mode() & 0o022 != 0 {
            return Err(Error::other("unexpected freeze delegation"));
        }
        Ok(Self {
            id: inode,
            directory,
            freeze,
            isolated: false,
        })
    }

    pub fn retired(&self) -> Result<bool> {
        // kernfs can retain a positive link count on an open descriptor to
        // a removed cgroup. Only a task-free leaf can be removed. The
        // admission code never accepts a job name containing whitespace.
        let proc = procdir(&self.directory);
        if fs::read_link(&proc)?
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(b" (deleted)")
        {
            return Ok(true);
        }
        let st = self.directory.metadata()?;
        if st.ino() != self.id {
            return Err(Error::other("job cgroup changed"));
        }
        if st.nlink() == 0 {
            return Ok(true);
        }
        Ok(fs::read_to_string(proc.join("cgroup.events"))?
            .lines()
            .any(|s| s == "populated 0"))
    }
}

fn invocation() -> Result<String> {
    let id = env::var("INVOCATION_ID").map_err(|_| Error::other("missing systemd activation"))?;
    // SAFETY: getppid takes no arguments. Only system-manager invocations
    // use this preflight, in addition to the cgroup identity checks.
    if id.len() != 32
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
        || unsafe { libc::getppid() } != 1
    {
        return Err(Error::other("unexpected service activation"));
    }
    Ok(id)
}
fn receipt(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/hearth-online-{uid}.admission"))
}
fn start(pid: i32) -> Result<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, tail)| tail.split_whitespace().nth(19)?.parse().ok())
        .filter(|t| *t > 0)
        .ok_or_else(|| Error::other("missing daemon identity"))
}
fn procfd(pid: i32) -> Result<OwnedFd> {
    if pid <= 1 {
        return Err(Error::other("invalid process identity"));
    }
    // SAFETY: pidfd_open accepts a PID and zero flags. A successful call
    // returns a new close-on-exec descriptor owned exclusively here.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}
fn event(fd: &OwnedFd) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}
fn alive(fd: &OwnedFd) -> Result<()> {
    // SAFETY: poll sees one writable entry with a live pidfd.
    if unsafe { libc::poll(&mut event(fd), 1, 0) } != 0 {
        return Err(Error::other("agent supervisor unavailable"));
    }
    Ok(())
}
fn owner(sock: &OwnedFd) -> Result<i32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: cred and size describe the exact writable output buffer.
    if unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    } != 0
        || size as usize != std::mem::size_of_val(&cred)
        || cred.pid <= 1
    {
        return Err(Error::other("no supervising daemon"));
    }
    Ok(cred.pid)
}

/// Invoked solely as the unit's short, trusted root ExecStartPre. It never
/// loads or starts the application. Refusal fails service startup.
pub fn bind(raw: &str) -> Result<()> {
    let uid = account(raw)?;
    let nonce = invocation()?;
    // SAFETY: these identity queries take no arguments.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(Error::other("requires the root preflight"));
    }
    ipc::check_dir(Path::new("/run"), 0)?;
    let pid = std::process::id();
    let directory = pinned(uid, pid)?;
    let inode = directory.metadata()?.ino();
    let service = ipc::account("hearthd")?;
    if service == uid {
        return Err(Error::other("invalid job account"));
    }
    let freeze = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(procdir(&directory).join("cgroup.freeze"))?;
    // SAFETY: freeze is the live control descriptor in the caller's pinned
    // cgroup. Leave group ownership unchanged. No migration rights change.
    if unsafe { libc::fchown(freeze.as_raw_fd(), service, u32::MAX) } != 0 {
        return Err(Error::last_os_error());
    }
    let sock = ipc::connect(&Path::new(ipc::ROOT).join("control"), service)?;
    let daemon = owner(&sock)?;
    let guard = procfd(daemon)?;
    let birth = start(daemon)?;
    ipc::send(
        &sock,
        format!("job-bind {uid} {inode} {pid}").as_bytes(),
        None,
    )?;
    let response = ipc::receive(&sock, false)?.0;
    if response != b"bound" {
        let detail = std::str::from_utf8(&response)
            .ok()
            .filter(|s| s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
            .unwrap_or("no valid reply");
        return Err(Error::other(format!(
            "online service binding refused ({detail})"
        )));
    }
    alive(&guard)?;
    let record = receipt(uid);
    let temp = record.with_extension(format!("tmp-{nonce}"));
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    writeln!(out, "{nonce} {inode} {daemon} {birth}")?;
    out.set_permissions(fs::Permissions::from_mode(0o644))?;
    fs::rename(temp, record)
}

fn approval(uid: u32, nonce: &str, inode: u64) -> Result<OwnedFd> {
    ipc::check_dir(Path::new("/run"), 0)?;
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(receipt(uid))?;
    let st = fd.metadata()?;
    if !st.is_file()
        || st.uid() != 0
        || st.nlink() != 1
        || st.mode() & 0o7777 != 0o644
        || st.len() > 128
    {
        return Err(Error::other("invalid service approval"));
    }
    let mut text = String::new();
    fd.take(129).read_to_string(&mut text)?;
    let pid = text
        .split_ascii_whitespace()
        .nth(2)
        .and_then(|s| s.parse::<i32>().ok())
        .ok_or_else(|| Error::other("bad service approval"))?;
    let guard = procfd(pid)?;
    if text != format!("{nonce} {inode} {pid} {}\n", start(pid)?) {
        return Err(Error::other("stale service approval"));
    }
    alive(&guard)?;
    Ok(guard)
}

fn image(uid: u32) -> Result<File> {
    for path in [
        "/",
        "/usr",
        "/usr/local",
        "/usr/local/lib",
        "/usr/local/lib/hearthav",
        JOBS,
    ] {
        ipc::check_dir(Path::new(path), 0)?;
    }
    let mut executable = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(JOBS).join(uid.to_string()))?;
    let st = executable.metadata()?;
    let mut magic = [0; 4];
    if !st.is_file()
        || st.uid() != 0
        || st.mode() & 0o7022 != 0
        || st.mode() & 0o111 == 0
        || executable.read_exact(&mut magic).is_err()
        || magic != *b"\x7fELF"
    {
        return Err(Error::other("expected a root-managed job executable"));
    }
    Ok(executable)
}

/// Unprivileged unit main process. Only the selected root-managed ELF is
/// started, without arguments, caller environment or inherited I/O. Linux
/// pidfds tie the lifetime to the exact supervising daemon and job. When
/// this monitor exits for any reason systemd kills the entire service group.
pub fn run(raw: &str) -> Result<()> {
    let uid = account(raw)?;
    let nonce = invocation()?;
    // SAFETY: getgid takes no arguments.
    let group = unsafe { libc::getgid() };
    // SAFETY: identity and prctl queries take scalar arguments only.
    if unsafe {
        libc::getuid() != uid
            || libc::geteuid() != uid
            || group == 0
            || libc::getegid() != group
            || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
    } {
        return Err(Error::other("unsafe job credentials"));
    }
    let status = fs::read_to_string("/proc/self/status")?;
    if !status.lines().any(|line| {
        line.strip_prefix("Groups:").is_some_and(|groups| {
            groups
                .split_ascii_whitespace()
                .all(|s| s.parse::<u32>().ok() == Some(group))
        })
    }) {
        return Err(Error::other("job service must have no additional groups"));
    }
    for field in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        if !status.lines().any(|l| {
            l.strip_prefix(field)
                .is_some_and(|s| s.trim() == "0000000000000000")
        }) {
            return Err(Error::other("job service must have no capabilities"));
        }
    }
    let directory = pinned(uid, std::process::id())?;
    let guard = approval(uid, &nonce, directory.metadata()?.ino())?;
    let exec = image(uid)?;
    alive(&guard)?;
    let mut child = Command::new(format!("/proc/self/fd/{}", exec.as_raw_fd()))
        .env_clear()
        .env("LANG", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let app = procfd(child.id() as i32)?;
    let mut fds = [event(&guard), event(&app)];
    // SAFETY: the array contains two live pidfds until poll returns.
    if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } != 1
        || fds[0].revents != 0
        || fds[1].revents & libc::POLLIN == 0
    {
        return Err(Error::other("online monitor stopped"));
    }
    if !child.wait()?.success() {
        return Err(Error::other("online job failed"));
    }
    Ok(())
}

#[test]
fn only_numeric_dedicated_accounts() {
    for id in [
        "0",
        "root",
        "/tmp/job",
        "../user",
        "1000/../1",
        "+1000",
        "01000",
        "59999\n",
        "60000",
        "980",
        "",
    ] {
        assert!(account(id).is_err());
    }
    assert_eq!(account("1000").ok(), Some(1000));
    assert_eq!(account("59999").ok(), Some(59999));
}

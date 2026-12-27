// SPDX-License-Identifier: GPL-2.0-only
//! Bounded local messages. Credential checks precede parsing or descriptor use.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use nix::sys::socket::{self as s, AddressFamily, Backlog, MsgFlags, SockFlag, SockType, UnixAddr};
use std::{
    fs,
    io::{self, IoSlice, IoSliceMut, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::Path,
};
pub mod gate;
pub const ROOT: &str = "/run/hearthd";
pub const STATE: &str = "/var/lib/hearthd";
pub const LIMIT: usize = 65536;
pub fn account(name: &str) -> io::Result<u32> {
    nix::unistd::User::from_name(name)?
        .map(|x| x.uid.as_raw())
        .filter(|&uid| uid != 0)
        .ok_or(io::Error::other("missing service identity"))
}
fn sock() -> io::Result<OwnedFd> {
    Ok(s::socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?)
}
pub fn peer(fd: impl AsFd) -> io::Result<u32> {
    Ok(s::getsockopt(&fd, s::sockopt::PeerCredentials)?.uid())
}
/// Return `(pid, uid)` of the connected Unix peer via kernel `SO_PEERCRED`.
pub fn peer_cred(fd: impl AsFd) -> io::Result<(u32, u32)> {
    let cred = s::getsockopt(&fd, s::sockopt::PeerCredentials)?;
    let pid = u32::try_from(cred.pid()).map_err(|_| io::Error::other("invalid peer pid"))?;
    Ok((pid, cred.uid()))
}
pub fn check_dir(path: &Path, owner: u32) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(io::Error::other("untrusted runtime directory"));
    }
    Ok(())
}
pub struct Listener(OwnedFd, Option<(OwnedFd, std::time::Instant)>);
impl Listener {
    pub fn bind(path: &Path, mode: u32) -> io::Result<Self> {
        let sock = sock()?;
        check_dir(
            path.parent().ok_or(io::Error::other("no parent"))?,
            nix::unistd::getuid().as_raw(),
        )?;
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        s::bind(sock.as_raw_fd(), &UnixAddr::new(path)?)?;
        s::listen(&sock, Backlog::new(8)?)?;
        nix::fcntl::fcntl(
            &sock,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(Self(sock, None))
    }
    pub fn desktop(uid: u32) -> io::Result<Self> {
        if !(1000..65534).contains(&uid) {
            return Err(io::Error::other("invalid enrollment"));
        }
        let path = Path::new(ROOT).join(format!("uid-{uid}"));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => (),
        }
        check_dir(&path, nix::unistd::getuid().as_raw())?;
        Self::peer_acl(&path, uid, 7, 1)?;
        Self::bind(&path.join("alerts"), 0o622)
    }
    /// Start closed. The feed worker needs write access to the socket,
    /// while a desktop account only traverses its own directory.
    pub fn feed(path: &Path, uid: Option<u32>) -> io::Result<Self> {
        let listener = Self::bind(path, 0o600)?;
        if let Some(uid) = uid {
            Self::peer_acl(path, uid, 6, 2)?;
        }
        Ok(listener)
    }
    fn peer_acl(path: &Path, uid: u32, owner: u16, access: u16) -> io::Result<()> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, right, id) in [
            (1u16, owner, u32::MAX),
            (2, access, uid),
            (4, 0, u32::MAX),
            (16, access, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(right.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: contiguous Linux POSIX ACL and NUL-terminated paths live across the call.
        if unsafe {
            libc::lsetxattr(
                cpath.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    /// Wait on the authenticated peer if it has not sent its packet yet.
    /// Reading the readiness hint never consumes a packet or accepts a peer.
    pub fn wait_fd(&self) -> BorrowedFd<'_> {
        self.1
            .as_ref()
            .map_or_else(|| self.0.as_fd(), |(fd, _)| fd.as_fd())
    }
    /// Service pending slots even on timeout so a silent peer cannot
    /// monopolize a listener after its bounded request interval.
    pub fn pending(&self) -> bool {
        self.1.is_some()
    }
    pub fn accept(&self, uid: u32) -> io::Result<Option<OwnedFd>> {
        Ok(self.take()?.filter(|fd| peer(fd).ok() == Some(uid)))
    }
    /// Accept one pending peer matching `uid` and return `(fd, peer_pid)`.
    pub fn accept_cred(&self, uid: u32) -> io::Result<Option<(OwnedFd, u32)>> {
        let Some(fd) = self.take()? else {
            return Ok(None);
        };
        match peer_cred(&fd) {
            Ok((pid, peer_uid)) if peer_uid == uid => Ok(Some((fd, pid))),
            _ => Ok(None),
        }
    }
    /// One bounded pending slot per listener. accept may win the race with sendmsg.
    /// Do not block other clients or the firewall watchdog waiting for data.
    pub fn request(
        &mut self,
        expected: impl FnOnce() -> Option<u32>,
    ) -> io::Result<Option<OwnedFd>> {
        self.request_verified(expected, |_, _| true)
    }
    /// Like `request`, but also verifies `(peer_pid, peer_uid)` immediately upon accept
    /// so unauthorized same-UID peers are dropped before occupying the pending slot.
    pub fn request_verified(
        &mut self,
        expected: impl FnOnce() -> Option<u32>,
        verify: impl FnOnce(u32, u32) -> bool,
    ) -> io::Result<Option<OwnedFd>> {
        let (fd, start) = match self.1.take() {
            Some(slot) => slot,
            None => {
                let Some(fd) = self.take()? else {
                    return Ok(None);
                };
                let (pid, peer_uid) = peer_cred(&fd)?;
                if expected() != Some(peer_uid) || !verify(pid, peer_uid) {
                    return Ok(None);
                }
                (fd, std::time::Instant::now())
            }
        };
        let mut probe = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd with a live descriptor, nonblocking.
        if unsafe { libc::poll(&mut probe, 1, 0) } > 0 {
            return Ok(Some(fd));
        }
        if start.elapsed() < std::time::Duration::from_millis(200) {
            self.1 = Some((fd, start))
        }
        Ok(None)
    }
    fn take(&self) -> io::Result<Option<OwnedFd>> {
        let fd = match s::accept4(
            self.0.as_raw_fd(),
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        ) {
            Ok(raw) => unsafe { OwnedFd::from_raw_fd(raw) }, // accept4 returns one new fd.
            Err(nix::errno::Errno::EAGAIN) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(fd))
    }
}
pub fn connect(path: &Path, owner: u32) -> io::Result<OwnedFd> {
    let fd = sock()?;
    let timeout = nix::sys::time::TimeVal::new(2, 0);
    s::setsockopt(&fd, s::sockopt::ReceiveTimeout, &timeout)?;
    s::setsockopt(&fd, s::sockopt::SendTimeout, &timeout)?;
    s::connect(fd.as_raw_fd(), &UnixAddr::new(path)?)?;
    if peer(&fd)? != owner {
        return Err(io::Error::other("unexpected service peer"));
    }
    Ok(fd)
}
pub fn send(sock: impl AsFd, data: &[u8], file: Option<&OwnedFd>) -> io::Result<()> {
    if data.is_empty() || data.len() > LIMIT {
        return Err(io::Error::other("invalid packet size"));
    }
    let files = file.map(|x| [x.as_raw_fd()]);
    let controls = files.as_ref().map(|f| s::ControlMessage::ScmRights(f));
    if s::sendmsg::<()>(
        sock.as_fd().as_raw_fd(),
        &[IoSlice::new(data)],
        controls.as_slice(),
        MsgFlags::MSG_NOSIGNAL,
        None,
    )? != data.len()
    {
        return Err(io::Error::other("short packet"));
    }
    Ok(())
}
pub fn receive(sock: impl AsFd, expect_fd: bool) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut buf = vec![0; LIMIT];
    // Linux SCM_MAX_FD is 253. Receive and own every descriptor even for rejected packets.
    let mut control = nix::cmsg_space!([i32; 256]);
    let mut files = Vec::new();
    let len = {
        let mut v = [IoSliceMut::new(&mut buf)];
        let msg = s::recvmsg::<()>(
            sock.as_fd().as_raw_fd(),
            &mut v,
            Some(&mut control),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        for c in msg.cmsgs()? {
            if let s::ControlMessageOwned::ScmRights(fds) = c {
                for fd in fds {
                    files.push(unsafe { OwnedFd::from_raw_fd(fd) });
                } // SCM_RIGHTS duplicates descriptors into this process.
            }
        }
        if msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
            || msg.bytes == 0
            || files.len() != usize::from(expect_fd)
        {
            return Err(io::Error::other("invalid packet or descriptor count"));
        }
        msg.bytes
    };
    buf.truncate(len);
    Ok((buf, files.pop()))
}
pub fn sealed(bytes: &[u8]) -> io::Result<OwnedFd> {
    use nix::sys::memfd::{memfd_create, MFdFlags};
    let mut file = fs::File::from(memfd_create(
        c"hearth-snapshot",
        MFdFlags::MFD_ALLOW_SEALING | MFdFlags::MFD_CLOEXEC,
    )?);
    file.write_all(bytes)?;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, 15) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}
pub fn read_sealed(fd: OwnedFd, limit: u64) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let file = fs::File::from(fd);
    let m = file.metadata()?;
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & 15 != 15 || !m.is_file() || m.len() > limit {
        return Err(io::Error::other("invalid sealed file"));
    }
    let len = usize::try_from(m.len()).map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(io::Error::other)?;
    bytes.resize(len, 0);
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}
/// Install after trusted startup, before processing any untrusted bytes.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    all(target_arch = "powerpc64", target_endian = "little")
))]
pub fn confine(fetch: bool) -> io::Result<()> {
    use libc::*;
    #[cfg(target_arch = "x86_64")]
    const SECCOMP_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const SECCOMP_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    #[cfg(target_arch = "riscv64")]
    const SECCOMP_AUDIT_ARCH: u32 = 0xc000_00f3; // AUDIT_ARCH_RISCV64
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    const SECCOMP_AUDIT_ARCH: u32 = 0xc000_0015; // AUDIT_ARCH_PPC64LE
    let status = fs::read_to_string("/proc/self/status")?;
    if unsafe { geteuid() } == 0
        || !["CapPrm:", "CapEff:", "CapAmb:"].iter().all(|k| {
            status.lines().any(|l| {
                l.starts_with(k) && l.split_whitespace().nth(1) == Some("0000000000000000")
            })
        })
    {
        return Err(io::Error::other("workers require an unprivileged account"));
    }
    let check = |n: i64| {
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n)
        }
    };
    // SAFETY: Linux x86-64 syscall ABI. Filesystem rights introduced up to ABI 5;
    // on Landlock ABI >= 4 non-network workers also restrict handled_access_net
    // (TCP bind/connect) in addition to seccomp rejecting socket().
    unsafe {
        check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as i64)?;
        let abi = check(syscall(SYS_landlock_create_ruleset, 0, 0, 1))?;
        let bits = match abi {
            1 => 13,
            2 => 14,
            3 | 4 => 15,
            _ => 16,
        };
        let rights = (1u64 << bits) - 1;
        const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
        const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
        let (attr, attr_size) = if !fetch && abi >= 4 {
            (
                [
                    rights,
                    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
                ],
                std::mem::size_of::<[u64; 2]>(),
            )
        } else {
            ([rights, 0], std::mem::size_of::<u64>())
        };
        let rules = OwnedFd::from_raw_fd(check(syscall(
            SYS_landlock_create_ruleset,
            attr.as_ptr(),
            attr_size,
            0,
        ))? as i32);
        if fetch {
            for name in [
                c"/etc/hosts",
                c"/etc/resolv.conf",
                c"/etc/nsswitch.conf",
                c"/etc/gai.conf",
                c"/etc/host.conf",
            ] {
                let f = open(name.as_ptr(), O_PATH | O_CLOEXEC);
                if f < 0 {
                    continue;
                }
                let f = OwnedFd::from_raw_fd(f);
                let rule = [4u64, f.as_raw_fd() as u64];
                check(syscall(
                    SYS_landlock_add_rule,
                    rules.as_raw_fd(),
                    1,
                    rule.as_ptr(),
                    0,
                ))?;
            }
        }
        check(syscall(SYS_landlock_restrict_self, rules.as_raw_fd(), 0))?;
    }
    let ins = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let deny = SECCOMP_RET_ERRNO | EPERM as u32;
    let mut filters = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, SECCOMP_AUDIT_ARCH),
        ins(0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        ins(0x20, 0, 0, 0),
    ];
    let mut calls = vec![
        SYS_read,
        SYS_write,
        SYS_pread64,
        SYS_close,
        SYS_fstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_fcntl,
        SYS_munmap,
        SYS_brk,
        SYS_madvise,
        SYS_mremap,
        SYS_sigaltstack,
        SYS_rt_sigreturn,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_sched_yield,
        SYS_futex,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_getrandom,
        SYS_getpid,
        SYS_gettid,
        SYS_recvmsg,
        SYS_sendmsg,
        SYS_exit,
        SYS_exit_group,
        SYS_lseek,
        SYS_readv,
        SYS_writev,
        SYS_sched_getaffinity,
        SYS_ppoll,
        SYS_getuid,
        SYS_geteuid,
    ];
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "powerpc64", target_endian = "little")
    ))]
    calls.push(SYS_poll);
    if fetch {
        calls.extend([
            SYS_openat,
            SYS_socket,
            SYS_connect,
            SYS_sendto,
            SYS_recvfrom,
            SYS_getsockopt,
            SYS_setsockopt,
            SYS_getsockname,
            SYS_bind,
            SYS_shutdown,
            SYS_memfd_create,
            SYS_uname,
            SYS_pselect6,
        ]);
    }
    for call in calls {
        filters.extend([
            ins(0x15, 0, 1, call as u32),
            ins(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ])
    }
    for call in [SYS_mmap, SYS_mprotect] {
        // A matching branch loads prot into A. Both paths must terminate
        // here, before any further comparisons against the syscall number.
        filters.extend([
            ins(0x15, 0, 4, call as u32),
            ins(0x20, 0, 0, 32),
            ins(0x45, 0, 1, PROT_EXEC as u32),
            ins(0x06, 0, 0, deny),
            ins(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ]);
    }
    filters.push(ins(0x06, 0, 0, deny));
    let program = sock_fprog {
        len: filters.len() as u16,
        filter: filters.as_mut_ptr(),
    };
    // The kernel copies the descriptor array before return. Synchronize all threads.
    if unsafe { syscall(SYS_seccomp, 1, 1, &program) } != 0 {
        return Err(io::Error::other("seccomp synchronization failed"));
    }
    Ok(())
}

/// Worker confinement validates the target `AUDIT_ARCH_*` and uses architecture-specific
/// syscall numbers. Fail closed on unsupported architectures rather than running unconfined.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    all(target_arch = "powerpc64", target_endian = "little")
)))]
pub fn confine(_fetch: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "hearth_ipc::confine requires x86_64, aarch64, riscv64, or ppc64le seccomp filter support",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        all(target_arch = "powerpc64", target_endian = "little")
    ))]
    #[test]
    fn executable_memory_is_rejected() -> io::Result<()> {
        // confine synchronizes the filter across the entire process. Run
        // the actual checks in a dedicated copy of the test executable.
        const CHILD: &str = "HEARTH_TEST_SECCOMP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "tests::executable_memory_is_rejected",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        confine(false)?;
        // SAFETY: only change protections on our own anonymous mapping.
        // Never execute or dereference the result.
        unsafe {
            let map = |prot| {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            let p = map(libc::PROT_READ | libc::PROT_WRITE);
            assert_ne!(p, libc::MAP_FAILED);
            assert_eq!(libc::mprotect(p, 4096, libc::PROT_READ), 0);
            for prot in [libc::PROT_EXEC, libc::PROT_EXEC | libc::PROT_READ] {
                assert_eq!(map(prot), libc::MAP_FAILED);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
                assert_eq!(libc::mprotect(p, 4096, prot), -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
            assert_eq!(libc::munmap(p, 4096), 0);
        }
        Ok(())
    }

    #[test]
    fn pending_slot_waits_for_data_and_expires() -> io::Result<()> {
        use std::time::{Duration, Instant};
        let (tx, rx) = s::socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        let rx_fd = rx.as_raw_fd();
        let mut listener = Listener(sock()?, Some((rx, Instant::now())));
        assert!(listener.pending());
        assert_eq!(listener.wait_fd().as_raw_fd(), rx_fd);
        assert!(listener.request(|| None)?.is_none());
        send(&tx, b"one", None)?;
        let packet = listener
            .request(|| None)?
            .ok_or(io::ErrorKind::WouldBlock)?;
        assert_eq!(receive(&packet, false)?.0, b"one");
        assert!(!listener.pending());
        assert_eq!(listener.wait_fd().as_raw_fd(), listener.0.as_raw_fd());
        listener.1 = Some((packet, Instant::now() - Duration::from_secs(1)));
        assert!(listener.request(|| None)?.is_none());
        assert!(!listener.pending());
        Ok(())
    }

    #[test]
    fn peer_acl_failure_is_visible() {
        assert!(Listener::peer_acl(Path::new(""), 981, 6, 2).is_err());
    }

    #[test]
    fn fd_round_trip() -> io::Result<()> {
        let (a, b) = s::socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        assert_eq!(peer(&a)?, nix::unistd::getuid().as_raw());
        let (pid, uid) = peer_cred(&a)?;
        assert_eq!(pid, std::process::id());
        assert_eq!(uid, nix::unistd::getuid().as_raw());
        let file = sealed(b"snapshot")?;
        send(&a, b"x", Some(&file))?;
        assert!(receive(&b, false).is_err());
        send(&a, b"x", Some(&file))?;
        let received = receive(&b, true)?
            .1
            .ok_or_else(|| io::Error::other("missing fd"))?;
        assert_eq!(read_sealed(received, 8)?, b"snapshot");
        assert!(read_sealed(file, 7).is_err());
        assert!(read_sealed(fs::File::open("/dev/null")?.into(), 1024).is_err());
        Ok(())
    }
}

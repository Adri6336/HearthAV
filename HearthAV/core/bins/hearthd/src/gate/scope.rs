// SPDX-License-Identifier: GPL-2.0-only
//! The only bootstrap privilege is for opening and marking a bounded set
//! of local directories. No directory permission mark is recursive.
use super::*;
use std::{
    ffi::{CStr, CString},
    fs::File,
    mem::size_of,
    os::{fd::FromRawFd, unix::fs::OpenOptionsExt},
};

pub(super) struct Group {
    pub uid: u32,
    pub mode: Mode,
    pub fd: OwnedFd,
}

struct WatchTarget {
    dir: File,
    uid: u32,
}

pub(super) struct Monitor {
    fd: OwnedFd,
    targets: BTreeMap<i32, WatchTarget>,
}

impl Monitor {
    pub(super) fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    fn watch(&mut self, dir: &File, uid: u32) -> Result<()> {
        let path = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
        let mask = libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF
            | libc::IN_UNMOUNT
            | libc::IN_ONLYDIR
            | libc::IN_ATTRIB;
        // SAFETY: the procfs link aliases this live, pinned directory.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        check_dir_metadata(dir, uid)?;
        match self.targets.get(&wd) {
            Some(existing) if existing.uid != uid => {
                return Err("conflicting gate directory owner".into());
            }
            Some(_) => {}
            None => {
                self.targets.insert(
                    wd,
                    WatchTarget {
                        dir: dir.try_clone()?,
                        uid,
                    },
                );
            }
        }
        Ok(())
    }
}

fn owned(raw: i32) -> io::Result<OwnedFd> {
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: callers pass only a freshly returned Linux descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Allow group-writable (0775) desktop home directories only when the group is
/// the account's own User Private Group (st_gid == pw_gid, matching name, and
/// no other members). World-writable (0o002) is always rejected.
fn is_user_private_group(uid: u32, gid: u32) -> bool {
    if uid < 1000 {
        return false;
    }
    // SAFETY: stack-allocated structs and buffers remain valid for the duration
    // of getpwuid_r and getgrgid_r and for reading returned NUL-terminated names.
    unsafe {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut pw_buf = [0u8; 4096];
        let mut pw_res: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            pw_buf.as_mut_ptr().cast::<libc::c_char>(),
            pw_buf.len(),
            &mut pw_res,
        ) != 0
            || pw_res.is_null()
        {
            return false;
        }
        let pwd = pwd.assume_init();
        if pwd.pw_gid != gid || pwd.pw_name.is_null() {
            return false;
        }
        let user_name = CStr::from_ptr(pwd.pw_name.cast_const());

        let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
        let mut gr_buf = [0u8; 4096];
        let mut gr_res: *mut libc::group = std::ptr::null_mut();
        if libc::getgrgid_r(
            gid,
            grp.as_mut_ptr(),
            gr_buf.as_mut_ptr().cast::<libc::c_char>(),
            gr_buf.len(),
            &mut gr_res,
        ) != 0
            || gr_res.is_null()
        {
            return false;
        }
        let grp = grp.assume_init();
        if grp.gr_name.is_null() || CStr::from_ptr(grp.gr_name.cast_const()) != user_name {
            return false;
        }
        if !grp.gr_mem.is_null() {
            let mut cur = grp.gr_mem;
            for _ in 0..64 {
                let member = *cur;
                if member.is_null() {
                    return true;
                }
                if CStr::from_ptr(member.cast_const()) != user_name {
                    return false;
                }
                cur = cur.add(1);
            }
            return false;
        }
        true
    }
}

fn check_dir_metadata(dir: &File, uid: u32) -> Result<()> {
    let m = dir.metadata()?;
    let mode_ok = m.mode() & 0o002 == 0
        && (m.mode() & 0o020 == 0 || is_user_private_group(uid, m.gid()));
    if !m.is_dir() || m.uid() != uid || !mode_ok {
        return Err("unsafe gate scope owner or mode".into());
    }
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: one live descriptor, statfs is initialized on success.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded above.
    if !matches!(
        unsafe { info.assume_init() }.f_type,
        libc::EXT4_SUPER_MAGIC
            | libc::XFS_SUPER_MAGIC
            | libc::BTRFS_SUPER_MAGIC
            | libc::TMPFS_MAGIC
            | 0x858458f6 /* ramfs */
            | 0x2fc12fc1 /* ZFS */
            | 0xf2f52010 /* F2FS */
            | 0xca451a4e /* bcachefs */
    ) {
        return Err("gate requires a supported local filesystem".into());
    }
    Ok(())
}

fn open_child_dir(parent: &File, name: &str, no_xdev: bool) -> Result<File> {
    let name = CString::new(name)?;
    // SAFETY: open_how consists entirely of integer fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags =
        (libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK) as _;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    if no_xdev {
        how.resolve |= libc::RESOLVE_NO_XDEV;
    }
    // SAFETY: openat2 receives one pinned parent, one CString and the
    // exact initialized size of open_how. Success transfers ownership.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    Ok(File::from(
        owned(raw as i32).map_err(|e| format!("open gate directory: {e}"))?,
    ))
}

fn pin(path: &str, uid: u32, monitor: &mut Monitor) -> Result<File> {
    let (mut directory, rest) = if let Some(rest) = path.strip_prefix("/home/") {
        let home = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .open("/home")?;
        monitor.watch(&home, 0)?;
        (home, rest)
    } else if let Some(rest) = path.strip_prefix("/var/home/") {
        let var = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .open("/var")?;
        monitor.watch(&var, 0)?;
        let home = open_child_dir(&var, "home", false)?;
        monitor.watch(&home, 0)?;
        (home, rest)
    } else {
        return Err("not in home".into());
    };
    for (depth, name) in rest.split('/').enumerate() {
        // A separately mounted home is fine, but never follow nested mounts
        // into FUSE, remote storage, or a view of unrelated system trees.
        directory = open_child_dir(&directory, name, depth > 0)?;
        monitor.watch(&directory, uid)?;
    }
    let pinned = directory.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if (pinned.dev(), pinned.ino()) != (named.dev(), named.ino()) {
        return Err("gate scope changed during enrollment".into());
    }
    Ok(directory)
}

/// Fail open on any enrollment error. Closing a fanotify group releases
/// all permission requests, including those still queued by the kernel.
pub(super) fn prepare(config: &Config) -> Result<(Monitor, Vec<Group>)> {
    // SAFETY: only constant inotify flags and no pointers.
    let mut monitor = Monitor {
        fd: owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?,
        targets: BTreeMap::new(),
    };
    let mut pins = Vec::new();
    for (&uid, account) in &config.accounts {
        let mut directories = Vec::new();
        for path in &account.paths {
            directories.push(
                pin(path, uid, &mut monitor)
                    .map_err(|e| format!("pin gate directory for {uid}: {e}"))?,
            );
        }
        pins.push((uid, account.mode, directories));
    }
    let mut groups = Vec::new();
    for (uid, mode, directories) in pins {
        // SAFETY: content permission events supply ordinary read-only FDs.
        let fd = owned(unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_CONTENT
                    | libc::FAN_REPORT_TID
                    | libc::FAN_NONBLOCK
                    | libc::FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_LARGEFILE) as _,
            )
        })?;
        for directory in directories {
            // SAFETY: a null pathname binds the mark to the pinned directory.
            if unsafe {
                libc::fanotify_mark(
                    fd.as_raw_fd(),
                    libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR,
                    libc::FAN_OPEN_EXEC_PERM | libc::FAN_EVENT_ON_CHILD,
                    directory.as_raw_fd(),
                    std::ptr::null(),
                )
            } < 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        groups.push(Group { uid, mode, fd });
    }
    // SAFETY: Linux V3 capset takes one two-word header and two triples
    // for the empty effective, inheritable and permitted capability sets.
    // Clearing permitted also drops ambient capabilities.
    let header = [0x20080522u32, 0];
    let empty = [0u32; 6];
    if unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(libc::SYS_capset, header.as_ptr(), empty.as_ptr()) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
    } {
        return Err(io::Error::last_os_error().into());
    }
    Ok((monitor, groups))
}

/// Renaming an ancestor does not remove a fanotify mark. Tear down and
/// re-enroll on a move, delete, ignored watch, unmount or queue overflow.
/// On IN_ATTRIB of a watched directory itself, revalidate metadata via the
/// pinned descriptor instead of killing hearth-gate.service on benign updates.
pub(super) fn stable(monitor: &Monitor) -> Result<()> {
    let mut buf = [0u8; 4096];
    // SAFETY: the kernel writes at most this initialized buffer.
    let n = unsafe { libc::read(monitor.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
        return Ok(());
    }
    let mut records = buf.get(..usize::try_from(n)?).ok_or("inotify framing")?;
    while !records.is_empty() {
        let (header, rest) = records
            .split_at_checked(size_of::<libc::inotify_event>())
            .ok_or("inotify header")?;
        // SAFETY: full header checked above, no alignment requirement.
        let event = unsafe {
            header
                .as_ptr()
                .cast::<libc::inotify_event>()
                .read_unaligned()
        };
        if event.mask & !(libc::IN_ATTRIB | libc::IN_ISDIR) != 0 {
            return Err("gate directory moved, changed, or no longer watched".into());
        }
        if event.len == 0 {
            let target = monitor
                .targets
                .get(&event.wd)
                .ok_or("unknown gate watch descriptor")?;
            check_dir_metadata(&target.dir, target.uid)?;
        }
        // Ignore chmod/attrib of an individual child (not the watched directory).
        records = rest.get(event.len as usize..).ok_or("inotify body")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stamp {
    pub dev: u32,
    pub ino: u64,
    pub uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    pub size: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}

impl Stamp {
    pub(super) fn read(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        let major = libc::major(m.dev());
        let minor = libc::minor(m.dev());
        if !m.is_file() || major > 4095 || minor >= 1 << 20 || m.ino() == 0 {
            return Err(io::Error::other("invalid gate file identity"));
        }
        Ok(Self {
            dev: (major << 20) | minor,
            ino: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            links: m.nlink(),
            size: m.len(),
            ctime: (m.ctime(), m.ctime_nsec()),
            mtime: (m.mtime(), m.mtime_nsec()),
        })
    }
}

fn enrolled_actor(status: &[u8], uid: u32, tid: i32) -> Option<u32> {
    let text = String::from_utf8_lossy(status);
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(str::trim)
    };
    let pid: u32 = field("Tgid:")?.parse().ok()?;
    let seen_tid: i32 = field("Pid:")?.parse().ok()?;
    let user = uid.to_string();
    (tid > 1
        && seen_tid == tid
        && pid > 1
        && (1000..60000).contains(&uid)
        && field("Uid:")?
            .split_ascii_whitespace()
            .eq([user.as_str(); 4]))
    .then_some(pid)
}

pub(super) struct Request {
    pub file: File,
    pub opened: Instant,
    pub(super) tid: i32,
}

impl Request {
    pub(super) fn actor(&self, uid: u32) -> io::Result<Option<u32>> {
        if self.tid <= 1 {
            return Ok(None);
        }
        let mut buf = Vec::new();
        File::open(format!("/proc/{}/status", self.tid))?
            .take(4096)
            .read_to_end(&mut buf)?;
        Ok(enrolled_actor(&buf, uid, self.tid))
    }

    pub(super) fn answer(self, group: &Group, deny: bool) -> io::Result<bool> {
        let reply = libc::fanotify_response {
            fd: self.file.as_raw_fd(),
            response: if deny {
                libc::FAN_DENY
            } else {
                libc::FAN_ALLOW
            },
        };
        let size = size_of::<libc::fanotify_response>();
        // SAFETY: this UAPI type is two initialized four-byte words.
        let written = unsafe { libc::write(group.fd.as_raw_fd(), (&raw const reply).cast(), size) };
        if written != size as isize {
            let e = io::Error::last_os_error();
            // A cancelled exec no longer needs a permission decision.
            if written < 0 && e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(io::Error::other("unable to answer gate permission event"));
        }
        Ok(true)
    }
}

impl Group {
    pub(super) fn read(&self) -> Result<Option<Request>> {
        let mut header = std::mem::MaybeUninit::<libc::fanotify_event_metadata>::uninit();
        let size = size_of::<libc::fanotify_event_metadata>();
        let opened = Instant::now();
        // SAFETY: the fanotify group emits one fixed-size metadata record
        // per execution request. No supplemental flags are enabled.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), header.as_mut_ptr().cast(), size) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        if n != size as isize {
            return Err("short fanotify event".into());
        }
        // SAFETY: the entire record was initialized by read.
        let m = unsafe { header.assume_init() };
        if m.vers != libc::FANOTIFY_METADATA_VERSION
            || m.event_len as usize != size
            || m.metadata_len as usize != size
            || m.mask != libc::FAN_OPEN_EXEC_PERM
            || m.fd < 0
        {
            return Err("unexpected fanotify event or queue overflow".into());
        }
        Ok(Some(Request {
            file: File::from(owned(m.fd)?),
            opened,
            tid: m.pid,
        }))
    }
}

#[test]
fn system_and_setid_callers_are_excluded() {
    let status = b"Name:\tfixture\nTgid:\t17\nPid:\t18\nUid:\t1000\t1000\t1000\t1000\n";
    assert_eq!(enrolled_actor(status, 1000, 18), Some(17));
    assert_eq!(enrolled_actor(status, 1000, 17), None);
    assert_eq!(enrolled_actor(status, 1001, 18), None);
    assert_eq!(
        enrolled_actor(b"Tgid: 1\nPid: 1\nUid: 1000 1000 1000 1000\n", 1000, 1),
        None
    );
    assert_eq!(
        enrolled_actor(b"Tgid: 2\nPid: 2\nUid: 0 0 0 0\n", 0, 2),
        None
    );
    assert_eq!(
        enrolled_actor(b"Tgid: 2\nPid: 2\nUid: 1000 0 0 1000\n", 1000, 2),
        None
    );
}

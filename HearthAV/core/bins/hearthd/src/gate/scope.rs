// SPDX-License-Identifier: GPL-2.0-only
//! The only bootstrap privilege is for opening and marking a bounded set
//! of local directories (and bounded subdirectories up to depth 4).
use super::*;
use std::{
    ffi::{CStr, CString},
    fs::File,
    mem::size_of,
    os::{
        fd::FromRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
};

const MAX_SUBDIR_DEPTH: usize = 4;
const MAX_DIRS_PER_UID: usize = 64;
const MAX_TOTAL_DIRS: usize = 256;

pub(super) struct Group {
    pub uid: u32,
    pub mode: Mode,
    pub fd: Option<OwnedFd>,
    pub mount_scoped: bool,
    pub roots: Vec<String>,
    pub root_devs: Vec<u64>,
}

pub(super) fn is_foreign_mount_ns_pair(self_ns: &Path, peer_ns: &Path) -> bool {
    self_ns != peer_ns
}

/// Pure scope check for mount/filesystem-scoped fanotify events (H3).
/// Treats foreign mount-namespace executions whose backing filesystem `st_dev`
/// matches a watched root as in-scope (fail-closed scan instead of `FAN_ALLOW`).
pub(super) fn in_roots_with_mountns(
    path: &Path,
    roots: &[String],
    file_dev: u64,
    root_devs: &[u64],
    foreign_mnt_ns: bool,
) -> bool {
    if path_under_roots(path, roots) {
        return true;
    }
    foreign_mnt_ns && root_devs.contains(&file_dev)
}

fn foreign_mount_ns(tid: i32) -> bool {
    if tid <= 1 {
        return false;
    }
    let (Ok(self_ns), Ok(peer_ns)) = (
        fs::read_link("/proc/self/ns/mnt"),
        fs::read_link(format!("/proc/{tid}/ns/mnt")),
    ) else {
        // Fail closed when mount namespace links cannot be read.
        return true;
    };
    is_foreign_mount_ns_pair(&self_ns, &peer_ns)
}

pub(super) fn path_under_roots(path: &Path, roots: &[String]) -> bool {
    let bytes = path.as_os_str().as_bytes();
    roots.iter().any(|root| {
        let rb = root.as_bytes();
        bytes.starts_with(rb) && matches!(bytes.get(rb.len()), None | Some(b'/'))
    })
}

fn canonical_dir_path(dir: &File, fallback: &str) -> String {
    fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| fallback.to_owned())
}

struct WatchTarget {
    dir: File,
    uid: u32,
    is_root: bool,
    path: Option<String>,
}

pub(super) struct Monitor {
    fd: OwnedFd,
    targets: BTreeMap<i32, WatchTarget>,
}

impl Monitor {
    pub(super) fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    fn watch(
        &mut self,
        dir: &File,
        uid: u32,
        is_root: bool,
        path_str: Option<String>,
    ) -> Result<()> {
        let path = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
        let mask = libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF
            | libc::IN_DELETE
            | libc::IN_UNMOUNT
            | libc::IN_ONLYDIR
            | libc::IN_ATTRIB;
        // SAFETY: the procfs link aliases this live, pinned directory.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        check_dir_metadata(dir, uid)?;
        match self.targets.get_mut(&wd) {
            Some(existing) if existing.uid != uid => {
                return Err("conflicting gate directory owner".into());
            }
            Some(existing) => {
                existing.is_root |= is_root;
                if existing.path.is_none() {
                    existing.path = path_str;
                }
            }
            None => {
                self.targets.insert(
                    wd,
                    WatchTarget {
                        dir: dir.try_clone()?,
                        uid,
                        is_root,
                        path: path_str,
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn drop_uid(&mut self, uid: u32) {
        let stale: Vec<i32> = self
            .targets
            .iter()
            .filter_map(|(&wd, t)| (t.uid == uid).then_some(wd))
            .collect();
        for wd in stale {
            // SAFETY: valid inotify descriptor and active watch descriptor.
            let _ = unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            self.targets.remove(&wd);
        }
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
        monitor.watch(&home, 0, true, Some("/home".into()))?;
        (home, rest)
    } else if let Some(rest) = path.strip_prefix("/var/home/") {
        let var = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .open("/var")?;
        monitor.watch(&var, 0, true, Some("/var".into()))?;
        let home = open_child_dir(&var, "home", false)?;
        monitor.watch(&home, 0, true, Some("/var/home".into()))?;
        (home, rest)
    } else {
        return Err("not in home".into());
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let last = parts.len().saturating_sub(1);
    for (depth, name) in parts.iter().enumerate() {
        // A separately mounted home is fine, but never follow nested mounts
        // into FUSE, remote storage, or a view of unrelated system trees.
        directory = open_child_dir(&directory, name, depth > 0)?;
        let expected_path = (depth == last).then(|| path.to_owned());
        monitor.watch(&directory, uid, true, expected_path)?;
    }
    let pinned = directory.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if (pinned.dev(), pinned.ino()) != (named.dev(), named.ino()) {
        return Err("gate scope changed during enrollment".into());
    }
    Ok(directory)
}

/// Bounded recursive subdirectory discovery under a pinned gate root so
/// 1-level (and up to 4-level) subdirectories cannot evade fanotify marks.
/// Never follows symlinks or crosses mount boundaries (`RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`).
fn collect_subdirs(
    root: &File,
    uid: u32,
    monitor: &mut Monitor,
    out: &mut Vec<File>,
    remaining_host: &mut usize,
) {
    let Ok(start) = root.try_clone() else {
        return;
    };
    let mut queue = VecDeque::from([(start, 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= MAX_SUBDIR_DEPTH || out.len() >= MAX_DIRS_PER_UID || *remaining_host == 0 {
            break;
        }
        let Ok(entries) = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_DIRS_PER_UID || *remaining_host == 0 {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if matches!(name.as_str(), "" | "." | "..") {
                continue;
            }
            let Ok(sub) = open_child_dir(&dir, &name, true) else {
                continue;
            };
            if check_dir_metadata(&sub, uid).is_err() {
                continue;
            }
            if monitor.watch(&sub, uid, false, None).is_err() {
                continue;
            }
            *remaining_host -= 1;
            if depth + 1 < MAX_SUBDIR_DEPTH {
                if let Ok(next) = sub.try_clone() {
                    queue.push_back((next, depth + 1));
                }
            }
            out.push(sub);
        }
    }
}

fn open_fanotify_group() -> io::Result<OwnedFd> {
    // SAFETY: content permission events supply ordinary read-only FDs.
    owned(unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT
                | libc::FAN_REPORT_TID
                | libc::FAN_NONBLOCK
                | libc::FAN_CLOEXEC,
            (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_LARGEFILE) as _,
        )
    })
}

fn try_mark_scope_roots(fd: &OwnedFd, root_dirs: &[File], scope_flag: u32) -> io::Result<()> {
    for directory in root_dirs {
        // SAFETY: a null pathname binds the filesystem/mount mark to the pinned root's
        // underlying superblock (FAN_MARK_FILESYSTEM) or mount (FAN_MARK_MOUNT).
        if unsafe {
            libc::fanotify_mark(
                fd.as_raw_fd(),
                libc::FAN_MARK_ADD | scope_flag,
                libc::FAN_OPEN_EXEC_PERM,
                directory.as_raw_fd(),
                std::ptr::null(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Isolate per-UID enrollment errors so one unprivileged user's tampered or
/// missing directory never disables HearthGate for other users on the host.
/// Uses `FAN_MARK_FILESYSTEM` (falling back to `FAN_MARK_MOUNT`, then per-directory
/// `FAN_MARK_ONLYDIR`) so subdirectories created after startup at any depth are
/// covered without needing post-drop `fanotify_mark` calls (RV-B-07).
/// Fail open on any fatal error: closing a fanotify group releases pending waits.
pub(super) fn prepare(config: &Config) -> Result<(Monitor, Vec<Group>, BTreeSet<u32>)> {
    // SAFETY: only constant inotify flags and no pointers.
    let mut monitor = Monitor {
        fd: owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?,
        targets: BTreeMap::new(),
    };
    let mut pins = Vec::new();
    let mut degraded = BTreeSet::new();
    let mut remaining_host = MAX_TOTAL_DIRS;
    for (&uid, scope) in &config.scopes {
        let mut root_dirs = Vec::new();
        let mut roots = BTreeSet::new();
        let mut uid_failed = false;
        for path in &scope.paths {
            match pin(path, uid, &mut monitor) {
                Ok(dir) => {
                    remaining_host = remaining_host.saturating_sub(1);
                    roots.insert(path.clone());
                    roots.insert(canonical_dir_path(&dir, path));
                    root_dirs.push(dir);
                }
                Err(err) => {
                    eprintln!("HearthGate scope degraded: {err}");
                    uid_failed = true;
                    break;
                }
            }
        }
        if uid_failed {
            monitor.drop_uid(uid);
            degraded.insert(uid);
        } else {
            pins.push((uid, scope.mode, root_dirs, roots.into_iter().collect::<Vec<_>>()));
        }
    }
    let mut groups = Vec::new();
    for (uid, mode, root_dirs, roots) in pins {
        let mut group_fd = None;
        let mut mount_scoped = false;
        let mut fallback_needed = false;

        // Prefer FAN_MARK_FILESYSTEM (works across ProtectHome=read-only / ProtectSystem=strict
        // private mount namespaces), then FAN_MARK_MOUNT, so every subdirectory created after
        // startup is covered with zero post-drop fanotify_mark calls (RV-B-07).
        for scope_flag in [libc::FAN_MARK_FILESYSTEM, libc::FAN_MARK_MOUNT] {
            let fd = open_fanotify_group()?;
            match try_mark_scope_roots(&fd, &root_dirs, scope_flag) {
                Ok(()) => {
                    group_fd = Some(fd);
                    mount_scoped = true;
                    break;
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EPERM | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    fallback_needed = true;
                }
                Err(err) => {
                    eprintln!("HearthGate fanotify scope mark degraded: {err}");
                    fallback_needed = false;
                    break;
                }
            }
        }

        if group_fd.is_none() && fallback_needed {
            let fd = open_fanotify_group()?;
            let mut directories = Vec::new();
            for dir in &root_dirs {
                collect_subdirs(dir, uid, &mut monitor, &mut directories, &mut remaining_host);
            }
            let mut marked_ok = true;
            for directory in directories.iter().chain(root_dirs.iter()) {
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
                    let err = io::Error::last_os_error();
                    eprintln!("HearthGate fanotify mark degraded: {err}");
                    marked_ok = false;
                    break;
                }
            }
            if marked_ok {
                group_fd = Some(fd);
            }
        }

        if let Some(fd) = group_fd {
            let mut devs = BTreeSet::new();
            for dir in &root_dirs {
                if let Ok(m) = dir.metadata() {
                    devs.insert(m.dev());
                }
            }
            groups.push(Group {
                uid,
                mode,
                fd: Some(fd),
                mount_scoped,
                roots,
                root_devs: devs.into_iter().collect(),
            });
        } else {
            monitor.drop_uid(uid);
            degraded.insert(uid);
        }
    }
    if groups.is_empty() {
        return Err("no valid gate scopes could be enrolled".into());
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
    Ok((monitor, groups, degraded))
}

fn verify_target(target: &WatchTarget) -> bool {
    if check_dir_metadata(&target.dir, target.uid).is_err() {
        return false;
    }
    let Ok(pinned) = target.dir.metadata() else {
        return false;
    };
    if pinned.nlink() == 0 {
        return false;
    }
    if let Some(path) = &target.path {
        let Ok(linked) = fs::read_link(format!("/proc/self/fd/{}", target.dir.as_raw_fd())) else {
            return false;
        };
        if linked.as_os_str().to_string_lossy().ends_with(" (deleted)")
            || linked != *path
        {
            return false;
        }
    }
    true
}

fn revalidate_all_targets(monitor: &mut Monitor) -> Result<BTreeSet<u32>> {
    let mut degraded = BTreeSet::new();
    let mut prune_wds = Vec::new();
    for (&wd, target) in &monitor.targets {
        if target.uid == 0 {
            if !verify_target(target) {
                return Err("system gate ancestor changed during inotify overflow".into());
            }
            continue;
        }
        if target.is_root {
            if !verify_target(target) {
                degraded.insert(target.uid);
            }
        } else {
            let deleted = !target.dir.metadata().is_ok_and(|m| m.nlink() > 0);
            if deleted {
                prune_wds.push(wd);
            } else if check_dir_metadata(&target.dir, target.uid).is_err() {
                degraded.insert(target.uid);
            }
        }
    }
    for wd in prune_wds {
        // SAFETY: valid inotify descriptor and watch descriptor.
        let _ = unsafe { libc::inotify_rm_watch(monitor.fd.as_raw_fd(), wd) };
        monitor.targets.remove(&wd);
    }
    Ok(degraded)
}

/// Isolate per-UID inotify anomalies (moved/deleted/world-writable scope) instead
/// of killing hearth-gate.service host-wide and tripping StartLimitBurst=5.
/// Handle IN_Q_OVERFLOW by re-verifying all pinned descriptors in-place.
pub(super) fn stable(monitor: &mut Monitor) -> Result<BTreeSet<u32>> {
    let mut buf = [0u8; 4096];
    // SAFETY: the kernel writes at most this initialized buffer.
    let n = unsafe { libc::read(monitor.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
        return Ok(BTreeSet::new());
    }
    let mut records = buf.get(..usize::try_from(n)?).ok_or("inotify framing")?;
    let mut degraded = BTreeSet::new();
    let mut overflowed = false;
    let mut child_dir_deleted = false;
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
        if event.mask & libc::IN_Q_OVERFLOW != 0 {
            overflowed = true;
            records = rest.get(event.len as usize..).ok_or("inotify body")?;
            continue;
        }
        if event.mask & libc::IN_DELETE != 0 {
            // Regular file deletions inside a watched directory are benign.
            // Subdirectory deletions cannot fire IN_DELETE_SELF while WatchTarget
            // pins the child fd, so check for unlinked targets after draining.
            if event.mask & libc::IN_ISDIR != 0 {
                child_dir_deleted = true;
            }
            records = rest.get(event.len as usize..).ok_or("inotify body")?;
            continue;
        }
        if event.mask & !(libc::IN_ATTRIB | libc::IN_ISDIR) != 0 {
            if let Some(target) = monitor.targets.get(&event.wd) {
                let uid = target.uid;
                let is_root = target.is_root;
                if uid == 0 {
                    return Err("system gate directory moved, changed, or unmounted".into());
                }
                if !is_root
                    && event.mask & (libc::IN_DELETE_SELF | libc::IN_IGNORED | libc::IN_MOVE_SELF)
                        != 0
                {
                    // Normal user deletion/move of a subdirectory under a watched root.
                    let _ = unsafe { libc::inotify_rm_watch(monitor.fd.as_raw_fd(), event.wd) };
                    monitor.targets.remove(&event.wd);
                } else {
                    degraded.insert(uid);
                }
            }
            records = rest.get(event.len as usize..).ok_or("inotify body")?;
            continue;
        }
        if event.len == 0 {
            if let Some(target) = monitor.targets.get(&event.wd) {
                let uid = target.uid;
                let is_root = target.is_root;
                let unlinked = !target.dir.metadata().is_ok_and(|m| m.nlink() > 0);
                if unlinked {
                    if uid == 0 {
                        return Err("system gate directory unlinked".into());
                    }
                    if !is_root {
                        // Release the watch and pinned fd so deleted user subdirs do not leak fds.
                        let _ = unsafe { libc::inotify_rm_watch(monitor.fd.as_raw_fd(), event.wd) };
                        monitor.targets.remove(&event.wd);
                    } else {
                        degraded.insert(uid);
                    }
                } else if check_dir_metadata(&target.dir, uid).is_err() {
                    if uid == 0 {
                        return Err("system gate directory metadata became unsafe".into());
                    }
                    degraded.insert(uid);
                }
            }
        }
        // Ignore chmod/attrib of an individual child (not the watched directory).
        records = rest.get(event.len as usize..).ok_or("inotify body")?;
    }
    if child_dir_deleted {
        let mut prune_wds = Vec::new();
        for (&wd, target) in &monitor.targets {
            if !target.dir.metadata().is_ok_and(|m| m.nlink() > 0) {
                if target.uid == 0 {
                    return Err("system gate directory removed".into());
                }
                if target.is_root {
                    degraded.insert(target.uid);
                } else {
                    prune_wds.push(wd);
                }
            }
        }
        for wd in prune_wds {
            // SAFETY: valid inotify descriptor and active watch descriptor.
            let _ = unsafe { libc::inotify_rm_watch(monitor.fd.as_raw_fd(), wd) };
            monitor.targets.remove(&wd);
        }
    }
    if overflowed {
        degraded.extend(revalidate_all_targets(monitor)?);
    }
    Ok(degraded)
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
        && hearth_abi::is_user_uid(uid)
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

/// Returns `true` only when a live absolute path seen inside a foreign mount
/// namespace resolves to the exact same `(dev, ino)` in `hearth-gate`'s own
/// mount namespace (confirming it is an unmasked host file safe to fast-allow).
fn foreign_path_is_unmasked_host(
    path: &Path,
    file_dev: u64,
    file_ino: u64,
    is_live_abs: bool,
) -> bool {
    is_live_abs
        && fs::metadata(path).is_ok_and(|m| m.dev() == file_dev && m.ino() == file_ino)
}

impl Request {
    pub(super) fn in_roots(&self, roots: &[String], root_devs: &[u64]) -> io::Result<bool> {
        match fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd())) {
            Ok(path) => {
                if path_under_roots(&path, roots) {
                    return Ok(true);
                }
                let foreign = foreign_mount_ns(self.tid);
                if !foreign {
                    return Ok(false);
                }
                let f_meta = self.file.metadata()?;
                let is_live_abs = path.is_absolute()
                    && !path.as_os_str().as_bytes().ends_with(b" (deleted)");
                if foreign_path_is_unmasked_host(&path, f_meta.dev(), f_meta.ino(), is_live_abs) {
                    return Ok(false);
                }
                Ok(in_roots_with_mountns(
                    &path,
                    roots,
                    f_meta.dev(),
                    root_devs,
                    true,
                ))
            }
            Err(err) => {
                if foreign_mount_ns(self.tid) {
                    if let Ok(meta) = self.file.metadata() {
                        if root_devs.contains(&meta.dev()) {
                            return Ok(true);
                        }
                    }
                }
                Err(err)
            }
        }
    }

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
        let Some(group_fd) = group.fd.as_ref() else {
            return Ok(false);
        };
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
        let written = unsafe { libc::write(group_fd.as_raw_fd(), (&raw const reply).cast(), size) };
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
        let Some(group_fd) = self.fd.as_ref() else {
            return Ok(None);
        };
        let mut header = std::mem::MaybeUninit::<libc::fanotify_event_metadata>::uninit();
        let size = size_of::<libc::fanotify_event_metadata>();
        let opened = Instant::now();
        // SAFETY: the fanotify group emits one fixed-size metadata record
        // per execution request. No supplemental flags are enabled.
        let n = unsafe { libc::read(group_fd.as_raw_fd(), header.as_mut_ptr().cast(), size) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        if n != size as isize {
            return Err("short fanotify event".into());
        }
        // SAFETY: the entire record was initialized by read.
        let m = unsafe { header.assume_init() };
        let event_file = (m.fd >= 0).then(|| owned(m.fd)).transpose()?;
        if m.vers != libc::FANOTIFY_METADATA_VERSION
            || m.event_len as usize != size
            || m.metadata_len as usize != size
            || m.mask != libc::FAN_OPEN_EXEC_PERM
        {
            return Err("unexpected fanotify event or queue overflow".into());
        }
        let Some(file_fd) = event_file else {
            return Err("unexpected fanotify event or queue overflow".into());
        };
        Ok(Some(Request {
            file: File::from(file_fd),
            opened,
            tid: m.pid,
        }))
    }
}

#[cfg(test)]
pub(super) fn test_empty_monitor() -> Result<Monitor> {
    // SAFETY: only constant inotify flags and no pointers.
    Ok(Monitor {
        fd: owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?,
        targets: BTreeMap::new(),
    })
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

#[cfg(test)]
mod v2_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn v2_039_collect_subdirs_discovers_nested_dirs_and_skips_symlinks() -> Result<()> {
        let base = std::env::temp_dir().join(format!(
            "hearth-gate-subdirs-{}-{}",
            std::process::id(),
            now()
        ));
        fs::create_dir_all(base.join("a/b/c/d/too-deep"))?;
        std::os::unix::fs::symlink(base.join("a"), base.join("sym-a"))?;
        // Ensure owner-only permissions (0700) so check_dir_metadata succeeds on any umask.
        for rel in ["", "a", "a/b", "a/b/c", "a/b/c/d", "a/b/c/d/too-deep"] {
            let p = if rel.is_empty() {
                base.clone()
            } else {
                base.join(rel)
            };
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let root_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&base)?;
        let mut monitor = Monitor {
            fd: owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?,
            targets: BTreeMap::new(),
        };
        let mut discovered = Vec::new();
        let mut budget = MAX_TOTAL_DIRS;
        collect_subdirs(&root_file, uid, &mut monitor, &mut discovered, &mut budget);
        // Should find a, a/b, a/b/c, a/b/c/d (depth 1..=4), NOT too-deep (depth 5) or sym-a.
        assert_eq!(discovered.len(), 4);
        assert_eq!(monitor.targets.len(), 4);
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn v2_040_stable_isolates_per_uid_scope_tampering_and_revalidates_in_place() -> Result<()> {
        let base = std::env::temp_dir().join(format!(
            "hearth-gate-isolate-{}-{}",
            std::process::id(),
            now()
        ));
        let root_a = base.join("root-a");
        let sub_a = root_a.join("sub");
        let root_b = base.join("root-b");
        fs::create_dir_all(&sub_a)?;
        fs::create_dir_all(&root_b)?;
        for p in [&base, &root_a, &sub_a, &root_b] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let open_dir = |p: &Path| -> io::Result<File> {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(p)
        };
        let mut monitor = Monitor {
            fd: owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?,
            targets: BTreeMap::new(),
        };
        monitor.watch(&open_dir(&root_a)?, uid, true, Some(root_a.to_string_lossy().into_owned()))?;
        monitor.watch(&open_dir(&sub_a)?, uid, false, None)?;
        monitor.watch(&open_dir(&root_b)?, uid, true, Some(root_b.to_string_lossy().into_owned()))?;
        assert_eq!(monitor.targets.len(), 3);

        // 1. Deleting a discovered subdirectory must NOT degrade uid or crash hearth-gate.
        fs::remove_dir(&sub_a)?;
        let degraded = stable(&mut monitor)?;
        assert!(degraded.is_empty());
        assert_eq!(monitor.targets.len(), 2);

        // 2. Moving a root scope degrades ONLY that uid without returning Err!
        let moved = base.join("moved-a");
        fs::rename(&root_a, &moved)?;
        let degraded = stable(&mut monitor)?;
        assert!(degraded.contains(&uid));

        // 3. Revalidation catches moved root_a while root_b remains intact.
        let revalidated = revalidate_all_targets(&mut monitor)?;
        assert!(revalidated.contains(&uid));
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn rv_b_07_path_under_roots_matches_nested_subdirs_and_rejects_sibling_prefixes() {
        let roots = vec![
            "/home/alice/Downloads".to_owned(),
            "/var/home/alice/Desktop".to_owned(),
        ];
        assert!(path_under_roots(
            Path::new("/home/alice/Downloads/payload.bin"),
            &roots
        ));
        assert!(path_under_roots(
            Path::new("/home/alice/Downloads/new_sub/a/b/c/d/e/deep.bin"),
            &roots
        ));
        assert!(path_under_roots(
            Path::new("/home/alice/Downloads/sub/evil (deleted)"),
            &roots
        ));
        assert!(path_under_roots(
            Path::new("/var/home/alice/Desktop/drop/run.sh"),
            &roots
        ));
        // Sibling prefix and system paths MUST NOT match!
        assert!(!path_under_roots(
            Path::new("/home/alice/Downloads2/payload.bin"),
            &roots
        ));
        assert!(!path_under_roots(
            Path::new("/home/alice/Documents/file"),
            &roots
        ));
        assert!(!path_under_roots(Path::new("/usr/bin/ls"), &roots));
    }

    #[test]
    fn h3_foreign_mount_ns_on_watched_dev_is_in_scope() {
        let roots = vec!["/home/alice/Downloads".to_owned()];
        let watched_dev = 64513u64;
        let other_dev = 64514u64;
        assert!(!is_foreign_mount_ns_pair(
            Path::new("mnt:[4026531840]"),
            Path::new("mnt:[4026531840]")
        ));
        assert!(is_foreign_mount_ns_pair(
            Path::new("mnt:[4026531840]"),
            Path::new("mnt:[4026532999]")
        ));
        // Same mountns + outside root => fast-allow (false).
        assert!(!in_roots_with_mountns(
            Path::new("/home/alice/Downloads2/benign.bin"),
            &roots,
            watched_dev,
            &[watched_dev],
            false
        ));
        // Foreign mountns + path outside roots + watched st_dev => fail-closed scan (true)!
        assert!(in_roots_with_mountns(
            Path::new("/pivot/payload.bin"),
            &roots,
            watched_dev,
            &[watched_dev],
            true
        ));
        // Foreign mountns + unrelated filesystem st_dev => fast-allow (false).
        assert!(!in_roots_with_mountns(
            Path::new("/usr/bin/ls"),
            &roots,
            other_dev,
            &[watched_dev],
            true
        ));
    }

    #[test]
    fn foreign_mount_ns_masks_host_path_check() -> Result<()> {
        let base = std::env::temp_dir().join(format!(
            "hearth-gate-foreign-mask-{}-{}",
            std::process::id(),
            now()
        ));
        fs::create_dir_all(&base)?;
        let host_bin = base.join("host_bin");
        fs::write(&host_bin, b"ok")?;
        let meta = fs::metadata(&host_bin)?;
        let roots = vec!["/home/alice/Downloads".to_owned()];

        let resolve = |path: &Path, dev: u64, ino: u64| -> bool {
            let is_live_abs =
                path.is_absolute() && !path.as_os_str().as_bytes().ends_with(b" (deleted)");
            if foreign_path_is_unmasked_host(path, dev, ino, is_live_abs) {
                return false;
            }
            in_roots_with_mountns(path, &roots, dev, &[meta.dev()], true)
        };

        // (a) Unmasked host binary with matching (dev, ino) => fast-allow (false).
        assert!(foreign_path_is_unmasked_host(
            &host_bin,
            meta.dev(),
            meta.ino(),
            true
        ));
        assert!(!resolve(&host_bin, meta.dev(), meta.ino()));

        // (b) Masked/replaced path with mismatched (dev, ino) => falls through (true on watched dev).
        assert!(!foreign_path_is_unmasked_host(
            &host_bin,
            meta.dev(),
            meta.ino().wrapping_add(1),
            true
        ));
        assert!(resolve(&host_bin, meta.dev(), meta.ino().wrapping_add(1)));

        // (c) Deleted path => helper returns false (falls through to in_roots_with_mountns).
        assert!(!foreign_path_is_unmasked_host(
            &host_bin,
            meta.dev(),
            meta.ino(),
            false
        ));
        let deleted = std::path::PathBuf::from(format!("{} (deleted)", host_bin.display()));
        assert!(resolve(&deleted, meta.dev(), meta.ino()));

        // (d) Nonexistent path in host ns => helper returns false (falls through).
        let missing = base.join("no_such_host_bin");
        assert!(!foreign_path_is_unmasked_host(
            &missing,
            meta.dev(),
            meta.ino(),
            true
        ));
        assert!(resolve(&missing, meta.dev(), meta.ino()));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

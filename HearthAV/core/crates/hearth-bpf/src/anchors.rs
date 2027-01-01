// SPDX-License-Identifier: GPL-2.0-only
//! Trusted, descriptor-relative classification anchors. No account process
//! supplies a pathname, inode number or file descriptor to the service.
use crate::wire::bad;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Error, Read, Result},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};

const DIR: i32 = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const PASSWD_LIMIT: u64 = 4 * 1024 * 1024;
pub type Settings = [u8; 120];

fn child(parent: &File, name: &str) -> Result<File> {
    if matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(bad("invalid anchor component"));
    }
    let c = CString::new(name).map_err(|_| bad("invalid anchor name"))?;
    // SAFETY: parent and c outlive the call, DIR never creates files, and a
    // nonnegative return is a fresh descriptor owned solely by the File.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), c.as_ptr(), DIR) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct Anchor {
    id: [u8; 16],
    dir: File,
}
impl Anchor {
    fn checked(dir: File, uid: u32) -> Result<Self> {
        let st = dir.metadata()?;
        if !st.is_dir()
            || st.uid() != uid
            || (st.mode() & 0o002 != 0)
            || (uid == 0 && st.mode() & 0o022 != 0)
        {
            return Err(bad("untrusted anchor directory"));
        }
        let id = super::live::identity(st.dev(), st.ino())?;
        Ok(Self { id, dir })
    }

    // All ancestors of an account root are administrator-controlled. This
    // prevents swapping an intermediate directory with a same-name decoy.
    fn open(path: &str, owner: u32) -> Result<Self> {
        let path = path
            .strip_prefix('/')
            .ok_or_else(|| bad("relative anchor"))?;
        let mut components = path.split('/').peekable();
        let root = OpenOptions::new().read(true).custom_flags(DIR).open("/")?;
        let mut dir = Self::checked(root, 0)?;
        while let Some(name) = components.next() {
            let uid = if components.peek().is_none() {
                owner
            } else {
                0
            };
            dir = Self::checked(child(&dir.dir, name)?, uid)?;
        }
        Ok(dir)
    }

    fn subdir(&self, name: &str, owner: u32) -> Result<Self> {
        Self::checked(child(&self.dir, name)?, owner)
    }

    fn subdir_nonworld(&self, name: &str, owner: u32) -> Result<Self> {
        let sub = self.subdir(name, owner)?;
        let st = sub.dir.metadata()?;
        if st.mode() & 0o002 != 0 {
            return Err(bad("world-writable user anchor directory"));
        }
        Ok(sub)
    }

    fn user_subpath(&self, components: &[&str], owner: u32) -> Result<Self> {
        let mut iter = components.iter();
        let Some(&first) = iter.next() else {
            return Err(bad("empty user subpath"));
        };
        let mut cur = self.subdir_nonworld(first, owner)?;
        for &comp in iter {
            cur = cur.subdir_nonworld(comp, owner)?;
        }
        Ok(cur)
    }

    fn pin(self, slot: &mut [u8; 16], pins: &mut Vec<File>) {
        *slot = self.id;
        pins.push(self.dir);
    }
}

fn primary_gid_for(passwd: &str, uid: u32) -> Option<u32> {
    let mut gid = None;
    for row in passwd.lines() {
        let mut fields = row.split(':');
        if fields.nth(2).and_then(|v| v.parse::<u32>().ok()) != Some(uid) {
            continue;
        }
        let g = fields.next().and_then(|v| v.parse::<u32>().ok())?;
        if gid.is_some() {
            return None;
        }
        gid = Some(g);
    }
    gid.or_else(|| {
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
            .ok()
            .flatten()
            .map(|u| u.gid.as_raw())
    })
}

fn read_root_table(path: &str) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let st = file.metadata()?;
    if !st.is_file() || st.uid() != 0 || st.mode() & 0o022 != 0 || st.len() > PASSWD_LIMIT {
        return Err(bad("untrusted local account database"));
    }
    let mut text = String::new();
    if file.take(PASSWD_LIMIT + 1).read_to_string(&mut text)? as u64 > PASSWD_LIMIT {
        return Err(bad("oversize local account database"));
    }
    Ok(text)
}

fn is_private_upg_gid(passwd: &str, group_text: &str, uid: u32, gid: u32) -> bool {
    // Reject well-known shared system groups (e.g., users=100, staff=50, root=0)
    // and fail closed whenever /etc/group could not be read cleanly.
    if gid < 1000 || group_text.is_empty() {
        return false;
    }
    let mut username = None;
    for row in passwd.lines() {
        let mut fields = row.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        let _pw = fields.next();
        let Some(row_uid) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let Some(row_gid) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        if row_uid == uid {
            if username.is_some() || name.is_empty() {
                return false;
            }
            username = Some(name);
        } else if row_gid == gid {
            // Another local account shares this primary GID; never treat it as a private UPG.
            return false;
        }
    }
    let Some(username) = username else {
        return false;
    };
    // Scan ALL /etc/group rows for gid: require at least one match, exact group name == username,
    // and zero foreign supplementary members across every matching line.
    let mut matched = false;
    for row in group_text.lines() {
        let mut fields = row.split(':');
        let Some(gname) = fields.next() else {
            continue;
        };
        let _pw = fields.next();
        if fields.next().and_then(|v| v.parse::<u32>().ok()) != Some(gid) {
            continue;
        }
        matched = true;
        if gname != username {
            return false;
        }
        let members = fields.next().unwrap_or("");
        if members
            .split(',')
            .filter(|m| !m.is_empty())
            .any(|m| m != username)
        {
            return false;
        }
    }
    matched
}

fn user_mode_safe(mode: u32, expected_uid: u32, file_gid: u32, primary_gid: Option<u32>) -> bool {
    if mode & 0o002 != 0 {
        return false;
    }
    if expected_uid == 0 {
        return mode & 0o022 == 0;
    }
    // Permit standard User Private Group (UPG, umask 0002 -> 0775/0664) ONLY when
    // primary_gid has been verified as a private non-shared group for this UID.
    (mode & 0o020 == 0) || primary_gid == Some(file_gid)
}

pub const PROTECT_FULL: u32 = 1;
pub const PROTECT_RENAME_ONLY: u32 = 2;

fn save_guarded_file(
    ids: &mut Vec<([u8; 16], u32)>,
    pins: &mut Vec<File>,
    file: File,
    expected_uid: u32,
    primary_gid: Option<u32>,
    limit: usize,
    flag: u32,
) -> Result<bool> {
    let st = file.metadata()?;
    if st.uid() != expected_uid
        || !user_mode_safe(st.mode(), expected_uid, st.gid(), primary_gid)
        || (!st.is_dir() && !st.is_file())
    {
        return Err(bad("untrusted protected deployment object"));
    }
    let ident = super::live::identity(st.dev(), st.ino())?;
    if let Some((_, existing)) = ids.iter_mut().find(|(id, _)| *id == ident) {
        if flag == PROTECT_FULL {
            *existing = PROTECT_FULL;
        }
        return Ok(false);
    }
    if ids.len() >= limit {
        return Err(bad("too many protected deployment objects"));
    }
    ids.push((ident, flag));
    pins.push(file);
    Ok(true)
}

fn desktop_entry_priority(name: &str) -> u8 {
    if matches!(
        name,
        "hearthav" | "hearth-engine" | "hearth-shield" | "system" | "__pycache__"
    ) {
        0
    } else if name.ends_with(".py") {
        1
    } else {
        2
    }
}

fn pin_user_guarded_tree(
    home: &Anchor,
    uid: u32,
    primary_gid: Option<u32>,
    ids: &mut Vec<([u8; 16], u32)>,
    pins: &mut Vec<File>,
    user_budget: usize,
    global_limit: usize,
) -> usize {
    if user_budget == 0 {
        return 0;
    }
    let mut used = 0usize;
    let try_save_flag = |ids: &mut Vec<([u8; 16], u32)>,
                         pins: &mut Vec<File>,
                         used: &mut usize,
                         file: File,
                         flag: u32| {
        if *used >= user_budget || ids.len() >= global_limit {
            return;
        }
        if let Ok(true) =
            save_guarded_file(ids, pins, file, uid, primary_gid, global_limit, flag)
        {
            *used += 1;
        }
    };
    let try_save = |ids: &mut Vec<([u8; 16], u32)>,
                    pins: &mut Vec<File>,
                    used: &mut usize,
                    file: File| {
        try_save_flag(ids, pins, used, file, PROTECT_FULL);
    };
    // Priority 0: ancestor directories pinned rename/rmdir-only so attackers cannot
    // swap ~/.local, ~/.local/share, ~/.config, ~/.config/systemd, or ~/.config/systemd/user
    // while keeping normal file_open and child creation working inside them.
    for ancestor in [
        &[".local"][..],
        &[".local", "share"][..],
        &[".config"][..],
        &[".config", "systemd"][..],
        &[".config", "systemd", "user"][..],
        &[".cache"][..],
        &[".cache", "hearthav-installer"][..],
    ] {
        if used >= user_budget || ids.len() >= global_limit {
            break;
        }
        if let Ok(dir) = home.user_subpath(ancestor, uid) {
            try_save_flag(ids, pins, &mut used, dir.dir, PROTECT_RENAME_ONLY);
        }
    }
    // Priority 1: desktop runtime directory, user systemd service, and post-reboot activator.
    let desktop_dir = home
        .user_subpath(&[".local", "share", "hearthav-desktop"], uid)
        .ok();
    if let Some(ref desk) = desktop_dir {
        if let Ok(dup) = desk.dir.try_clone() {
            try_save(ids, pins, &mut used, dup);
        }
    }
    for (parents, leaf) in [
        (&[".config", "systemd", "user"][..], "hearthav-desktop.service"),
        (&[".cache", "hearthav-installer"][..], "activate-bpf-lsm.sh"),
    ] {
        if used >= user_budget || ids.len() >= global_limit {
            break;
        }
        if let Ok(dir) = home.user_subpath(parents, uid) {
            if let Ok(f) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(format!("/proc/self/fd/{}/{leaf}", dir.dir.as_raw_fd()))
            {
                try_save(ids, pins, &mut used, f);
            }
        }
    }
    // Priority 2: bounded recursive walk of hearthav-desktop/ (prioritizing executables,
    // __pycache__ dir inode itself, *.py, and system/ before alphabetical decoys) up to depth 3.
    // Core items (priority <= 1) are pinned first; pre-existing files inside __pycache__
    // (hardlinked st_nlink > 1 first, closing external-hardlink Tier 4 write bypasses) are
    // pinned next; low-priority files (priority >= 2) consume only leftover budget.
    if let Some(desk) = desktop_dir {
        let mut stack: Vec<(File, usize)> = vec![(desk.dir, 3)];
        let mut pycache_dirs: Vec<File> = Vec::new();
        let mut hardlink_files: Vec<File> = Vec::new();
        let mut priority1_files: Vec<File> = Vec::new();
        let mut low_priority_files: Vec<File> = Vec::new();
        while let Some((dir_fd, depth)) = stack.pop() {
            if used >= user_budget || ids.len() >= global_limit {
                break;
            }
            let dir_proc = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
            let Ok(entries) = std::fs::read_dir(&dir_proc) else {
                continue;
            };
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !matches!(n.as_str(), "" | "." | "..") && !n.contains('/'))
                .collect();
            names.sort_by(|a, b| desktop_entry_priority(a).cmp(&desktop_entry_priority(b)).then_with(|| a.cmp(b)));
            for name_str in names {
                if used >= user_budget || ids.len() >= global_limit {
                    break;
                }
                let path_fd = format!("{dir_proc}/{name_str}");
                let Ok(f) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(&path_fd)
                else {
                    continue;
                };
                let Ok(st) = f.metadata() else {
                    continue;
                };
                if st.is_file() {
                    if st.nlink() > 1 {
                        if hardlink_files.len() < user_budget {
                            hardlink_files.push(f);
                        }
                    } else if desktop_entry_priority(&name_str) <= 1 {
                        if priority1_files.len() < user_budget {
                            priority1_files.push(f);
                        }
                    } else if low_priority_files.len() < user_budget {
                        low_priority_files.push(f);
                    }
                } else if st.is_dir()
                    && depth > 0
                    && st.uid() == uid
                    && user_mode_safe(st.mode(), uid, st.gid(), primary_gid)
                {
                    if let Ok(dup) = f.try_clone() {
                        try_save(ids, pins, &mut used, dup);
                    }
                    if name_str == "__pycache__" {
                        pycache_dirs.push(f);
                    } else {
                        stack.push((f, depth - 1));
                    }
                }
            }
        }
        // Pin pre-existing regular files inside __pycache__ dirs (hardlinks st_nlink > 1 first)
        // so external hardlink aliases cannot bypass self.bpf.c's 1-hop d_parent check.
        let mut pycache_hardlinks: Vec<File> = Vec::new();
        let mut pycache_regular: Vec<File> = Vec::new();
        for pc_dir in pycache_dirs {
            let pc_proc = format!("/proc/self/fd/{}", pc_dir.as_raw_fd());
            let Ok(entries) = std::fs::read_dir(&pc_proc) else {
                continue;
            };
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !matches!(n.as_str(), "" | "." | "..") && !n.contains('/'))
                .collect();
            names.sort();
            for name_str in names {
                let path_fd = format!("{pc_proc}/{name_str}");
                let Ok(f) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(&path_fd)
                else {
                    continue;
                };
                let Ok(st) = f.metadata() else {
                    continue;
                };
                if st.is_file() {
                    if st.nlink() > 1 {
                        if pycache_hardlinks.len() < user_budget {
                            pycache_hardlinks.push(f);
                        }
                    } else if pycache_regular.len() < user_budget {
                        pycache_regular.push(f);
                    }
                }
            }
        }
        for f in hardlink_files
            .into_iter()
            .chain(pycache_hardlinks)
            .chain(priority1_files)
            .chain(pycache_regular)
            .chain(low_priority_files)
        {
            if used >= user_budget || ids.len() >= global_limit {
                break;
            }
            try_save(ids, pins, &mut used, f);
        }
    }
    used
}

#[derive(Debug, Eq, PartialEq)]
enum LocalHome<'a> {
    Found(&'a str),
    Missing,
    Ambiguous,
}

// Match one local account. Concurrent replacement of passwd cannot change
// the file while it is being read. Duplicate uid entries are ambiguous.
fn local_home_for(passwd: &str, uid: u32) -> LocalHome<'_> {
    let mut home = None;
    for row in passwd.lines() {
        let mut fields = row.split(':');
        if fields.nth(2).and_then(|v| v.parse::<u32>().ok()) != Some(uid) {
            continue;
        }
        let Some(path) = fields.nth(2) else {
            return LocalHome::Ambiguous;
        };
        if fields.next().is_none()
            || fields.next().is_some()
            || home.is_some()
            || path.len() >= libc::PATH_MAX as usize
        {
            return LocalHome::Ambiguous;
        }
        home = Some(path);
    }
    match home {
        Some(path) => LocalHome::Found(path),
        None => LocalHome::Missing,
    }
}

#[cfg(test)]
fn home_for(passwd: &str, uid: u32) -> Option<&str> {
    match local_home_for(passwd, uid) {
        LocalHome::Found(path) => Some(path),
        LocalHome::Missing | LocalHome::Ambiguous => None,
    }
}

fn valid_nss_home(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && path.len() < libc::PATH_MAX as usize
        && !path.as_bytes().contains(&0)
}

fn nss_home_for(uid: u32) -> Option<String> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    if user.uid.as_raw() != uid {
        return None;
    }
    let path = user.dir.to_str()?;
    valid_nss_home(path).then(|| path.to_owned())
}

fn resolve_home_with<F>(passwd: &str, uid: u32, nss: F) -> Option<String>
where
    F: FnOnce(u32) -> Option<String>,
{
    match local_home_for(passwd, uid) {
        LocalHome::Found(path) => Some(path.to_owned()),
        LocalHome::Ambiguous => None,
        // Support NSS-backed accounts (systemd-homed, SSSD/LDAP/AD) when
        // /etc/passwd has no entry; Anchor::open still validates every path
        // component's ownership and O_NOFOLLOW invariants before pinning.
        LocalHome::Missing => nss(uid).filter(|p| valid_nss_home(p)),
    }
}

pub struct Anchors {
    passwd: String,
    system: [[u8; 16]; 3],
    pins: Vec<File>,
}
impl Anchors {
    pub fn open() -> Result<Self> {
        let mut pins = vec![];
        let mut system = [[0; 16]; 3];
        Anchor::open("/etc", 0)?.pin(&mut system[0], &mut pins);
        Anchor::open("/usr", 0)?.pin(&mut system[2], &mut pins);
        if let Ok(spool) = Anchor::open("/var/spool", 0) {
            spool.pin(&mut system[1], &mut pins);
        }
        let passwd = read_root_table("/etc/passwd")?;
        Ok(Self {
            passwd,
            system,
            pins,
        })
    }

    pub fn account(&mut self, uid: u32) -> (Settings, Option<String>) {
        let mut slots = [[0u8; 16]; 7];
        slots[1..4].copy_from_slice(&self.system);
        let home = resolve_home_with(&self.passwd, uid, nss_home_for).and_then(|path| {
            let home = Anchor::open(&path, uid).ok()?;
            // The final home descriptor needs no search permission. With a
            // private 0700 home the BPF walk still classifies by child name.
            for (name, slot) in [("Documents", 4), ("Downloads", 5)] {
                if let Ok(child) = home.subdir(name, uid) {
                    child.pin(&mut slots[slot], &mut self.pins);
                }
            }
            home.pin(&mut slots[0], &mut self.pins);
            Some(path)
        });
        if let Ok(dir) = Anchor::open(&format!("/srv/hearthav/{uid}/Downloads"), uid) {
            dir.pin(&mut slots[6], &mut self.pins);
        }
        let mut cfg = [0; 120];
        for (out, id) in cfg.chunks_exact_mut(16).zip(slots) {
            out.copy_from_slice(&id);
        }
        cfg[112..116].copy_from_slice(&uid.to_ne_bytes());
        (cfg, home)
    }

    pub fn into_pins(self) -> Vec<File> {
        self.pins
    }

    /// Only immutable, administrator-owned deployment inputs plus eligible
    /// enrolled desktop runtime/unit/activator paths up to the 512-slot
    /// `protected_disk` eBPF map budget. The service ledger, runtime sockets
    /// and other writable application data stay available to recovery tools.
    pub fn guarded_for_uids(&mut self, uids: &[u32]) -> Result<Vec<([u8; 16], u32)>> {
        const LIMIT: usize = 512;
        fn save_guarded(
            ids: &mut Vec<([u8; 16], u32)>,
            pins: &mut Vec<File>,
            file: File,
            expected_uid: u32,
            limit: usize,
        ) -> Result<()> {
            let st = file.metadata()?;
            if st.uid() != expected_uid || st.mode() & 0o022 != 0 || (!st.is_dir() && !st.is_file()) {
                return Err(bad("untrusted protected deployment object"));
            }
            if ids.len() >= limit {
                return Err(bad("too many protected deployment objects"));
            }
            let ident = super::live::identity(st.dev(), st.ino())?;
            if !ids.iter().any(|(id, _)| *id == ident) {
                ids.push((ident, PROTECT_FULL));
                pins.push(file);
            }
            Ok(())
        }
        let mut ids = Vec::new();
        save_guarded(
            &mut ids,
            &mut self.pins,
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open("/proc/self/exe")?,
            0,
            LIMIT,
        )?;
        let mut stack: Vec<(File, usize)> = Vec::new();
        for path in [
            "/etc/hearthd",
            "/usr/lib/hearthav-core",
            "/usr/lib/hearthav-core/jobs",
            "/usr/share/doc/hearthav-core",
            "/var/lib/hearthav-installer-seal",
        ] {
            let root = match Anchor::open(path, 0) {
                Err(e) if path != "/etc/hearthd" && e.kind() == std::io::ErrorKind::NotFound => {
                    continue
                }
                other => other?,
            };
            // Pin regular children as well as the parent (and walk /etc/hearthd
            // recursively up to 4 levels without following symlinks). This also
            // recognizes alternate hard-link names outside those directories.
            // A searchable-only directory still gets parent protection.
            let max_depth = if path == "/etc/hearthd" { 4 } else { 0 };
            stack.push((root.dir, max_depth));
            while let Some((dir_fd, depth)) = stack.pop() {
                let dir = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
                match std::fs::read_dir(&dir) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry = entry?;
                            let ft = entry.file_type()?;
                            if ft.is_file() {
                                save_guarded(
                                    &mut ids,
                                    &mut self.pins,
                                    OpenOptions::new()
                                        .read(true)
                                        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                                        .open(entry.path())?,
                                    0,
                                    LIMIT,
                                )?;
                            } else if ft.is_dir() && depth > 0 {
                                let sub = OpenOptions::new()
                                    .read(true)
                                    .custom_flags(
                                        libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY,
                                    )
                                    .open(entry.path())?;
                                stack.push((sub, depth - 1));
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (),
                    Err(e) => return Err(e),
                }
                save_guarded(&mut ids, &mut self.pins, dir_fd, 0, LIMIT)?;
            }
        }
        for path in [
            "/usr/lib/systemd/system/hearthd.service",
            "/usr/lib/systemd/system/hearth-recovery.service",
            "/usr/lib/systemd/system/hearth-online@.service",
            "/usr/lib/systemd/system/hearth-gate.service",
            "/usr/lib/systemd/system/hearth-feedd.service",
            "/usr/lib/systemd/system/hearth-feedd.timer",
            "/usr/lib/systemd/system/hearth-journal@.service",
            "/usr/lib/systemd/system/hearth-managed.service",
            "/usr/lib/systemd/system/hearth-managed-early.service",
            "/usr/lib/systemd/system/hearthav-guard.service",
            "/usr/lib/systemd/system/hearthav-monitor@.service",
            "/usr/lib/systemd/system/hearthav-protect@.service",
            "/usr/lib/systemd/system/hearthav-lsm@.service",
            "/usr/lib/systemd/system/hearthav-sensor@.service",
            "/usr/lib/systemd/system/hearthav-shield@.service",
            "/usr/lib/systemd/system/hearthav-verify@.service",
            "/usr/lib/systemd/system/hearthav-verify@.timer",
            "/usr/lib/systemd/system/hearthav-bash-inspector.service",
            "/usr/lib/systemd/system/hearthav-notify.service",
            "/usr/lib/systemd/system/hearthav-offline.service",
            "/usr/share/polkit-1/actions/org.hearthav.control.policy",
            "/usr/share/polkit-1/actions/org.hearthav.authority.policy",
            "/usr/lib/sysusers.d/hearthd.conf",
            "/usr/bin/hearth-ctl",
        ] {
            let (parent, leaf) = path
                .rsplit_once('/')
                .ok_or_else(|| bad("invalid deployment path"))?;
            let file = Anchor::open(parent, 0).and_then(|dir| {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(format!("/proc/self/fd/{}/{leaf}", dir.dir.as_raw_fd()))
            });
            match file {
                Ok(f) => save_guarded(&mut ids, &mut self.pins, f, 0, LIMIT)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        // Best-effort pin of enrolled desktop runtime, user unit, and post-reboot
        // activator paths using deduplicated UIDs, per-user home Anchor traversal,
        // UPG-safe permissions, and fair per-user slot budgets inside the 512-slot map.
        let sys_used = ids.len();
        let unique_uids: std::collections::BTreeSet<u32> = uids.iter().copied().collect();
        let remaining = LIMIT.saturating_sub(sys_used);
        let user_count = unique_uids.len().max(1);
        let per_user_cap = remaining / user_count;
        let group_text = read_root_table("/etc/group").unwrap_or_default();
        for uid in unique_uids {
            if ids.len() >= LIMIT || per_user_cap == 0 {
                break;
            }
            let Some(home_path) = resolve_home_with(&self.passwd, uid, nss_home_for) else {
                continue;
            };
            let Ok(home) = Anchor::open(&home_path, uid) else {
                continue;
            };
            let pgid = primary_gid_for(&self.passwd, uid)
                .filter(|&g| is_private_upg_gid(&self.passwd, &group_text, uid, g));
            let _ = pin_user_guarded_tree(
                &home,
                uid,
                pgid,
                &mut ids,
                &mut self.pins,
                per_user_cap,
                LIMIT,
            );
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_local_home_only() {
        let row = "alex:x:1000:1000::/home/alex:/bin/sh\n";
        assert_eq!(home_for(row, 1000), Some("/home/alex"));
        assert_eq!(home_for(row, 1001), None);
        assert_eq!(home_for(&row.repeat(2), 1000), None);
        assert_eq!(home_for("alex:x:1000:1000::/home/alex", 1000), None);
        assert_eq!(home_for("alex:x:1000:1000::/home/alex::", 1000), None);
    }

    #[test]
    fn nss_fallback_runs_only_when_uid_absent_from_passwd() {
        let row = "alex:x:1000:1000::/home/alex:/bin/sh\n";
        // Local /etc/passwd takes precedence; NSS is never queried.
        assert_eq!(
            resolve_home_with(row, 1000, |_| panic!("unexpected NSS call")),
            Some("/home/alex".to_owned())
        );
        // Duplicate / malformed local UID fails closed; never falls back to NSS.
        assert_eq!(
            resolve_home_with(&row.repeat(2), 1000, |_| panic!("unexpected NSS call")),
            None
        );
        assert_eq!(
            resolve_home_with("alex:x:1000:1000::/home/alex", 1000, |_| {
                panic!("unexpected NSS call")
            }),
            None
        );
        // Missing UID falls back to NSS (e.g. systemd-homed / SSSD).
        assert_eq!(
            resolve_home_with(row, 60001, |_| Some("/home/homed-user".to_owned())),
            Some("/home/homed-user".to_owned())
        );
        // Reject relative, root, or NUL-containing NSS home paths.
        for bad_path in ["", "/", "home/relative", "/home/a\0b"] {
            assert_eq!(
                resolve_home_with(row, 60001, |_| Some(bad_path.to_owned())),
                None
            );
        }
        // Live NSS lookup for the current process UID returns a valid absolute path.
        let cur = nix::unistd::getuid().as_raw();
        if let Some(dir) = nss_home_for(cur) {
            assert!(valid_nss_home(&dir));
        }
    }

    #[test]
    fn components_are_pinned_without_following_links() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};
        let path = std::env::temp_dir().join(format!("hearth-anchors-{}", std::process::id()));
        fs::create_dir(&path)?;
        let parent = File::open(&path)?;
        fs::create_dir(path.join("real"))?;
        symlink("real", path.join("alias"))?;
        for component in ["", ".", "..", "a/b", "bad\0name", "alias"] {
            assert!(child(&parent, component).is_err());
        }
        let real = child(&parent, "real")?;
        let uid = real.metadata()?.uid();
        assert!(Anchor::checked(real.try_clone()?, uid ^ 1).is_err());
        let pinned = Anchor::checked(real, uid)?;
        fs::remove_dir(path.join("real"))?;
        fs::create_dir(path.join("real"))?;
        assert_ne!(
            pinned.dir.metadata()?.ino(),
            child(&parent, "real")?.metadata()?.ino()
        );
        fs::remove_dir_all(path)
    }

    #[test]
    fn user_subpath_traversal_pins_uid_owned_tree_and_enforces_quota() -> Result<()> {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };
        let base = std::env::temp_dir().join(format!(
            "hearth-anchors-user-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("u1/.local/share/hearthav-desktop/system"))?;
        fs::create_dir_all(base.join("u1/.local/share/hearthav-desktop/__pycache__"))?;
        fs::create_dir_all(base.join("u1/.config/systemd/user"))?;
        fs::create_dir_all(base.join("u1/.cache/hearthav-installer"))?;
        fs::create_dir_all(base.join("u2/.local/share/hearthav-desktop"))?;
        fs::create_dir_all(base.join("u2/.config/systemd/user"))?;
        fs::write(base.join("u1/.local/share/hearthav-desktop/desktop.py"), b"# py")?;
        fs::write(base.join("u1/.local/share/hearthav-desktop/system/orbit.wav"), b"RIFF")?;
        fs::write(base.join("u1/.local/share/hearthav-desktop/__pycache__/desktop.cpython-312.pyc"), b"PYC")?;
        fs::hard_link(
            base.join("u1/.local/share/hearthav-desktop/__pycache__/desktop.cpython-312.pyc"),
            base.join("u1/ext_pyc_alias.pyc"),
        )?;
        fs::write(base.join("u1/.config/systemd/user/hearthav-desktop.service"), b"[Unit]")?;
        fs::write(base.join("u1/.cache/hearthav-installer/activate-bpf-lsm.sh"), b"#!/bin/bash")?;
        for i in 0..120 {
            fs::write(
                base.join(format!("u1/.local/share/hearthav-desktop/decoy_{i:03}.txt")),
                b"x",
            )?;
        }
        fs::write(base.join("u2/.local/share/hearthav-desktop/desktop.py"), b"# u2")?;
        fs::write(base.join("u2/.config/systemd/user/hearthav-desktop.service"), b"[Unit]")?;
        for dir in [
            "u1",
            "u1/.local",
            "u1/.local/share",
            "u1/.local/share/hearthav-desktop",
            "u1/.local/share/hearthav-desktop/system",
            "u1/.local/share/hearthav-desktop/__pycache__",
            "u1/.config",
            "u1/.config/systemd",
            "u1/.config/systemd/user",
            "u1/.cache",
            "u1/.cache/hearthav-installer",
            "u2",
            "u2/.local",
            "u2/.local/share",
            "u2/.local/share/hearthav-desktop",
            "u2/.config",
            "u2/.config/systemd",
            "u2/.config/systemd/user",
        ] {
            fs::set_permissions(base.join(dir), fs::Permissions::from_mode(0o700))?;
        }
        for entry in [
            "u1/.local/share/hearthav-desktop/desktop.py",
            "u1/.local/share/hearthav-desktop/system/orbit.wav",
            "u1/.local/share/hearthav-desktop/__pycache__/desktop.cpython-312.pyc",
            "u1/.config/systemd/user/hearthav-desktop.service",
            "u1/.cache/hearthav-installer/activate-bpf-lsm.sh",
            "u2/.local/share/hearthav-desktop/desktop.py",
            "u2/.config/systemd/user/hearthav-desktop.service",
        ] {
            fs::set_permissions(base.join(entry), fs::Permissions::from_mode(0o600))?;
        }
        for i in 0..120 {
            fs::set_permissions(
                base.join(format!("u1/.local/share/hearthav-desktop/decoy_{i:03}.txt")),
                fs::Permissions::from_mode(0o600),
            )?;
        }
        fs::create_dir_all(base.join("u_sym"))?;
        symlink(base.join("u1/.local"), base.join("u_sym/.local"))?;

        let u1_file = OpenOptions::new().read(true).custom_flags(DIR).open(base.join("u1"))?;
        let u1_meta = u1_file.metadata()?;
        let uid = u1_meta.uid();
        let gid = u1_meta.gid();
        // Verify world-writable 0777 $HOME is rejected by Anchor::checked.
        fs::create_dir_all(base.join("u_world"))?;
        fs::set_permissions(base.join("u_world"), fs::Permissions::from_mode(0o777))?;
        let u_world_f = OpenOptions::new().read(true).custom_flags(DIR).open(base.join("u_world"))?;
        assert!(Anchor::checked(u_world_f, uid).is_err());

        // Verify UPG umask 0002 (0775 dir / 0664 file) works with matching primary GID.
        fs::set_permissions(base.join("u2/.local/share/hearthav-desktop"), fs::Permissions::from_mode(0o775))?;
        fs::set_permissions(base.join("u2/.local/share/hearthav-desktop/desktop.py"), fs::Permissions::from_mode(0o664))?;

        let u1_home = Anchor::checked(u1_file, uid)?;
        let u2_home = Anchor::checked(
            OpenOptions::new().read(true).custom_flags(DIR).open(base.join("u2"))?,
            uid,
        )?;
        let u_sym_home = Anchor::checked(
            OpenOptions::new().read(true).custom_flags(DIR).open(base.join("u_sym"))?,
            uid,
        )?;
        assert!(u_sym_home.user_subpath(&[".local", "share"], uid).is_err());

        let mut ids = Vec::new();
        let mut pins = Vec::new();
        let cap = 40;
        let u1_used = pin_user_guarded_tree(&u1_home, uid, Some(gid), &mut ids, &mut pins, cap, 80);
        let u2_used = pin_user_guarded_tree(&u2_home, uid, Some(gid), &mut ids, &mut pins, cap, 80);
        assert_eq!(u1_used, cap);
        assert!(u2_used >= 3, "u2 must not be starved by u1 decoys: got {u2_used}");
        let svc_st = fs::metadata(base.join("u1/.config/systemd/user/hearthav-desktop.service"))?;
        let act_st = fs::metadata(base.join("u1/.cache/hearthav-installer/activate-bpf-lsm.sh"))?;
        let py_st = fs::metadata(base.join("u1/.local/share/hearthav-desktop/desktop.py"))?;
        let pc_st = fs::metadata(base.join("u1/.local/share/hearthav-desktop/__pycache__"))?;
        let pyc_st = fs::metadata(base.join("u1/.local/share/hearthav-desktop/__pycache__/desktop.cpython-312.pyc"))?;
        assert!(ids.contains(&(crate::live::identity(svc_st.dev(), svc_st.ino())?, PROTECT_FULL)));
        assert!(ids.contains(&(crate::live::identity(act_st.dev(), act_st.ino())?, PROTECT_FULL)));
        assert!(ids.contains(&(crate::live::identity(py_st.dev(), py_st.ino())?, PROTECT_FULL)));
        assert!(ids.contains(&(crate::live::identity(pc_st.dev(), pc_st.ino())?, PROTECT_FULL)));
        assert!(ids.contains(&(crate::live::identity(pyc_st.dev(), pyc_st.ino())?, PROTECT_FULL)));
        for anc in [
            "u1/.local",
            "u1/.local/share",
            "u1/.config",
            "u1/.config/systemd",
            "u1/.config/systemd/user",
        ] {
            let st = fs::metadata(base.join(anc))?;
            assert!(
                ids.contains(&(crate::live::identity(st.dev(), st.ino())?, PROTECT_RENAME_ONLY)),
                "missing PROTECT_RENAME_ONLY for {anc}"
            );
        }
        // Verify all shared-GID cases are rejected as non-private UPG (RC-37 & RC-47).
        assert!(!is_private_upg_gid("alice:x:1000:100::/home/alice:/bin/sh\n", "users:x:100:alice,bob\n", 1000, 100));
        assert!(is_private_upg_gid("alice:x:1000:1000::/home/alice:/bin/sh\n", "alice:x:1000:\n", 1000, 1000));
        assert!(is_private_upg_gid("alice:x:1000:1000::/home/alice:/bin/sh\n", "alice:x:1000:alice\n", 1000, 1000));
        assert!(!is_private_upg_gid("alice:x:1000:1000::/home/alice:/bin/sh\n", "alice:x:1000:bob\n", 1000, 1000));
        assert!(!is_private_upg_gid(
            "alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1000::/home/bob:/bin/sh\n",
            "alice:x:1000:\n",
            1000,
            1000,
        ));
        assert!(!is_private_upg_gid("alice:x:1000:1000::/home/alice:/bin/sh\n", "devs:x:1000:\n", 1000, 1000));
        assert!(!is_private_upg_gid(
            "alice:x:1000:1000::/home/alice:/bin/sh\n",
            "alice:x:1000:\nalice:x:1000:mallory\n",
            1000,
            1000,
        ));
        assert!(!is_private_upg_gid("alice:x:1000:1000::/home/alice:/bin/sh\n", "", 1000, 1000));

        fs::remove_dir_all(&base)
    }
}

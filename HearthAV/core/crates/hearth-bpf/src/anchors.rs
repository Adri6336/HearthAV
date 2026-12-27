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
        if !st.is_dir() || st.uid() != uid || (uid == 0 && st.mode() & 0o022 != 0) {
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

    fn pin(self, slot: &mut [u8; 16], pins: &mut Vec<File>) {
        *slot = self.id;
        pins.push(self.dir);
    }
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
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/etc/passwd")?;
        let st = file.metadata()?;
        if !st.is_file() || st.uid() != 0 || st.mode() & 0o022 != 0 || st.len() > PASSWD_LIMIT {
            return Err(bad("untrusted local account database"));
        }
        let mut passwd = String::new();
        if file.take(PASSWD_LIMIT + 1).read_to_string(&mut passwd)? as u64 > PASSWD_LIMIT {
            return Err(bad("oversize local account database"));
        }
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
    pub fn guarded_for_uids(&mut self, uids: &[u32]) -> Result<Vec<[u8; 16]>> {
        const LIMIT: usize = 512;
        fn save_guarded(
            ids: &mut Vec<[u8; 16]>,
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
            if !ids.contains(&ident) {
                ids.push(ident);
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
        // Best-effort pin of enrolled desktop runtime & user unit/activator paths
        // (strict owner==uid, O_NOFOLLOW, no group/other write) so unprivileged
        // userland AI APTs cannot trojanize ~/.local/share/hearthav-desktop.
        for &uid in uids {
            let Some(home) = resolve_home_with(&self.passwd, uid, nss_home_for) else {
                continue;
            };
            let desktop_dir = format!("{home}/.local/share/hearthav-desktop");
            if let Ok(anchor) = Anchor::open(&desktop_dir, uid) {
                let dir_fd = anchor.dir;
                let dir_proc = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
                if let Ok(entries) = std::fs::read_dir(&dir_proc) {
                    for entry in entries.flatten() {
                        if ids.len() + 8 >= LIMIT {
                            break;
                        }
                        if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                            if let Ok(f) = OpenOptions::new()
                                .read(true)
                                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                                .open(entry.path())
                            {
                                let _ = save_guarded(&mut ids, &mut self.pins, f, uid, LIMIT);
                            }
                        }
                    }
                }
                let _ = save_guarded(&mut ids, &mut self.pins, dir_fd, uid, LIMIT);
            }
            for rel in [
                ".config/systemd/user/hearthav-desktop.service",
                ".cache/hearthav-installer/activate-bpf-lsm.sh",
            ] {
                if ids.len() >= LIMIT {
                    break;
                }
                let full = format!("{home}/{rel}");
                if let Some((parent, leaf)) = full.rsplit_once('/') {
                    if let Ok(dir) = Anchor::open(parent, uid) {
                        if let Ok(f) = OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                            .open(format!("/proc/self/fd/{}/{leaf}", dir.dir.as_raw_fd()))
                        {
                            let _ = save_guarded(&mut ids, &mut self.pins, f, uid, LIMIT);
                        }
                    }
                }
            }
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
}

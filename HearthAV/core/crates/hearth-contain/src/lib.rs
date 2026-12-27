// SPDX-License-Identifier: GPL-2.0-only
//! A dedicated empty delegation must be provisioned before attaching a zone.
//! Never derive a freeze target from a PID, event label, or a peer-supplied path.
pub mod job;
pub mod zone_run;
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
#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub populated: bool,
    pub frozen: bool,
    pub freeze_requested: bool,
}
impl State {
    pub fn ready(&self) -> bool {
        !self.populated && !self.frozen && !self.freeze_requested
    }

    /// Admission checks for an empty leaf. A response against an existing
    /// job requires the opposite occupancy and the same freezer checks.
    pub fn running(&self) -> bool {
        self.populated && !self.frozen && !self.freeze_requested
    }
}
fn flag(events: &str, key: &str) -> io::Result<bool> {
    let mut lines = events.lines().filter_map(|line| line.strip_prefix(key));
    match (lines.next(), lines.next()) {
        (Some("0"), None) => Ok(false),
        (Some("1"), None) => Ok(true),
        _ => Err(io::Error::other("invalid cgroup events")),
    }
}
// cgroup.freeze affects all descendants, so refuse a hierarchy even if
// the direct tasks belong to the expected account. Only the freezer file
// may be delegated to the daemon.
fn verify_leaf(dir: &Path) -> io::Result<()> {
    for location in [
        dir.join("cgroup.procs"),
        dir.join("cgroup.threads"),
        dir.to_owned(),
    ] {
        let m = location.metadata()?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other("delegated group"));
        }
    }
    if fs::read_to_string(dir.join("cgroup.type"))?.trim() != "domain"
        || !fs::read_to_string(dir.join("cgroup.stat"))?
            .lines()
            .any(|s| s == "nr_descendants 0")
    {
        return Err(io::Error::other("expected a dedicated cgroup leaf"));
    }
    Ok(())
}
// Kernfs can keep a positive link count after cgroup removal. Conversely,
// the suffix alone can be part of a literal directory name. Require both
// the kernel's marker and absence of the pinned leaf's mandatory events file.
fn removed(dir: &File) -> io::Result<bool> {
    let path = Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string());
    if !fs::read_link(&path)?
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(b" (deleted)")
    {
        return Ok(false);
    }
    match fs::symlink_metadata(path.join("cgroup.events")) {
        Ok(_) => Ok(false),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => Ok(true),
        Err(e) => Err(e),
    }
}
impl Scope {
    pub fn open(name: &str) -> io::Result<Self> {
        Self::checked(name, false)
    }
    /// Only administrators can provision dedicated application scopes. Unlike
    /// a new online zone, this group can survive a monitor restart populated.
    pub fn app(name: &str) -> io::Result<Self> {
        Self::checked(name, true)
    }
    /// Open a candidate for containment only. Normal admission still requires
    /// an exact name, an empty group, and both effective and requested thaw.
    pub fn external(name: &str) -> io::Result<Self> {
        let s = Self::checked(name, true)?;
        if !s.same_path(name)? {
            return Err(io::Error::other("external group changed"));
        }
        Ok(s)
    }
    /// Distinguish a genuinely absent scope from missing control files,
    /// malformed names, access denial, or a delegated hierarchy.
    pub fn candidate(name: &str) -> io::Result<Option<Self>> {
        let path = Path::new(ROOT).join(scope_name(name)?);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(_) => Self::external(name).map(Some),
        }
    }
    /// A retained directory is only usable for fencing old tasks. It must
    /// never authorize admission or thaw a renamed group.
    pub fn previous(directory: File) -> io::Result<Option<Self>> {
        if removed(&directory)? {
            return Ok(None);
        }
        let scope = Self::from_directory(directory, true)?;
        Ok(scope.state()?.populated.then_some(scope))
    }
    pub fn pin(&self) -> io::Result<File> {
        self.directory.try_clone()
    }
    fn checked(name: &str, app: bool) -> io::Result<Self> {
        let path = Path::new(ROOT).join(scope_name(name)?);
        if fs::canonicalize(&path)? != path {
            return Err(io::Error::other("unsafe group path"));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        Self::from_directory(directory, app)
    }
    fn from_directory(directory: File, app: bool) -> io::Result<Self> {
        let dir = Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string());
        let id = directory.metadata()?.ino();
        let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs fills info on success and the open descriptor pins this group.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0
            || unsafe { info.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC
            || id <= 1
            || (!app
                && !fs::read_to_string(dir.join("cgroup.events"))?
                    .lines()
                    .any(|s| s == "populated 0"))
        {
            return Err(io::Error::other(
                "expected an empty, unfrozen cgroup v2 delegation",
            ));
        }
        let frozen = fs::read_to_string(dir.join("cgroup.freeze"))?;
        if !matches!(frozen.trim(), "0" | "1") || (!app && frozen.trim() != "0") {
            return Err(io::Error::other("unexpected freeze state"));
        }
        verify_leaf(&dir)?;
        let freeze = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("cgroup.freeze"))?;
        let m = freeze.metadata()?;
        if m.uid() != hearth_ipc::account("hearthd")? || m.mode() & 0o022 != 0 {
            return Err(io::Error::other("unexpected freeze delegation"));
        }
        let scope = Self {
            id,
            directory,
            freeze,
            isolated: frozen.trim() == "1",
        };
        if !app && !scope.state()?.ready() {
            return Err(io::Error::other("external group is unavailable"));
        }
        Ok(scope)
    }
    pub fn state(&self) -> io::Result<State> {
        let dir = Path::new("/proc/self/fd").join(self.directory.as_raw_fd().to_string());
        let m = self.freeze.metadata()?;
        if self.directory.metadata()?.ino() != self.id
            || m.uid() != hearth_ipc::account("hearthd")?
            || m.mode() & 0o022 != 0
            || dir.join("cgroup.freeze").metadata()?.ino() != m.ino()
        {
            return Err(io::Error::other("unexpected cgroup freezer"));
        }
        verify_leaf(&dir)?;
        let events = fs::read_to_string(dir.join("cgroup.events"))?;
        let requested = fs::read_to_string(dir.join("cgroup.freeze"))?;
        Ok(State {
            populated: flag(&events, "populated ")?,
            frozen: flag(&events, "frozen ")?,
            freeze_requested: match requested.trim() {
                "0" => false,
                "1" => true,
                _ => return Err(io::Error::other("invalid freezer state")),
            },
        })
    }
    pub fn same_path(&self, name: &str) -> io::Result<bool> {
        let p = Path::new(ROOT).join(scope_name(name)?);
        let dir = Path::new("/proc/self/fd").join(self.directory.as_raw_fd().to_string());
        verify_leaf(&dir)?;
        Ok(fs::canonicalize(&p)? == p
            && p.metadata()?.ino() == self.id
            && self.directory.metadata()?.nlink() > 0)
    }
    pub fn freeze(&mut self, value: bool) -> io::Result<()> {
        self.state()?;
        self.freeze.write_all(if value { b"1" } else { b"0" })?;
        Ok(())
    }
}
#[test]
fn admission_requires_unambiguous_empty_and_thawed_state() {
    for bad in [
        "",
        "populated 2",
        "populated 0\npopulated 1",
        "populated 0 ",
    ] {
        assert!(flag(bad, "populated ").is_err());
    }
    for flags in 0..8 {
        let state = State {
            populated: flags & 1 != 0,
            frozen: flags & 2 != 0,
            freeze_requested: flags & 4 != 0,
        };
        assert_eq!(state.ready(), flags == 0);
        assert_eq!(state.running(), flags == 1);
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

#[test]
fn deleted_suffix_is_not_proof_of_removal() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("hearth-{} (deleted)", std::process::id()));
    fs::create_dir(&path)?;
    let dir = File::open(&path)?;
    let file = path.join("cgroup.events");
    fs::write(&file, "populated 1\nfrozen 0\n")?;
    assert!(!removed(&dir)?);
    fs::remove_file(file)?;
    fs::remove_dir(path)?;
    assert!(removed(&dir)?);
    Ok(())
}

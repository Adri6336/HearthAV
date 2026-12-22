// SPDX-License-Identifier: GPL-2.0-only
//! Offline ownership index. Only the collector invokes package tools.
use hearth_abi::SECOND;
use std::{
    collections::HashMap,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
};

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Image {
    dev: u32,
    ino: u64,
    ctime: i128,
    size: u64,
}
fn trusted(m: &Metadata) -> bool {
    m.uid() == 0 && m.mode() & 0o022 == 0
}

fn identity(m: &Metadata) -> Option<Image> {
    // Linux userspace dev_t -> kernel 12:20 encoding.
    let dev = m.dev();
    if dev >> 32 != 0 {
        return None;
    }
    let major = (dev >> 8) & 4095;
    let minor = (dev & 255) | ((dev >> 12) & 0xfff00);
    Some(Image {
        dev: ((major << 20) | minor) as u32,
        ino: m.ino(),
        ctime: i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
        size: m.len(),
    })
}

fn valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && seg.len() <= 255
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
}

fn is_shared_library(leaf: &str) -> bool {
    leaf.ends_with(".so") || leaf.contains(".so.")
}

fn check_dir_chain(prefix: &str, rel: &str) -> Option<()> {
    let mut cur = PathBuf::from(prefix);
    let root_meta = fs::symlink_metadata(&cur).ok()?;
    if !root_meta.is_dir() || !trusted(&root_meta) {
        return None;
    }
    let mut parts = rel.split('/').peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        cur.push(seg);
        let dir_meta = fs::symlink_metadata(&cur).ok()?;
        if !dir_meta.is_dir() || !trusted(&dir_meta) {
            return None;
        }
    }
    Some(())
}

fn is_elf_file(path: &str, expected: Image) -> bool {
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !trusted(&meta)
        || !meta.is_file()
        || meta.mode() & 0o111 == 0
        || identity(&meta) != Some(expected)
    {
        return false;
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF"
}

fn executable(path: &str) -> Option<Image> {
    if path.len() > 300 {
        return None;
    }
    if let Some(leaf) = path
        .strip_prefix("/usr/bin/")
        .or_else(|| path.strip_prefix("/usr/sbin/"))
    {
        if !valid_segment(leaf) {
            return None;
        }
        let m = fs::symlink_metadata(path).ok()?;
        if !trusted(&m) || !m.is_file() || m.mode() & 0o111 == 0 {
            return None;
        }
        return identity(&m);
    }
    let (prefix, rel) = [
        ("/usr/lib/", "/usr/lib"),
        ("/usr/lib64/", "/usr/lib64"),
        ("/usr/libexec/", "/usr/libexec"),
        ("/usr/share/", "/usr/share"),
        ("/opt/", "/opt"),
    ]
    .into_iter()
    .find_map(|(p, dir)| path.strip_prefix(p).map(|rel| (dir, rel)))?;
    let mut leaf = None;
    let mut depth = 0usize;
    for seg in rel.split('/') {
        depth += 1;
        if depth > 8 || !valid_segment(seg) {
            return None;
        }
        leaf = Some(seg);
    }
    if is_shared_library(leaf?) {
        return None;
    }
    check_dir_chain(prefix, rel)?;
    let m = fs::symlink_metadata(path).ok()?;
    if !trusted(&m) || !m.is_file() || m.mode() & 0o111 == 0 {
        return None;
    }
    let img = identity(&m)?;
    if !is_elf_file(path, img) {
        return None;
    }
    Some(img)
}

fn row(image: Image, path: &str) -> String {
    format!(
        "{} {} {} {} {}",
        image.dev, image.ino, image.ctime, image.size, path
    )
}
pub fn inventory_row(path: &str) -> Option<String> {
    Some(row(executable(path)?, path))
}

type Entries = HashMap<(u32, u64), (Image, String, u64)>;
type Reload = JoinHandle<io::Result<(Image, Entries)>>;

const VERIFY_TTL: u64 = 5 * SECOND;
const MAX_VERIFY_CACHE: usize = 512;

#[derive(Default)]
pub(crate) struct PackageIndex {
    path: PathBuf,
    stamp: Option<Image>,
    entries: Entries,
    /// Short-TTL cache of `(image, index_stamp, verified_at_ts)` keyed by
    /// `(dev, ino)` so repeated EXECs of the same binary do not re-stat/open
    /// on every event. Cleared immediately on any index stamp change/reload.
    verified: HashMap<(u32, u64), (Image, Image, u64)>,
    pending: Option<Reload>,
    last_check: u64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid package index")
}
pub const MAX_INDEX_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 32768;
fn stamp(path: &Path) -> io::Result<Image> {
    let parent = fs::symlink_metadata(path.parent().ok_or_else(invalid)?)?;
    let m = fs::symlink_metadata(path)?;
    if !parent.is_dir()
        || !trusted(&parent)
        || !trusted(&m)
        || !m.is_file()
        || m.nlink() != 1
        || m.len() > MAX_INDEX_BYTES
    {
        return Err(invalid());
    }
    identity(&m).ok_or_else(invalid)
}
impl PackageIndex {
    pub fn load(path: &Path) -> io::Result<Self> {
        let (stamp, entries) = Self::read(path, Entries::new(), 0)?;
        Ok(Self {
            path: path.into(),
            stamp: Some(stamp),
            entries,
            ..Self::default()
        })
    }

    fn read(path: &Path, entries: Entries, ts: u64) -> io::Result<(Image, Entries)> {
        let new = stamp(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !trusted(&meta) || !meta.is_file() || meta.nlink() != 1 || identity(&meta) != Some(new) {
            return Err(invalid());
        }
        let mut data = String::new();
        file.take(MAX_INDEX_BYTES + 1).read_to_string(&mut data)?;
        if data.len() as u64 != new.size {
            return Err(invalid());
        }
        let previous: HashMap<_, _> = entries
            .values()
            .map(|(image, name, grace)| (name.as_str(), (*image, *grace)))
            .collect();
        let mut next = HashMap::new();
        let mut lines = data.lines();
        if !matches!(
            lines.next(),
            Some("ownership-v1 dpkg" | "ownership-v1 rpm" | "ownership-v1 pacman")
        ) {
            return Err(invalid());
        }
        for (n, line) in lines.enumerate() {
            if n >= MAX_ENTRIES || line.len() > 512 {
                return Err(invalid());
            }
            let name = line.rsplit_once(' ').ok_or_else(invalid)?.1;
            let Some(image) = executable(name) else {
                continue;
            };
            if row(image, name) != line {
                continue;
            }
            let grace = match previous.get(name) {
                Some((old, _)) if old != &image => ts.saturating_add(3600 * SECOND),
                Some((_, old)) => *old,
                None => 0,
            };
            next.insert((image.dev, image.ino), (image, name.to_owned(), grace));
        }
        if next.is_empty() || stamp(path)? != new {
            return Err(invalid());
        }
        Ok((new, next))
    }

    /// One worker at a time. Drop the old trust immediately while a changed
    /// inventory is being verified. No family waits on a full inventory scan.
    fn refresh(&mut self, ts: u64) -> Option<()> {
        if self.pending.as_ref().is_some_and(JoinHandle::is_finished) {
            self.verified.clear();
            let (identity, entries) = self.pending.take()?.join().ok()?.ok()?;
            if stamp(&self.path).ok()? != identity {
                return None;
            }
            self.stamp = Some(identity);
            self.entries = entries;
        }
        if self.pending.is_some() {
            return None;
        }
        if ts.saturating_sub(self.last_check) >= SECOND {
            self.last_check = ts;
            let current = stamp(&self.path).ok();
            if current != self.stamp {
                self.stamp = None;
                self.verified.clear();
                let entries = std::mem::take(&mut self.entries);
                if current.is_some() {
                    let path = self.path.clone();
                    self.pending = thread::Builder::new()
                        .name("package-refresh".into())
                        .spawn(move || Self::read(&path, entries, ts))
                        .ok();
                }
                return None;
            }
        }
        Some(())
    }

    fn cache_fresh(&self, dev: u32, ino: u64, image: Image, expected: Image, ts: u64) -> bool {
        self.verified.get(&(dev, ino)).is_some_and(
            |&(cached_image, cached_stamp, cached_ts)| {
                cached_image == image
                    && cached_stamp == expected
                    && ts >= cached_ts
                    && ts.saturating_sub(cached_ts) < VERIFY_TTL
            },
        )
    }

    /// Resolve and verify package provenance once per `(dev, ino)` with a
    /// bounded short-TTL cache invalidated immediately on any index refresh.
    pub fn resolve(&mut self, ts: u64, dev: u32, ino: u64) -> Option<(Image, &str)> {
        if self.path.as_os_str().is_empty() {
            return None;
        }
        self.refresh(ts)?;
        let expected = self.stamp?;
        let (image, path, _) = self.entries.get(&(dev, ino))?;
        let image = *image;
        if !self.cache_fresh(dev, ino, image, expected, ts) {
            if executable(path) != Some(image) || stamp(&self.path).ok() != Some(expected) {
                self.verified.remove(&(dev, ino));
                return None;
            }
            if self.verified.len() >= MAX_VERIFY_CACHE && !self.verified.contains_key(&(dev, ino)) {
                self.verified
                    .retain(|_, &mut (_, _, t)| ts >= t && ts.saturating_sub(t) < VERIFY_TTL);
                if self.verified.len() >= MAX_VERIFY_CACHE {
                    self.verified.clear();
                }
            }
            self.verified.insert((dev, ino), (image, expected, ts));
        }
        let (_, path, _) = self.entries.get(&(dev, ino))?;
        Some((image, path.as_str()))
    }

    pub fn lookup(&mut self, ts: u64, dev: u32, ino: u64) -> Option<Image> {
        self.resolve(ts, dev, ino).map(|(image, _)| image)
    }
    /// Return the inventory name only for an unchanged image and index.
    /// The sensor's comm field and /proc paths are never trust inputs.
    pub fn verified_path(&mut self, ts: u64, dev: u32, ino: u64) -> Option<&str> {
        self.resolve(ts, dev, ino).map(|(_, path)| path)
    }
    pub fn in_grace(&self, ts: u64, image: Option<Image>) -> bool {
        image.is_some_and(|id| {
            self.entries
                .get(&(id.dev, id.ino))
                .is_some_and(|(current, _, until)| *current == id && ts < *until)
        })
    }
    pub fn adjustment(&self, ts: u64, id: Option<Image>) -> f32 {
        let Some(image) = id else { return 0. };
        let Some((current, path, grace)) = self.entries.get(&(image.dev, image.ino)) else {
            return 0.;
        };
        if *current != image {
            return 0.;
        }
        let cached = self
            .stamp
            .is_some_and(|expected| self.cache_fresh(image.dev, image.ino, image, expected, ts));
        if !cached
            && (executable(path) != Some(image)
                || self
                    .stamp
                    .is_none_or(|expected| stamp(&self.path).ok() != Some(expected)))
        {
            return 0.;
        }
        if ts < *grace {
            -2.
        } else {
            -1.5
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[test]
    fn exact_positive_trust_only() {
        for name in [
            "/usr/bin/../etc/shadow",
            "/tmp/app",
            "/usr/bin/.hidden",
            "/usr/bin/a/b",
            "/usr/lib/../etc/shadow",
            "/usr/lib64/../etc/shadow",
            "/usr/lib64/foo/libbar.so",
            "/usr/lib64/foo/libbar.so.1",
            "/opt/.hidden/browser",
            "/usr/lib/foo/libbar.so",
            "/usr/lib/foo/libbar.so.1",
            "/usr/share/app/",
        ] {
            assert!(inventory_row(name).is_none())
        }
        let file = "/usr/bin/true";
        let metadata = fs::symlink_metadata(file).unwrap();
        let image = identity(&metadata).unwrap();
        // A user namespace may map host root to nobody. Never infer trust
        // from this overflow UID.
        let root_visible = trusted(&metadata);
        assert_eq!(executable(file).is_some(), root_visible);
        let mut cache = PackageIndex::default();
        assert_eq!(cache.adjustment(1, Some(image)), 0.);
        cache
            .entries
            .insert((image.dev, image.ino), (image, file.into(), 500));
        assert!(cache.verified_path(1, image.dev, image.ino).is_none());
        assert_eq!(
            cache.adjustment(1, Some(image)),
            0. // No trusted inventory to authorize any reduction.
        );
        assert_eq!(cache.adjustment(501, Some(image)), 0.);
        assert_eq!(
            cache.adjustment(
                1,
                Some(Image {
                    ctime: image.ctime + 1,
                    ..image
                })
            ),
            0.
        );
        assert_eq!(
            cache.adjustment(
                1,
                Some(Image {
                    size: image.size + 1,
                    ..image
                })
            ),
            0.
        );
        assert_eq!(cache.adjustment(1, None), 0.);
        assert!(cache.in_grace(1, Some(image)));
        assert!(!cache.in_grace(500, Some(image)));
        assert!(!cache.in_grace(
            1,
            Some(Image {
                ctime: image.ctime + 1,
                ..image
            })
        ));
        if root_visible && stamp(Path::new(file)).is_ok() {
            // A root-owned single-link fixture doubles as a pinned stamp.
            cache.path = file.into();
            cache.stamp = Some(stamp(&cache.path).unwrap());
            assert_eq!(cache.adjustment(1, Some(image)), -2.);
            assert_eq!(cache.adjustment(501, Some(image)), -1.5);
            assert_eq!(cache.verified_path(1, image.dev, image.ino), Some(file));
            assert!(cache.verified.contains_key(&(image.dev, image.ino)));
            // Cached resolve succeeds within VERIFY_TTL and returns both image + path.
            assert_eq!(cache.resolve(2, image.dev, image.ino), Some((image, file)));
            // Cache expires after VERIFY_TTL and is invalidated immediately on stamp change.
            assert!(!cache.cache_fresh(
                image.dev,
                image.ino,
                image,
                cache.stamp.unwrap(),
                1 + VERIFY_TTL
            ));
            assert!(cache.verified_path(1, image.dev, image.ino ^ 1).is_none());
            cache.stamp = Some(Image {
                size: image.size + 1,
                ..image
            });
            assert!(cache.verified_path(1, image.dev, image.ino).is_none());
            assert!(!cache.verified.contains_key(&(image.dev, image.ino)));
        }
    }

    #[test]
    fn package_reload_does_not_hold_up_event_processing() {
        let (release, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
            Err(invalid())
        });
        let mut cache = PackageIndex {
            pending: Some(worker),
            ..Default::default()
        };
        assert!(cache.refresh(SECOND).is_none());
        release.send(()).unwrap();
        assert!(cache.pending.take().unwrap().join().unwrap().is_err());
    }
}

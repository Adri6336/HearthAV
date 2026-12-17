// SPDX-License-Identifier: GPL-2.0-only
//! Offline ownership index. Only the collector invokes package tools.
use hearth_abi::SECOND;
use std::{
    collections::HashMap,
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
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

fn executable(path: &str) -> Option<Image> {
    let leaf = path
        .strip_prefix("/usr/bin/")
        .or_else(|| path.strip_prefix("/usr/sbin/"))?;
    if leaf.len() > 255
        || leaf.is_empty()
        || leaf.starts_with('.')
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
    {
        return None;
    }
    let m = fs::symlink_metadata(path).ok()?;
    if !trusted(&m) || !m.is_file() || m.mode() & 0o111 == 0 {
        return None;
    }
    identity(&m)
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

#[derive(Default)]
pub(crate) struct PackageIndex {
    path: PathBuf,
    stamp: Option<Image>,
    entries: HashMap<(u32, u64), (Image, String, u64)>,
    last_check: u64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid package index")
}
const LIMIT: u64 = 4 * 1024 * 1024;
fn stamp(path: &Path) -> io::Result<Image> {
    let parent = fs::symlink_metadata(path.parent().ok_or_else(invalid)?)?;
    let m = fs::symlink_metadata(path)?;
    if !parent.is_dir()
        || !trusted(&parent)
        || !trusted(&m)
        || !m.is_file()
        || m.nlink() != 1
        || m.len() > LIMIT
    {
        return Err(invalid());
    }
    identity(&m).ok_or_else(invalid)
}
impl PackageIndex {
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut index = Self {
            path: path.into(),
            ..Self::default()
        };
        index.refresh(0)?;
        Ok(index)
    }
    fn refresh(&mut self, ts: u64) -> io::Result<()> {
        let new = stamp(&self.path)?;
        if self.stamp == Some(new) {
            return Ok(());
        }
        let file = File::open(&self.path)?;
        if identity(&file.metadata()?) != Some(new) {
            return Err(invalid());
        }
        let mut data = String::new();
        file.take(LIMIT + 1).read_to_string(&mut data)?;
        if data.len() as u64 != new.size || stamp(&self.path)? != new {
            return Err(invalid());
        }
        let previous: HashMap<_, _> = self
            .entries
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
            if n >= 16384 || line.len() > 384 {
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
        if next.is_empty() {
            return Err(invalid());
        }
        self.entries = next;
        self.stamp = Some(new);
        Ok(())
    }
    pub fn lookup(&mut self, ts: u64, dev: u32, ino: u64) -> Option<Image> {
        if self.path.as_os_str().is_empty() {
            return None;
        }
        if ts.saturating_sub(self.last_check) >= SECOND {
            self.last_check = ts;
            if self.refresh(ts).is_err() {
                self.entries.clear();
                self.stamp = None;
            }
        }
        let (image, path, _) = self.entries.get(&(dev, ino))?;
        (executable(path) == Some(*image)).then_some(*image)
    }
    pub fn adjustment(&self, ts: u64, id: Option<Image>) -> f32 {
        let Some(image) = id else { return 0. };
        let Some((current, path, grace)) = self.entries.get(&(image.dev, image.ino)) else {
            return 0.;
        };
        if *current != image || executable(path) != Some(image) {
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
mod tests {
    use super::*;
    #[test]
    fn exact_positive_trust_only() {
        for name in [
            "/usr/bin/../etc/shadow",
            "/tmp/app",
            "/usr/bin/.hidden",
            "/usr/bin/a/b",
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
        assert_eq!(
            cache.adjustment(1, Some(image)),
            if root_visible { -2. } else { 0. }
        );
        assert_eq!(
            cache.adjustment(501, Some(image)),
            if root_visible { -1.5 } else { 0. }
        );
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
    }
}

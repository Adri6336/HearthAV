// SPDX-License-Identifier: GPL-2.0-only
//! Local provisioning only. Never print a seed, put one in argv, or replace
//! existing credentials. The daemon has no reason to execute this helper.
#![forbid(unsafe_code)]
use hearth_fusion::checkpoint::public_key;
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

fn create(dir: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if !dir.is_absolute()
        || !m.is_dir()
        || m.uid() != nix::unistd::geteuid().as_raw()
        || m.mode() & 0o077 != 0
    {
        return Err(io::Error::other(
            "use an absolute, private directory owned by the caller",
        ));
    }
    let key = dir.join("learning.key");
    let trust = dir.join("learning.pub");
    for path in [&key, &trust] {
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(io::Error::other("destination must be unused")),
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    if now == 0 {
        return Err(io::Error::other("invalid clock"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    File::open("/dev/urandom")?.read_exact(seed.as_mut())?;
    let public = public_key(seed.as_ref())?;
    let mut private_file = NamedTempFile::new_in(dir)?;
    let mut public_file = NamedTempFile::new_in(dir)?;
    private_file.write_all(seed.as_ref())?;
    writeln!(public_file, "{public} {now}")?;
    private_file.as_file().sync_all()?;
    public_file.as_file().sync_all()?;
    private_file.persist_noclobber(key).map_err(|e| e.error)?;
    public_file.persist_noclobber(trust).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()
}

fn derive(mut input: impl Read) -> io::Result<String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    input.read_exact(seed.as_mut())?;
    if input.read(&mut [0u8])? != 0 {
        return Err(io::Error::other(
            "expected exactly 32 binary bytes on stdin",
        ));
    }
    public_key(seed.as_ref())
}

fn main() -> io::Result<()> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [mode, dir] if mode == "--create" => create(Path::new(dir)),
        [mode] if mode == "--public" && !io::stdin().is_terminal() => {
            writeln!(io::stdout().lock(), "{}", derive(io::stdin().lock())?)
        }
        _ => Err(io::Error::other(
            "use --create PRIVATE_DIRECTORY or --public < seed_file",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn fresh_private_creation_derivation_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(create(dir.path()).is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        create(dir.path()).unwrap();
        let key = dir.path().join("learning.key");
        let trust = fs::read_to_string(dir.path().join("learning.pub")).unwrap();
        assert_eq!(fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
        let seed = Zeroizing::new(fs::read(&key).unwrap());
        let public = derive(seed.as_slice()).unwrap();
        assert_eq!(trust.split_whitespace().next(), Some(public.as_str()));
        hearth_fusion::checkpoint::Store::open(dir.path(), seed.as_slice(), &trust).unwrap();
        assert!(create(dir.path()).is_err());
        assert!(derive(&[9u8; 31][..]).is_err());
        assert!(derive(&[9u8; 33][..]).is_err());
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        assert!(create(&alias).is_err());
    }
}

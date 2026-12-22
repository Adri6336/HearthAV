// SPDX-License-Identifier: GPL-2.0-only
//! Read-only CO-RE access to nf_tables on modular kernels. Enumerating BTF
//! object IDs can require CAP_SYS_ADMIN. Use the kernel's published split
//! type information instead. No capabilities or persistent files are added.
use super::{bad, put, Object, ZERO};
use nix::sys::memfd::{memfd_create, MFdFlags};
use std::{
    fs::{self, File},
    io::{Read, Result, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

const LIMIT: u64 = 32 << 20;
fn read(path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(bad("oversized kernel type data"));
    }
    Ok(bytes)
}

// The split module's type IDs and string offsets are relative to the
// running kernel's base BTF. Concatenate each section, retaining every
// existing base offset. Only the little-endian contiguous v1 layout is
// supported. Unknown formats disable this optional probe.
fn sections(btf: &[u8]) -> Result<(&[u8], &[u8])> {
    let invalid = || bad("invalid split kernel type data");
    let bytes = btf
        .strip_prefix(&[0x9f, 0xeb, 1, 0, 24, 0, 0, 0, 0, 0, 0, 0])
        .ok_or_else(invalid)?;
    let mut words = bytes.chunks_exact(4);
    let mut word = || {
        words
            .next()
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(invalid)
    };
    let t = word()?;
    let s = word()?;
    let n = word()?;
    if t != s || t % 4 != 0 || t == 0 {
        return Err(invalid());
    }
    let (types, strings) = bytes
        .get(12..)
        .and_then(|b| b.split_at_checked(t as usize))
        .ok_or_else(invalid)?;
    if strings.len() != n as usize || strings.last() != Some(&0) {
        return Err(invalid());
    }
    Ok((types, strings))
}

pub(super) fn module_types_for(module: &str) -> Result<File> {
    if module.is_empty()
        || !module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad("invalid kernel module BTF name"));
    }
    let base = read("/sys/kernel/btf/vmlinux")?;
    let module_bytes = read(&format!("/sys/kernel/btf/{module}"))?;
    let (t, s) = sections(&base)?;
    let (mt, ms) = sections(&module_bytes)?;
    let mut file = File::from(memfd_create(
        c"hearth-mod-types",
        MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
    )?);
    let tlen = ((t.len() + mt.len()) as u32).to_le_bytes();
    let slen = ((s.len() + ms.len()) as u32).to_le_bytes();
    for section in [
        base.get(..12).ok_or_else(|| bad("missing BTF header"))?,
        &tlen,
        &tlen,
        &slen,
        t,
        mt,
        s,
        ms,
    ] {
        file.write_all(section)?;
    }
    // SAFETY: seal our anonymous file against writes and size changes.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, 15) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

pub(super) fn module_types() -> Result<File> {
    module_types_for("nf_tables")
}

pub(super) fn enable(obj: &Object) -> Result<()> {
    let ns = u32::try_from(fs::metadata("/proc/self/ns/net")?.ino())
        .ok()
        .filter(|&n| n != 0)
        .ok_or_else(|| bad("unsupported network namespace identity"))?;
    put(obj, "udp_namespace", &ZERO, &ns.to_ne_bytes())
}

#[test]
fn split_sections_reject_truncation_and_unexpected_layouts() {
    let data = [
        0x9f, 0xeb, 1, 0, 24, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 1, 2, 3, 4,
        65, 0,
    ];
    assert!(matches!(sections(&data), Ok((t,s)) if t==[1,2,3,4] && s==[65,0]));
    for i in 0..data.len() {
        assert!(sections(&data[..i]).is_err());
    }
    for i in (0..24).chain([29]) {
        let mut bad = data;
        bad[i] = bad[i].wrapping_add(1);
        assert!(sections(&bad).is_err());
    }
}

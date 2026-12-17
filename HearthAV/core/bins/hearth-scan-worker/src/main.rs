// SPDX-License-Identifier: GPL-2.0-only
//! A single private SOCK_SEQPACKET channel on stdin. No path arguments.
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt},
    },
};
const MAX: u64 = 16 * 1024 * 1024;
const RULES: &str = r#"
rule test_signature {
 strings: $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
 condition: filesize < 256 and $a
}
rule executable_loader_review {
 strings:
   $a = "memfd_create" ascii
   $b = "execveat" ascii
   $c = "/proc/self/fd/" ascii
   $d = "LD_PRELOAD" ascii
 condition: uint32(0) == 0x464c457f and $a and 2 of ($b,$c,$d)
}
rule script_review {
 strings:
   $a = "base64 -d"
   $b = "base64 --decode"
   $c = "| sh"
   $d = "| bash"
 condition: uint16(0)==0x2123 and ($a or $b) and ($c or $d)
}
"#;
fn inspect(fd: OwnedFd, scanner: &mut yara_x::Scanner) -> io::Result<&'static [u8]> {
    let file = File::from(fd);
    let stamp = || -> io::Result<_> {
        let m = file.metadata()?;
        Ok((m.is_file(), m.len(), m.ctime(), m.ctime_nsec()))
    };
    let before = stamp()?;
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !before.0 || before.1 > MAX || flags < 0 || flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Ok(b"incomplete");
    }
    let mut buf = vec![0; before.1 as usize];
    file.read_exact_at(&mut buf, 0)?;
    let result = scanner.scan(&buf).map_err(io::Error::other)?;
    if stamp()? != before {
        return Ok(b"incomplete");
    }
    if result.matching_rules().next().is_some() {
        Ok(b"review")
    } else {
        Ok(b"no-match")
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Only built-in rules are compiled. Warm the WASM runtime before W^X lockdown.
    let rules = yara_x::compile(RULES)?;
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.scan(b"")?;
    hearth_ipc::confine(false)?;
    let sock = io::stdin();
    loop {
        let (req, fd) = hearth_ipc::receive(&sock, true)?;
        if req != b"scan" {
            return Err("unknown scan request".into());
        }
        let reply = inspect(fd.ok_or("missing input")?, &mut scanner).unwrap_or(b"incomplete");
        hearth_ipc::send(&sock, reply, None)?;
    }
}
#[test]
fn rule_smoke() {
    let rules = yara_x::compile(RULES).unwrap();
    let mut scanner = yara_x::Scanner::new(&rules);
    assert_eq!(
        scanner
            .scan(b"plain text")
            .unwrap()
            .matching_rules()
            .count(),
        0
    );
    assert_eq!(
        scanner
            .scan(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!")
            .unwrap()
            .matching_rules()
            .count(),
        1
    );
}

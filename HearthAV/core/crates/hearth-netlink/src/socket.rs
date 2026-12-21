//! Bounded Linux Netlink requests. Use a fresh socket per dump so a partial dump,
//! interrupted transaction, or an unrelated multicast can never satisfy a new one.
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

pub(crate) struct Socket(OwnedFd);

fn address(groups: u32) -> libc::sockaddr_nl {
    // SAFETY: All-zero fields, including padding, are valid for sockaddr_nl.
    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as _;
    addr.nl_groups = groups;
    addr
}
fn error() -> String {
    io::Error::last_os_error().to_string()
}

impl std::os::fd::AsFd for Socket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Socket {
    pub fn open(protocol: i32, groups: u32) -> Result<Self, String> {
        // SAFETY: socket returns a new owned descriptor or -1.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(error());
        }
        let socket = Self(unsafe { OwnedFd::from_raw_fd(fd) });
        let addr = address(groups);
        // SAFETY: initialized sockaddr with matching size lives across bind.
        if unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as _,
            )
        } != 0
        {
            return Err(error());
        }
        Ok(socket)
    }
    // An atomic replacement can enqueue many element notifications
    // before the sending syscall returns. This is a per-socket ceiling,
    // not a preallocation or a machine-wide network setting.
    pub fn reserve_notifications(&self) -> Result<(), String> {
        let size: libc::c_int = 8 * 1024 * 1024;
        // SAFETY: live socket, valid integer argument of the supplied size.
        let rc = unsafe {
            libc::setsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&size as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        if rc != 0 {
            return Err(error());
        }
        Ok(())
    }
    fn send(&self, kind: u16, flags: u16, payload: &[u8]) -> Result<(), String> {
        let mut buf = Vec::with_capacity(16 + payload.len());
        buf.extend(((16 + payload.len()) as u32).to_ne_bytes());
        buf.extend(kind.to_ne_bytes());
        buf.extend((flags | 1).to_ne_bytes()); // NLM_F_REQUEST
        buf.extend(1u32.to_ne_bytes());
        buf.extend(0u32.to_ne_bytes());
        buf.extend_from_slice(payload);
        let addr = address(0);
        // SAFETY: the buffers are initialized for the advertised lengths.
        let n = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as _,
            )
        };
        if n != buf.len() as isize {
            return Err(error());
        }
        Ok(())
    }
    pub fn receive<'a>(&self, buf: &'a mut [u8], timeout: i32) -> Result<Option<&'a [u8]>, String> {
        let mut fd = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a single valid descriptor record is supplied.
        match unsafe { libc::poll(&mut fd, 1, timeout) } {
            0 => return Ok(None),
            1 => {}
            _ => return Err(error()),
        }
        let mut from = address(0);
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: receive buffer and sender address are live mutable output ranges.
        let n = unsafe {
            libc::recvfrom(
                fd.fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                (&mut from as *mut libc::sockaddr_nl).cast(),
                &mut len,
            )
        };
        if n < 0 {
            return Err(error());
        }
        if n == 0
            || n as usize > buf.len()
            || len as usize != size_of::<libc::sockaddr_nl>()
            || from.nl_pid != 0
            || from.nl_family != libc::AF_NETLINK as u16
        {
            return Err("Invalid Netlink sender or truncated data".into());
        }
        Ok(Some(
            buf.get(..n as usize).ok_or("Invalid datagram length")?,
        ))
    }
}

/// Copy fixed-size UAPI fields without assumptions about alignment or offsets.
pub(crate) fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], String> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.first_chunk::<N>())
        .copied()
        .ok_or_else(|| "Truncated Netlink field".into())
}

pub(crate) struct Message<'a> {
    pub kind: u16,
    pub body: &'a [u8],
    seq: u32,
}

pub(crate) fn messages(
    mut data: &[u8],
    mut visit: impl FnMut(Message<'_>) -> Result<(), String>,
) -> Result<(), String> {
    while !data.is_empty() {
        let hdr = data.get(..16).ok_or("Truncated Netlink header")?;
        let n = u32::from_ne_bytes(field(hdr, 0)?) as usize;
        let kind = u16::from_ne_bytes(field(hdr, 4)?);
        let flags = u16::from_ne_bytes(field(hdr, 6)?);
        if kind == 4 || flags & 0x10 != 0 {
            return Err("Interrupted Netlink dump".into());
        }
        let seq = u32::from_ne_bytes(field(hdr, 8)?);
        let body = data.get(16..n).ok_or("Invalid Netlink length")?;
        visit(Message { kind, body, seq })?;
        data = data
            .get((n + 3) & !3..)
            .ok_or("Truncated Netlink padding")?;
    }
    Ok(())
}

pub(crate) fn attr(mut bytes: &[u8], wanted: u16) -> Result<Option<&[u8]>, String> {
    let mut found = None;
    while !bytes.is_empty() {
        let hdr = bytes.get(..4).ok_or("Truncated Netlink attribute")?;
        let n = u16::from_ne_bytes(field(hdr, 0)?) as usize;
        let key = u16::from_ne_bytes(field(hdr, 2)?) & 0x3fff;
        let value = bytes.get(4..n).ok_or("Invalid attribute length")?;
        if key == wanted && found.replace(value).is_some() {
            return Err("Duplicate attribute".into());
        }
        bytes = bytes
            .get((n + 3) & !3..)
            .ok_or("Missing attribute padding")?;
    }
    Ok(found)
}

pub(crate) fn request(
    protocol: i32,
    kind: u16,
    payload: &[u8],
    response: Option<u16>,
    mut visit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let sock = Socket::open(protocol, 0)?;
    sock.send(kind, if response.is_some() { 0x300 } else { 4 }, payload)?; // DUMP / ACK
    let mut buf = vec![0; 65536];
    let start = Instant::now();
    let mut total = 0;
    while start.elapsed() < Duration::from_secs(2) {
        let data = sock.receive(&mut buf, 500)?.ok_or("No kernel reply")?;
        total += data.len();
        if total > 32 * 1024 * 1024 {
            return Err("Netlink dump over limit".into());
        }
        let mut done = false;
        messages(data, |msg| {
            if msg.seq != 1 || done {
                return Err("Unexpected Netlink sequence".into());
            }
            match msg.kind {
                2 | 3 => {
                    let status = i32::from_ne_bytes(field(msg.body, 0)?);
                    if status != 0 {
                        return Err(
                            io::Error::from_raw_os_error(status.saturating_neg()).to_string()
                        );
                    }
                    if msg.kind == 2 && response.is_some() || msg.kind == 3 && response.is_none() {
                        return Err("Unexpected Netlink completion".into());
                    }
                    done = true;
                    Ok(())
                }
                other if Some(other) == response => visit(msg.body),
                _ => Err("Unexpected Netlink message".into()),
            }
        })?;
        if done {
            return Ok(());
        }
    }
    Err("Netlink response timed out".into())
}

/// Non-dump Netlink request expecting a single reply message (e.g. NFT_MSG_GETGEN).
pub(crate) fn query(
    protocol: i32,
    kind: u16,
    payload: &[u8],
    response: u16,
    mut visit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let sock = Socket::open(protocol, 0)?;
    sock.send(kind, 0, payload)?; // NLM_F_REQUEST only (no NLM_F_DUMP)
    let mut buf = vec![0; 65536];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        let data = sock.receive(&mut buf, 500)?.ok_or("No kernel reply")?;
        let mut got = false;
        messages(data, |msg| {
            if msg.seq != 1 || got {
                return Err("Unexpected Netlink sequence".into());
            }
            match msg.kind {
                2 => {
                    let status = i32::from_ne_bytes(field(msg.body, 0)?);
                    if status != 0 {
                        return Err(
                            io::Error::from_raw_os_error(status.saturating_neg()).to_string()
                        );
                    }
                    Err("Unexpected Netlink ACK".into())
                }
                other if other == response => {
                    got = true;
                    visit(msg.body)
                }
                _ => Err("Unexpected Netlink message".into()),
            }
        })?;
        if got {
            return Ok(());
        }
    }
    Err("Netlink response timed out".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_truncation_duplicates_and_interrupted_dumps() {
        for n in 0u32..=128 {
            let mut data = n.to_ne_bytes().to_vec();
            data.resize(16, 0);
            assert_eq!(messages(&data, |_| Ok(())).is_ok(), n == 16);
        }
        let attr1 = [5, 0, 1, 0, 42, 0, 0, 0];
        assert_eq!(attr(&attr1, 1), Ok(Some([42].as_slice())));
        assert!(attr(&[attr1, attr1].concat(), 1).is_err());
        assert!(attr(&[5, 0, 1, 0, 42, 0], 1).is_err());
        let data = [16, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(messages(&data, |_| Ok(())).is_err());
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! PID 1 owns the previous links while a replacement is being configured.
//! A normal stop releases the store. No bpffs paths, detached processes,
//! automatic attachment on boot, or cross-reboot state are involved.
use super::Plane;
use crate::wire::bad;
use nix::{
    fcntl::OFlag,
    sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags},
    unistd::pipe2,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{Error, IoSlice, IoSliceMut, Result},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixDatagram,
        },
    },
};

const MAX_STORE: usize = 512;
const MAX_LINKS: usize = 96;
const PIN_BATCH: usize = 160;
const MAX_PINS: usize = 3 + 256 + 64 * (4 + 16 + super::READER_LIMIT);
const MAGIC: &[u8] = b"hearth inode pins v1";
const SCOPE: &[u8] = b"hearth scope v1";
const NAME: &str = "hearth-bpf-v1-";

fn send(sock: &UnixDatagram, msg: &[u8], fds: &[RawFd]) -> Result<()> {
    if msg.is_empty() || fds.is_empty() || fds.len() > 253 {
        return Err(bad("invalid handover message"));
    }
    let n = socket::sendmsg::<()>(
        sock.as_raw_fd(),
        &[IoSlice::new(msg)],
        &[ControlMessage::ScmRights(fds)],
        MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
        None,
    )?;
    if n != msg.len() {
        return Err(bad("short handover message"));
    }
    Ok(())
}

// A send to the notify socket only enqueues the request. Wait for the
// manager to close the barrier fd before checking acceptance or retiring
// the previous generation.
fn barrier(sock: &UnixDatagram) -> Result<()> {
    let (rd, wr) = pipe2(OFlag::O_CLOEXEC)?;
    send(sock, b"BARRIER=1", &[wr.as_raw_fd()])?;
    drop(wr);
    let mut entry = libc::pollfd {
        fd: rd.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: entry is a writable single pollfd. rd stays live until return.
    let rc = unsafe { libc::poll(&mut entry, 1, 5000) };
    if rc < 0 {
        return Err(Error::last_os_error());
    }
    if rc == 0 || entry.revents != libc::POLLHUP {
        return Err(bad("systemd descriptor barrier timed out"));
    }
    Ok(())
}

/// Optional probes must also survive manager handover. Exclude fallback
/// attachments without a kernel link identity before advertising coverage.
pub(super) fn native_link(fd: impl AsFd) -> bool {
    Inventory::default().link(fd).is_ok()
}

#[derive(Default)]
struct Inventory {
    links: BTreeSet<(u32, u32, u32)>,
    pins: Vec<(u64, u64, bool)>,
    scopes: BTreeMap<u64, (u32, u32, File)>,
}
impl Inventory {
    fn link(&mut self, fd: impl AsFd) -> Result<()> {
        let fd = fd.as_fd().as_raw_fd();
        // Validate the descriptor kind using kernel fdinfo fields, never a
        // user-chosen file name or the spelling of the anonymous inode.
        let fields = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        let number = |prefix: &str| {
            fields
                .lines()
                .find_map(|line| line.strip_prefix(prefix)?.trim().parse::<u32>().ok())
        };
        let id = number("link_id:").ok_or_else(|| bad("handover requires native BPF links"))?;
        let mut info = libbpf_sys::bpf_link_info::default();
        let mut len = std::mem::size_of_val(&info) as u32;
        // SAFETY: live fd, zeroed output buffer and its exact byte length.
        let rc = unsafe { libbpf_sys::bpf_link_get_info_by_fd(fd, &mut info, &mut len) };
        if rc != 0
            || len < 12
            || info.id == 0
            || info.prog_id == 0
            || info.type_ == 0
            || info.id != id
            || number("prog_id:") != Some(info.prog_id)
            || !self.links.insert((info.id, info.prog_id, info.type_))
            || self.links.len() > MAX_LINKS
        {
            return Err(bad("invalid or repeated BPF link identity"));
        }
        Ok(())
    }
    fn pin(&mut self, pin: &File) -> Result<()> {
        let st = pin.metadata()?;
        if !(st.is_dir() || st.is_file()) || st.ino() == 0 || self.pins.len() >= MAX_PINS {
            return Err(bad("invalid retained file identity"));
        }
        self.pins.push((st.dev(), st.ino(), st.is_dir()));
        Ok(())
    }
    fn scope(&mut self, zone: u32, uid: u32, pin: File) -> Result<()> {
        let st = pin.metadata()?;
        if !st.is_dir()
            || st.dev() != fs::metadata("/sys/fs/cgroup")?.dev()
            || st.ino() <= 1
            || !(1000..60000).contains(&uid)
            || zone == 0
            || self.scopes.len() >= 32
            || self.scopes.insert(st.ino(), (zone, uid, pin)).is_some()
        {
            return Err(bad("invalid external scope pin"));
        }
        Ok(())
    }
    // A consistency check over the manager-owned descriptors, never a
    // signature or a source of policy. The replacement always reloads
    // trusted configuration, executable identities and the confirmed policy.
    fn name(&mut self) -> Result<String> {
        if self.links.is_empty() || self.pins.is_empty() {
            return Err(bad("incomplete BPF generation"));
        }
        self.pins.sort_unstable();
        let mut hash = Sha256::new();
        hash.update(NAME);
        for (link, prog, kind) in &self.links {
            hash.update([b'L']);
            hash.update(link.to_le_bytes());
            hash.update(prog.to_le_bytes());
            hash.update(kind.to_le_bytes());
        }
        for &(dev, ino, dir) in &self.pins {
            hash.update([b'P', u8::from(dir)]);
            hash.update(dev.to_le_bytes());
            hash.update(ino.to_le_bytes());
        }
        for (id, (zone, uid, _)) in &self.scopes {
            hash.update([b'Z']);
            hash.update(id.to_le_bytes());
            hash.update(zone.to_le_bytes());
            hash.update(uid.to_le_bytes());
        }
        Ok(format!("{NAME}{:x}", hash.finalize()))
    }
}

// systemd 249 rejects direct O_PATH descriptors with EBADF. Keep directory
// and executable pins in bounded, anonymous AF_UNIX datagrams instead. The
// manager receives all native BPF links directly, plus one socket per batch.
// PEEK validates the file references without consuming them on failed starts.
fn inspect_pins(socket: &File, inventory: &mut Inventory) -> Result<()> {
    let mut text = [0; 32];
    let mut controls = nix::cmsg_space!([RawFd; 256]);
    let mut pins = Vec::new();
    let n = {
        let mut io = [IoSliceMut::new(&mut text)];
        let msg = socket::recvmsg::<()>(
            socket.as_raw_fd(),
            &mut io,
            Some(&mut controls),
            MsgFlags::MSG_PEEK | MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
        )?;
        for c in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = c {
                for fd in fds {
                    // SAFETY: SCM_RIGHTS created a new descriptor per entry.
                    pins.push(unsafe { File::from_raw_fd(fd) });
                }
            }
        }
        if msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        {
            return Err(bad("truncated inode inventory"));
        }
        msg.bytes
    };
    if let Some([a, b, c, d, e, f, g, h]) = text.get(..n).and_then(|t| t.strip_prefix(SCOPE)) {
        if pins.len() != 1 {
            return Err(bad("unexpected external pin count"));
        }
        return inventory.scope(
            u32::from_le_bytes([*a, *b, *c, *d]),
            u32::from_le_bytes([*e, *f, *g, *h]),
            pins.pop().ok_or_else(|| bad("missing external scope"))?,
        );
    }
    if text.get(..n) != Some(MAGIC) || pins.is_empty() || pins.len() > PIN_BATCH {
        return Err(bad("unrecognized inode inventory"));
    }
    for pin in &pins {
        inventory.pin(pin)?;
    }
    Ok(())
}

fn inherited() -> Result<Vec<String>> {
    let pid = env::var_os("LISTEN_PID");
    let fds = env::var_os("LISTEN_FDS");
    let names = env::var_os("LISTEN_FDNAMES");
    if pid.is_none() && fds.is_none() && names.is_none() {
        return Ok(Vec::new());
    }
    let pid = pid.as_deref().and_then(|v| v.to_str()?.parse::<u32>().ok());
    let n = fds
        .as_deref()
        .and_then(|v| v.to_str()?.parse::<usize>().ok())
        .filter(|n| (1..=MAX_STORE).contains(n))
        .ok_or_else(|| bad("invalid systemd descriptor count"))?;
    let names = names
        .as_deref()
        .and_then(|v| v.to_str())
        .ok_or_else(|| bad("no systemd descriptor names"))?;
    let names: Vec<_> = names.split(':').map(str::to_owned).collect();
    if pid != Some(std::process::id())
        || names.len() != n
        || names.iter().any(|name| {
            !name
                .strip_prefix(NAME)
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    {
        return Err(bad("unexpected systemd descriptor owner or name"));
    }
    Ok(names)
}

pub struct Handover {
    managed: bool,
    previous: BTreeMap<String, Vec<File>>,
    committed: bool,
    scopes: BTreeMap<u64, (u32, u32, File)>,
}
impl Handover {
    /// Call exactly once at service startup, before opening other descriptors.
    /// Only the packaged unit accepts descriptor activation from PID 1.
    pub fn receive() -> Result<Self> {
        let managed = env::var_os("HEARTH_LINK_STORE").is_some_and(|v| v == "1");
        let names = inherited()?;
        // SAFETY: getppid takes no arguments.
        if managed
            && (unsafe { libc::getppid() } != 1
                || env::var_os("NOTIFY_SOCKET").is_none_or(|v| v != "/run/systemd/notify"))
        {
            return Err(bad("link handover requires the system service manager"));
        }
        if !managed && !names.is_empty() {
            return Err(bad("unexpected descriptor activation"));
        }
        let mut previous: BTreeMap<String, Vec<File>> = BTreeMap::new();
        for (i, name) in names.into_iter().enumerate() {
            let fd = 3 + i as RawFd;
            // SAFETY: systemd transfers ownership of fds 3..3+LISTEN_FDS at
            // exec with CLOEXEC cleared. Require that state and immediately
            // mark each descriptor close-on-exec before taking ownership.
            let handle = unsafe {
                if libc::fcntl(fd, libc::F_GETFD) != 0
                    || libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) != 0
                {
                    return Err(bad("missing or already claimed activation descriptor"));
                }
                File::from_raw_fd(fd)
            };
            previous.entry(name).or_default().push(handle);
        }
        let mut scopes = BTreeMap::new();
        for (expected, files) in &previous {
            let mut inventory = Inventory::default();
            for file in files {
                if file.metadata()?.file_type().is_socket() {
                    inspect_pins(file, &mut inventory)?;
                } else {
                    inventory.link(file)?;
                }
            }
            if inventory.name()? != *expected {
                return Err(bad("incomplete or changed kernel descriptor set"));
            }
            for (id, (zone, uid, pin)) in inventory.scopes {
                if let Some((z, u, _)) = scopes.insert(id, (zone, uid, pin)) {
                    if z != zone || u != uid {
                        return Err(bad("conflicting retained scopes"));
                    }
                }
            }
        }
        Ok(Self {
            managed,
            previous,
            committed: false,
            scopes,
        })
    }

    /// Validated dedicated directory identities from previous generations.
    /// Keep the actual link set until every survivor has a replacement fence.
    pub fn take_external(&mut self) -> Vec<(u32, u32, File)> {
        std::mem::take(&mut self.scopes).into_values().collect()
    }

    /// Called only after live probes, policy restoration and scope binding.
    /// Report true only after PID 1 has accepted and retained the store.
    pub fn commit(&mut self, plane: Option<&Plane>, notify: &UnixDatagram) -> Result<bool> {
        if self.committed {
            return Err(bad("handover already committed"));
        }
        self.committed = true;
        if !self.managed {
            return Ok(false);
        }
        if notify
            .peer_addr()?
            .as_pathname()
            .is_none_or(|s| s != std::path::Path::new("/run/systemd/notify"))
        {
            return Err(bad("unexpected manager notification endpoint"));
        }
        if let Some(plane) = plane {
            self.store(plane, notify)?;
        }
        for name in self.previous.keys() {
            let text = format!("FDSTOREREMOVE=1\nFDNAME={name}");
            if notify.send(text.as_bytes())? != text.len() {
                return Err(bad("short descriptor removal"));
            }
        }
        if !self.previous.is_empty() {
            barrier(notify)?;
            self.previous.clear();
        }
        Ok(plane.is_some())
    }

    fn store(&self, plane: &Plane, notify: &UnixDatagram) -> Result<()> {
        let mut inventory = Inventory::default();
        let mut descriptors = Vec::new();
        for link in &plane._links {
            inventory.link(link)?;
            descriptors.push(link.as_fd().as_raw_fd());
        }
        let mut pins = Vec::new();
        let images = plane
            .file_rules
            .values()
            .flat_map(|rule| &rule.pins)
            .map(|(_, file, _)| file);
        for file in plane._anchors.iter().chain(images) {
            inventory.pin(file)?;
            pins.push(file.as_raw_fd());
        }
        for (zone, uid, file) in plane.external.values() {
            inventory.scope(*zone, *uid, file.try_clone()?)?;
        }
        let name = inventory.name()?;
        if self.previous.contains_key(&name) {
            return Err(bad("duplicate kernel generation"));
        }
        let mut checks = Vec::new();
        let mut batches = Vec::new();
        for group in pins.chunks(PIN_BATCH) {
            let (writer, reader) = UnixDatagram::pair()?;
            send(&writer, MAGIC, group)?;
            descriptors.push(reader.as_raw_fd());
            checks.push(writer);
            batches.push(reader);
        }
        for (zone, uid, file) in inventory.scopes.values() {
            let (writer, reader) = UnixDatagram::pair()?;
            let mut record = SCOPE.to_vec();
            record.extend_from_slice(&zone.to_le_bytes());
            record.extend_from_slice(&uid.to_le_bytes());
            send(&writer, &record, &[file.as_raw_fd()])?;
            descriptors.push(reader.as_raw_fd());
            checks.push(writer);
            batches.push(reader);
        }
        if descriptors.len() + self.previous.values().map(Vec::len).sum::<usize>() > MAX_STORE {
            return Err(bad("not enough systemd descriptor slots"));
        }
        send(
            notify,
            format!("FDSTORE=1\nFDNAME={name}").as_bytes(),
            &descriptors,
        )?;
        drop(batches);
        barrier(notify)?;
        // Even a manager with no descriptor store accepts notify packets.
        // Confirm each peer is still held after the barrier. All inode-pin
        // sockets occur after the link fds in the one SCM_RIGHTS message.
        for writer in checks {
            writer.set_nonblocking(true)?;
            if writer.send(b"retained").ok() != Some(8) {
                return Err(bad("systemd did not retain the kernel generation"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        os::{fd::OwnedFd, unix::fs::OpenOptionsExt},
    };

    fn inventory() -> Inventory {
        Inventory {
            links: BTreeSet::from([(1, 2, 3)]),
            pins: Vec::new(),
            scopes: BTreeMap::new(),
        }
    }

    #[test]
    fn duplicate_and_reordered_file_references() -> Result<()> {
        let root = File::open("/")?;
        let file = File::open("/proc/self/exe")?;
        let mut a = inventory();
        let mut b = inventory();
        a.pin(&file)?;
        a.pin(&root)?;
        b.pin(&root)?;
        b.pin(&file)?;
        let expected = a.name()?;
        assert_eq!(expected, b.name()?);
        let mut changed = inventory();
        changed.pin(&root)?;
        changed.pin(&root)?;
        assert_ne!(changed.name()?, expected);
        assert!(inventory().name().is_err());
        assert!(inventory().link(&file).is_err());
        Ok(())
    }

    #[test]
    fn file_pin_lifetime_and_nonconsuming_validation() -> Result<()> {
        let (writer, reader) = UnixDatagram::pair()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open("/")?;
        let mut good = inventory();
        good.pin(&file)?;
        let expected = good.name()?;
        send(&writer, MAGIC, &[file.as_raw_fd()])?;
        drop(file);
        drop(writer);
        let fd = File::from(OwnedFd::from(reader));
        for _ in 0..3 {
            let mut actual = inventory();
            inspect_pins(&fd, &mut actual)?;
            assert_eq!(actual.name()?, expected);
        }
        Ok(())
    }

    #[test]
    fn reject_truncated_and_unknown_inventories() -> Result<()> {
        for message in [&b"wrong"[..], &[b'X'; 70], MAGIC] {
            let (tx, rx) = UnixDatagram::pair()?;
            tx.send(message)?;
            let fd = File::from(OwnedFd::from(rx));
            assert!(inspect_pins(&fd, &mut inventory()).is_err());
        }
        Ok(())
    }

    #[test]
    fn manager_barrier_and_retention_probe() -> Result<()> {
        let (tx, rx) = UnixDatagram::pair()?;
        let manager = std::thread::spawn(move || {
            let mut data = [0; 32];
            // recv without control space releases the SCM_RIGHTS pipe end.
            rx.recv(&mut data).map(|n| (data, n))
        });
        barrier(&tx)?;
        let (data, n) = manager
            .join()
            .map_err(|_| bad("manager fixture failed"))??;
        assert_eq!(data.get(..n), Some(b"BARRIER=1".as_slice()));
        assert!(tx.send(b"retained").is_err());
        Ok(())
    }
}

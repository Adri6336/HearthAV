// SPDX-License-Identifier: GPL-2.0-only
//! Optional XDP links. Unlike shareable cgroup and LSM links, a single
//! XDP slot cannot be occupied by overlapping generations. Hold only our
//! own native link fds, never a persistent or replacement attachment.
use super::{bad, put, Object, Plane, WallMode, ZERO};
use libbpf_rs::{
    query::{LinkInfo, LinkTypeInfo},
    MapCore, MapFlags, MapHandle, MapType, Xdp, XdpFlags,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Error, Result},
    net::IpAddr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

const LINKS: usize = 32;
const INVENTORY: usize = 1024;

#[derive(Default)]
pub(super) struct Interfaces {
    links: BTreeMap<u32, (OwnedFd, bool)>,
    pub(super) available: bool,
    pub(super) skipped: usize,
}

fn live(fd: BorrowedFd<'_>, index: u32) -> bool {
    LinkInfo::from_fd(fd)
        .is_ok_and(|i| matches!(i.info, LinkTypeInfo::Xdp(x) if x.ifindex == index))
}

fn attach(prog: BorrowedFd<'_>, index: u32) -> Option<(OwnedFd, bool)> {
    let ifindex = i32::try_from(index).ok()?;
    let options = Xdp::new(prog).query(ifindex, XdpFlags::NONE).ok()?;
    if options.attach_mode != 0
        || options.prog_id != 0
        || options.drv_prog_id != 0
        || options.skb_prog_id != 0
        || options.hw_prog_id != 0
    {
        return None;
    }
    for flags in [
        libbpf_sys::XDP_FLAGS_DRV_MODE,
        libbpf_sys::XDP_FLAGS_SKB_MODE,
    ] {
        let opts = libbpf_sys::bpf_link_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_link_create_opts>() as _,
            flags,
            ..Default::default()
        };
        // SAFETY: live program, validated ifindex and initialized options.
        // BPF_LINK_CREATE cannot take over an existing XDP attachment.
        let fd = unsafe {
            libbpf_sys::bpf_link_create(prog.as_raw_fd(), ifindex, libbpf_sys::BPF_XDP, &opts)
        };
        if fd >= 0 {
            // SAFETY: successful link creation returned a new owned fd.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            return live(fd.as_fd(), index)
                .then_some((fd, flags == libbpf_sys::XDP_FLAGS_SKB_MODE));
        }
        if !matches!(fd,n if n == -libc::EOPNOTSUPP || n == -libc::EINVAL || n == -libc::ENOTTY) {
            return None;
        }
    }
    None
}

fn devices() -> Result<(BTreeSet<u32>, usize)> {
    let mut indices = BTreeSet::new();
    let mut skipped = 0;
    for (n, entry) in fs::read_dir("/sys/class/net")?.enumerate() {
        if n == 256 {
            skipped += 1;
            break;
        }
        let path = entry?.path();
        let index = |s: &str| {
            fs::read_to_string(path.join(s))
                .ok()?
                .trim()
                .parse::<u32>()
                .ok()
        };
        // Ethernet only. Loopback, point-to-point and tunnel devices can
        // have arbitrary link headers, so leave them to the socket plane.
        match (index("type"), index("ifindex")) {
            (Some(1), Some(i)) if i > 0 && i <= i32::MAX as u32 => {
                indices.insert(i);
            }
            (None, _) | (_, None) => skipped += 1,
            _ => {}
        }
    }
    Ok((indices, skipped))
}

impl Interfaces {
    pub(super) fn new(obj: &Object) -> Self {
        Self {
            available: obj.progs().any(|p| p.name() == "wall_xdp" && p.autoload()),
            ..Self::default()
        }
    }

    pub(super) fn generic(&self) -> usize {
        self.links.values().filter(|(_, generic)| *generic).count()
    }

    pub(super) fn count(&self) -> usize {
        self.links.len()
    }

    pub(super) fn link_ids(&self) -> Vec<u32> {
        self.links
            .values()
            .filter_map(|(fd, _)| LinkInfo::from_fd(fd.as_fd()).ok().map(|i| i.id))
            .filter(|&id| id != 0)
            .collect()
    }

    pub(super) fn refresh(&mut self, obj: &Object, mode: WallMode) -> Result<()> {
        if mode == WallMode::Off {
            self.links.clear();
            self.skipped = 0;
            return Ok(());
        }
        self.skipped = 1;
        let (indices, skipped) = devices()?;
        if !self.available {
            self.skipped = skipped + indices.len();
            return Ok(());
        }
        let prog = obj
            .progs()
            .find(|p| p.name() == "wall_xdp" && p.autoload())
            .ok_or_else(|| bad("missing XDP program"))?;
        self.links
            .retain(|k, (fd, _)| indices.contains(k) && live(fd.as_fd(), *k));
        self.skipped = skipped;
        for index in indices {
            if self.links.contains_key(&index) {
                continue;
            }
            if self.links.len() >= LINKS {
                self.skipped += 1;
                continue;
            }
            if let Some(fd) = attach(prog.as_fd(), index) {
                self.links.insert(index, fd);
            } else {
                self.skipped += 1;
            }
        }
        Ok(())
    }
}

fn neighbor_key(index: u32, ip: IpAddr, mac: [u8; 6]) -> Result<([u8; 24], [u8; 8])> {
    if index == 0
        || index > i32::MAX as u32
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip != ip.to_canonical()
        || matches!(ip,IpAddr::V4(v4) if v4.is_broadcast())
        || mac[0] & 1 != 0
        || mac == [0; 6]
    {
        return Err(bad("invalid trusted neighbor"));
    }
    let mut key = [0; 24];
    let mut value = [0; 8];
    key[..4].copy_from_slice(&index.to_ne_bytes());
    match ip {
        IpAddr::V4(v4) => {
            key[4] = 2;
            key[8..12].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            key[4] = 10;
            key[8..24].copy_from_slice(&v6.octets());
        }
    }
    value[..6].copy_from_slice(&mac);
    Ok((key, value))
}

impl Plane {
    /// Check our link in the kernel for this interface now. Cached
    /// aggregate counts cannot establish that a pinned peer is covered.
    pub fn wall_interface_covered(&self, ifindex: u32) -> bool {
        self.wall
            .as_ref()
            .filter(|wall| wall.mode != WallMode::Off)
            .and_then(|wall| wall.interfaces.links.get(&ifindex))
            .is_some_and(|(fd, _)| live(fd.as_fd(), ifindex))
    }

    /// Reconcile interface additions and removals without disturbing
    /// other XDP owners. Counters expose unsupported and busy interfaces.
    pub fn refresh_wall_interfaces(&mut self) -> Result<()> {
        let Some(wall) = &mut self.wall else {
            return Ok(());
        };
        wall.interfaces.refresh(&self.obj, wall.mode)
    }

    /// Publish administrator-supplied pins as one frozen map. A malformed
    /// inventory, duplicate or partial update leaves the prior map active.
    pub fn replace_wall_neighbors(&mut self, entries: &[(u32, IpAddr, [u8; 6])]) -> Result<()> {
        if self.wall.is_none() || entries.len() > INVENTORY {
            return Err(bad("invalid wall neighbor inventory"));
        }
        if !self
            .wall
            .as_ref()
            .is_some_and(|wall| wall.interfaces.available)
        {
            return if entries.is_empty() {
                Ok(())
            } else {
                Err(bad("HearthWall XDP unavailable"))
            };
        }
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as _,
            map_flags: libbpf_sys::BPF_F_RDONLY_PROG,
            ..Default::default()
        };
        let inventory = MapHandle::create(
            MapType::Hash,
            Some("hw_pins"),
            24,
            8,
            INVENTORY as u32,
            &opts,
        )
        .map_err(Error::other)?;
        for &(index, ip, mac) in entries {
            let (key, value) = neighbor_key(index, ip, mac)?;
            inventory
                .update(&key, &value, MapFlags::NO_EXIST)
                .map_err(Error::other)?;
        }
        inventory.freeze().map_err(Error::other)?;
        put(
            &self.obj,
            "hw_neighbors",
            &ZERO,
            &inventory.as_fd().as_raw_fd().to_ne_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unambiguous_unicast_neighbors_can_be_pinned() {
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let mac = [2, 0, 1, 2, 3, 4];
        let (k, v) = neighbor_key(258, ip, mac).unwrap();
        assert_eq!(k[..4], 258u32.to_ne_bytes());
        assert_eq!(k[4..8], 2u32.to_ne_bytes());
        assert_eq!(k[8..12], [192, 0, 2, 9]);
        assert_eq!(k[12..], [0; 12]);
        assert_eq!(v, [2, 0, 1, 2, 3, 4, 0, 0]);
        let (k, _) = neighbor_key(2, "fe80::1".parse().unwrap(), mac).unwrap();
        assert_eq!(k[4..8], 10u32.to_ne_bytes());
        assert_eq!(
            k[8..24],
            "fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );
        for index in [0, u32::MAX] {
            assert!(neighbor_key(index, ip, mac).is_err());
        }
        for mac in [[0; 6], [1, 2, 3, 4, 5, 6], [255; 6]] {
            assert!(neighbor_key(1, ip, mac).is_err());
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "239.0.0.1",
            "::",
            "::1",
            "ff02::1",
            "::ffff:192.0.2.9",
        ] {
            assert!(neighbor_key(2, ip.parse().unwrap(), mac).is_err());
        }
    }
}

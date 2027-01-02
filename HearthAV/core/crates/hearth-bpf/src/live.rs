// SPDX-License-Identifier: GPL-2.0-only
mod handover;
mod udp;
mod wall;
mod wall_actor;
mod wall_interfaces;
use crate::{anchors::Anchors, labels::LABELS, safemode, wire::*};
pub use handover::Handover;
use libbpf_rs::{
    btf::{
        types::{Composite, Func, FuncProto, MemberAttr, Struct},
        Btf,
    },
    Link, Map, MapCore, MapFlags, MapHandle, MapType, Object, ObjectBuilder, RingBuffer,
    RingBufferBuilder,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Error, Result},
    net::{IpAddr, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::mpsc::{sync_channel, Receiver},
    time::Duration,
};
pub use wall::{WallAction, WallMode, WallStats};

#[path = "apps.rs"]
mod apps;

const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/plane.o"));
const ZERO: [u8; 4] = [0; 4];

fn map<'a>(obj: &'a Object, name: &str) -> Result<Map<'a>> {
    obj.maps()
        .find(|m| m.autocreate() && m.name() == name)
        .ok_or_else(|| bad("missing kernel map"))
}
fn put(obj: &Object, name: &str, key: &[u8], value: &[u8]) -> Result<()> {
    map(obj, name)?
        .update(key, value, MapFlags::ANY)
        .map_err(Error::other)
}
fn read(obj: &Object, name: &str, key: &[u8]) -> Result<Vec<u8>> {
    map(obj, name)?
        .lookup(key, MapFlags::ANY)
        .map_err(Error::other)?
        .ok_or_else(|| bad("missing map value"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WallPrograms {
    Off,
    Socket,
    Complete,
}

impl WallPrograms {
    fn includes(self, name: &str) -> bool {
        match self {
            Self::Off => false,
            Self::Socket => !matches!(
                name,
                "wall_xdp"
                    | "hw_neighbors"
                    | "hw_empty"
                    | "hw_xdp_events"
                    | "hw_quarantine"
                    | "hw_open_ports"
                    | "hw_mirage_cfg"
                    | "hw_mirage_peers"
            ),
            Self::Complete => true,
        }
    }
}

fn prepare(
    lsm: bool,
    guard: bool,
    observe_udp: bool,
    wall: WallPrograms,
) -> Result<Object> {
    let btf = Btf::from_vmlinux().map_err(Error::other)?;
    let mut builder = ObjectBuilder::default();
    let _types = if observe_udp && btf.type_by_name::<Func>("nft_do_chain").is_none() {
        let types = udp::module_types()?;
        builder
            .btf_custom_path(format!("/proc/self/fd/{}", types.as_raw_fd()))
            .map_err(Error::other)?;
        Some(types)
    } else {
        None
    };
    let mut open = builder.open_memory(ELF).map_err(Error::other)?;
    let arity = |s: &str| {
        btf.type_by_name::<Func>(s)
            .and_then(|f| f.next_type())
            .and_then(|t| FuncProto::try_from(t).ok())
            .map(|f| f.len())
            .unwrap_or(0)
    };
    let rename = arity("security_path_rename") >= 4;
    let unlink = arity("security_path_unlink") == 2;
    let trunc = arity("security_path_truncate") == 1;
    let attr = arity("security_inode_setattr");
    if !trunc && !matches!(attr, 2 | 3) {
        return Err(bad("unsupported truncate hooks"));
    }
    let bpf_arity = arity("bpf_lsm_bpf");
    if lsm && !matches!(bpf_arity, 3 | 4) {
        return Err(bad("unsupported bpf hook"));
    }
    let lsm_file_trunc = arity("bpf_lsm_file_truncate") == 1;
    let lsm_mkdir_arity = arity("bpf_lsm_inode_mkdir");
    let lsm_mknod_arity = arity("bpf_lsm_inode_mknod");
    let lsm_setattr_arity = arity("bpf_lsm_inode_setattr");
    let lsm_setxattr_arity = arity("bpf_lsm_inode_setxattr");
    let lsm_removexattr_arity = arity("bpf_lsm_inode_removexattr");
    for mut map in open.maps_mut() {
        let name = map.name().to_str().unwrap_or("");
        if name.starts_with("hw_") && !wall.includes(name) {
            map.set_autocreate(false).map_err(Error::other)?;
        }
    }
    for mut prog in open.progs_mut() {
        let enable = match prog.name().to_str().unwrap_or("") {
            "hw_verify_task" => false, // Optional, loaded only for an explicit Strict check.
            name if name.starts_with("wall_") => wall.includes(name),
            "guard_bpf4" => lsm && bpf_arity == 4,
            "guard_bpf3" => lsm && bpf_arity == 3,
            "guard_file_truncate" => guard && lsm_file_trunc,
            "guard_mkdir3" => guard && lsm_mkdir_arity == 3,
            "guard_mknod4" => guard && lsm_mknod_arity == 4,
            "guard_setattr3" => guard && lsm_setattr_arity == 3,
            "guard_setattr2" => guard && lsm_setattr_arity == 2,
            "guard_setxattr6" => guard && lsm_setxattr_arity == 6,
            "guard_setxattr5" => guard && lsm_setxattr_arity == 5,
            "guard_removexattr3" => guard && lsm_removexattr_arity == 3,
            "guard_removexattr2" => guard && lsm_removexattr_arity == 2,
            "hearth_file_truncate" => lsm && lsm_file_trunc,
            "hearth_sb_mount" => lsm && arity("bpf_lsm_sb_mount") == 5,
            "hearth_move_mount" => lsm && arity("bpf_lsm_move_mount") == 2,
            "hearth_symlink" => lsm && arity("bpf_lsm_path_symlink") == 3,
            "udp_packet" | "udp_verdict" => lsm && observe_udp,
            name if name.starts_with("guard_") => guard,
            "close_tcp" | "close_udp" => lsm && arity("bpf_sock_destroy") == 1,
            "audit_tasks" | "audit_task_starts" | "audit_progs" => lsm,
            name if name.starts_with("dns_") => lsm,
            // Telemetry comes from the decision itself on LSM boots.
            "on_connect" | "on_sendmsg" => !lsm,
            "on_path_rename" => rename,
            "on_inode_rename" => !rename,
            "on_path_unlink" => unlink,
            "on_inode_unlink" => !unlink,
            "on_path_truncate" => trunc,
            "on_file_truncate" => arity("security_file_truncate") == 1,
            "on_setattr" => !trunc && attr == 3,
            "on_old_setattr" => !trunc && attr == 2,
            _ => match prog.section().to_str().unwrap_or("").split('/').next() {
                Some("lsm") => lsm,
                Some("cgroup") => !lsm,
                _ => true,
            },
        };
        prog.set_autoload(enable);
    }
    open.load().map_err(Error::other)
}

pub(crate) fn identity(dev: u64, ino: u64) -> Result<[u8; 16]> {
    if ino == 0 || libc::major(dev) > 4095 || libc::minor(dev) >= 1 << 20 {
        return Err(bad("unexpected anchor identity"));
    }
    let dev = (libc::major(dev) << 20) | libc::minor(dev);
    let mut buf = [0; 16];
    buf[..8].copy_from_slice(&ino.to_ne_bytes());
    buf[8..12].copy_from_slice(&dev.to_ne_bytes());
    Ok(buf)
}
fn composite_field_byte_offset(
    btf: &Btf<'_>,
    comp: Composite<'_>,
    field: &str,
    base_bit_off: u32,
    depth: u8,
) -> Option<u32> {
    if depth > 4 {
        return None;
    }
    for member in comp.iter() {
        let bit_off = match member.attr {
            MemberAttr::Normal { offset } => base_bit_off.checked_add(offset)?,
            MemberAttr::BitField { .. } => continue,
        };
        match member.name.and_then(|n| n.to_str()) {
            Some(name) if name == field => {
                if bit_off % 8 != 0 {
                    return None;
                }
                let byte_off = bit_off / 8;
                return (byte_off < 65536).then_some(byte_off);
            }
            None => {
                if let Some(nested) = btf
                    .type_by_id::<Composite>(member.ty)
                    .and_then(|c| composite_field_byte_offset(btf, c, field, bit_off, depth + 1))
                {
                    return Some(nested);
                }
            }
            _ => {}
        }
    }
    None
}

fn btrfs_layout_from_btf(btf: &Btf<'_>) -> Option<[u8; 16]> {
    let bi = btf.type_by_name::<Struct>("btrfs_inode")?;
    let br = btf.type_by_name::<Struct>("btrfs_root")?;
    let vfs_inode_off = composite_field_byte_offset(btf, bi.into(), "vfs_inode", 0, 0)?;
    let root_off = composite_field_byte_offset(btf, bi.into(), "root", 0, 0)?;
    let anon_dev_off = composite_field_byte_offset(btf, br.into(), "anon_dev", 0, 0)?;
    if vfs_inode_off == root_off {
        return None;
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&vfs_inode_off.to_ne_bytes());
    out[4..8].copy_from_slice(&root_off.to_ne_bytes());
    out[8..12].copy_from_slice(&anon_dev_off.to_ne_bytes());
    out[12..16].copy_from_slice(&1u32.to_ne_bytes());
    Some(out)
}

fn resolve_btrfs_layout() -> [u8; 16] {
    if Path::new("/sys/kernel/btf/btrfs").exists() {
        if let Ok(merged) = udp::module_types_for("btrfs") {
            let path = format!("/proc/self/fd/{}", merged.as_raw_fd());
            if let Ok(btf) = Btf::from_path(&path) {
                if let Some(cfg) = btrfs_layout_from_btf(&btf) {
                    return cfg;
                }
            }
        }
        if let Ok(btf) = Btf::from_path("/sys/kernel/btf/btrfs") {
            if let Some(cfg) = btrfs_layout_from_btf(&btf) {
                return cfg;
            }
        }
    }
    if let Ok(vmlinux) = Btf::from_vmlinux() {
        if let Some(cfg) = btrfs_layout_from_btf(&vmlinux) {
            return cfg;
        }
    }
    [0u8; 16]
}

struct Account {
    home: Option<String>,
    home_id: [u8; 16],
    lost: u64,
}

// libbpf callbacks run synchronously inside consume_raw_n. Bound each
// consumer by its own queue capacity. The normal lane can never occupy a
// priority slot or defer a ready priority record until the next poll.
const LANE_BATCH: usize = 1024;
struct Lane {
    ring: RingBuffer<'static>,
    receiver: Receiver<[u8; 128]>,
}

impl Lane {
    fn open(obj: &Object, name: &str) -> Result<Self> {
        let (tx, receiver) = sync_channel(LANE_BATCH);
        let source = map(obj, name)?;
        let mut builder = RingBufferBuilder::new();
        builder
            .add(&source, move |bytes| {
                let Ok(mut frame) = <[u8; 128]>::try_from(bytes) else {
                    return -libc::EINVAL;
                };
                sanitize(&mut frame);
                if tx.try_send(frame).is_err() {
                    return -libc::ENOBUFS;
                }
                0
            })
            .map_err(Error::other)?;
        Ok(Self {
            ring: builder.build().map_err(Error::other)?,
            receiver,
        })
    }

    fn wait_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: libbpf owns this epoll descriptor throughout the lane's lifetime.
        unsafe { BorrowedFd::borrow_raw(self.ring.epoll_fd()) }
    }

    fn pollfd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.ring.epoll_fd(),
            events: libc::POLLIN,
            revents: 0,
        }
    }

    fn drain(
        &self,
        users: &BTreeMap<u32, Account>,
        out: &mut Vec<[u8; 128]>,
        limit: usize,
    ) -> Result<()> {
        let rc = self.ring.consume_raw_n(limit);
        out.extend(self.receiver.try_iter().filter(|f| accepted(f, users)));
        if rc < 0 {
            return Err(Error::from_raw_os_error(rc.saturating_neg()));
        }
        Ok(())
    }
}

fn accepted(frame: &[u8; 128], users: &BTreeMap<u32, Account>) -> bool {
    let uid = u32::from_ne_bytes([frame[68], frame[69], frame[70], frame[71]]);
    if users.contains_key(&uid) {
        return true;
    }
    let kind = u32::from_ne_bytes([frame[60], frame[61], frame[62], frame[63]]);
    let category = u32::from_ne_bytes([frame[64], frame[65], frame[66], frame[67]]);
    let reason = u32::from_ne_bytes([frame[124], frame[125], frame[126], frame[127]]);
    // Host-wide LSM BPF program-load, self-defense, and honey-decoy alerts cross enrollment.
    if (kind == 16 && reason == 8) || reason == 2 || (kind == 3 && reason == 4) {
        return true;
    }
    // High-signal root/system-UID APT audits (UID < 1000 only). The service
    // routes these separately and never exports another user's data.
    uid < 1000
        && reason == 0
        && ((kind == 1 && matches!(category, 9 | 10))
            || (matches!(kind, 7 | 12 | 13 | 14 | 16) && category == 0))
}

#[cfg_attr(test, derive(Default))]
pub struct Delivery {
    pub udp_candidates: u64,
    pub udp_matched: u64,
    pub socket_denied: u64,
    pub packet_denied: u64,
    pub queued: u64,
    pub preview_socket: u64,
    pub preview_packet: u64,
    pub preview_queued: u64,
    pub udp_nested: u64,
    pub udp_expired: u64,
    pub udp_changed: u64,
    pub udp_store_fail: u64,
    pub udp_output: u64,
    pub udp_returned: u64,
    pub udp_overflow: u64,
    pub udp_lost: u64,
    pub udp_session: bool,
    pub drops: u64,
}

impl Delivery {
    /// Explicit observation faults. A send may end before the output hook,
    /// a permitted reply may not match, and a return may still be in flight.
    pub fn udp_loss_recorded(&self) -> bool {
        self.udp_store_fail != 0
            || self.udp_expired != 0
            || self.udp_overflow != 0
            || self.udp_lost != 0
    }
}

pub struct Plane {
    _links: Vec<Link>,
    udp_reporting: bool,
    priority: Lane,
    telemetry: Lane,
    wall: Option<wall::Wall>,
    _anchors: Vec<File>,
    obj: Object,
    users: BTreeMap<u32, Account>,
    drops: MapHandle,
    losses: Losses,
    file_rules: BTreeMap<u32, FileRule>,
    stubs: BTreeMap<u32, u16>,
    external: BTreeMap<u64, (u32, u32, File)>,
    epoch: u64,
    slot: u32,
    service_map: u32,
    lsm: bool,
}
impl Plane {
    pub fn load(uids: &[u32], lsm: bool) -> Result<Self> {
        Self::start(uids, lsm, false, false, None)
    }

    /// Experimental opt-in mode. Existing FDs, privileged administrators
    /// and PID 1 stay outside the guard. Handover is explicitly managed
    /// by the service manager and does not use persistent bpffs paths.
    pub fn load_guarded(uids: &[u32]) -> Result<Self> {
        Self::start(uids, true, true, false, None)
    }

    /// Enable optional UDP observation only for a managed LSM firewall.
    pub fn load_firewall(uids: &[u32], guarded: bool) -> Result<Self> {
        Self::start(uids, true, guarded, true, None)
    }

    fn start(
        uids: &[u32],
        lsm: bool,
        guard: bool,
        firewall: bool,
        wall_mode: Option<WallMode>,
    ) -> Result<Self> {
        enroll(uids)?;
        if safemode(&fs::read_to_string("/proc/cmdline")?) {
            return Err(bad("kernel safe mode"));
        }
        // Optional observation uses module BTF and conntrack fields that
        // can be absent even when the enforcement hooks are fully supported.
        // Never downgrade or disable an enforcement hook on probe failure.
        let observe_udp = lsm
            && firewall
            && (Path::new("/sys/kernel/btf/nf_tables").exists()
                || Btf::from_vmlinux()
                    .is_ok_and(|btf| btf.type_by_name::<Func>("nft_do_chain").is_some()));
        let wall = wall_mode.is_some();
        let load = |programs| {
            let loaded = prepare(lsm, guard, observe_udp, programs);
            match loaded {
                Err(_) if observe_udp => prepare(lsm, guard, false, programs),
                other => other,
            }
        };
        let obj = if wall {
            // A failed optional XDP verifier must not take down socket
            // enforcement. These are fresh object loads, prior to attach.
            load(WallPrograms::Complete).or_else(|_| load(WallPrograms::Socket))?
        } else {
            load(WallPrograms::Off)?
        };
        let mut anchors = Anchors::open()?;
        if guard {
            for (identity, flag) in anchors.guarded_for_uids(uids)? {
                put(&obj, "protected_disk", &identity, &flag.to_ne_bytes())?;
            }
            MapHandle::try_from(&map(&obj, "protected_disk")?)
                .map_err(Error::other)?
                .freeze()
                .map_err(Error::other)?;
        }
        let mut users = BTreeMap::new();
        for &uid in uids {
            let (cfg, home) = anchors.account(uid);
            let mut home_id = [0u8; 16];
            home_id.copy_from_slice(&cfg[..16]);
            users.insert(
                uid,
                Account {
                    home,
                    home_id,
                    lost: 0,
                },
            );
            put(&obj, "enrolled_uids", &uid.to_ne_bytes(), &cfg)?;
            put(&obj, "drops", &uid.to_ne_bytes(), &[0; 8])?;
        }
        put(&obj, "drops", &DROP_SEQUENCE.to_ne_bytes(), &[0; 8])?;
        put(&obj, "drops", &HOST_AUDIT_DROPS.to_ne_bytes(), &[0; 8])?;
        let drops = MapHandle::try_from(&map(&obj, "drops")?).map_err(Error::other)?;
        let btrfs_cfg = resolve_btrfs_layout();
        put(&obj, "btrfs_layout", &ZERO, &btrfs_cfg)?;
        for &(name, label) in LABELS {
            let mut key = [0; 32];
            key[..name.len()].copy_from_slice(name.as_bytes());
            put(&obj, "categories", &key, &label.to_ne_bytes())?;
        }
        for &(name, scope) in crate::labels::NAMES {
            let mut key = [0; 24];
            key[..name.len()].copy_from_slice(name.as_bytes());
            put(&obj, "names", &key, &scope.to_ne_bytes())?;
        }
        for name in [
            "btrfs_layout",
            "names",
            "categories",
            "drops",
            "enrolled_uids",
        ] {
            MapHandle::try_from(&map(&obj, name)?)
                .map_err(Error::other)?
                .freeze()
                .map_err(Error::other)?;
        }
        let mut cfg = [0; 24];
        cfg[..4].copy_from_slice(&std::process::id().to_ne_bytes());
        put(&obj, "self_protect_cfg", &ZERO, &cfg)?;
        let priority = Lane::open(&obj, "rb_priority")?;
        let telemetry = Lane::open(&obj, "rb_telemetry")?;
        let mut wall = wall.then(|| wall::Wall::open(&obj)).transpose()?;
        let cg = File::open("/sys/fs/cgroup")?;
        let mut links = Vec::new();
        // Never combine entry and return probes from different mechanisms.
        // A partial pair is detached before trying the compatible path.
        let mut observers = Vec::new();
        let names = ["udp_packet", "udp_verdict"];
        for p in obj
            .progs_mut()
            .filter(|p| p.autoload() && names.iter().any(|&n| p.name() == n))
        {
            if let Ok(link) = p.attach() {
                if handover::native_link(link.as_fd()) {
                    observers.push(link);
                }
            }
        }
        if observers.len() != names.len() {
            observers.clear();
        }
        for p in obj
            .progs_mut()
            .filter(|p| p.autoload() && !p.section().as_encoded_bytes().starts_with(b"iter/"))
        {
            if matches!(p.name().to_str(), Some("udp_verdict" | "udp_packet")) {
                continue;
            }
            let section = p.section().as_encoded_bytes();
            if section == b"xdp" {
                // Single-slot device links live with this daemon. Never
                // displace an existing XDP owner on a service restart.
                continue;
            }
            let link = if section.starts_with(b"cgroup/")
                || section.starts_with(b"cgroup_skb/")
                || section == b"sockops"
            {
                p.attach_cgroup(cg.as_raw_fd())
            } else {
                p.attach()
            };
            let link = link.map_err(|e| Error::other(format!("attach {:?}: {e}", p.name())))?;
            if p.name().as_encoded_bytes().starts_with(b"wall_")
                && !handover::native_link(link.as_fd())
            {
                return Err(bad("HearthWall requires native links"));
            }
            links.push(link);
        }
        let udp_reporting = !observers.is_empty() && udp::enable(&obj).is_ok();
        if udp_reporting {
            links.append(&mut observers);
        }
        drop(observers);
        if lsm {
            probe(&obj)?;
            // The load audit is active in both LSM modes. Capture the leader's
            // kernel identity before any generation becomes eligible for retention.
            let start: [u8; 8] = read(&obj, "daemon_start", &ZERO)?
                .try_into()
                .map_err(|_| bad("invalid daemon identity"))?;
            if start == [0; 8] {
                return Err(bad("daemon identity unavailable"));
            }
            cfg[8..16].copy_from_slice(&start);
        }
        if let (Some(wall), Some(mode)) = (&mut wall, wall_mode) {
            // Attach initial XDP links before freezing protected_bpf_objs so
            // active Ethernet XDP links are protected against unauthorized
            // BPF_LINK_GET_FD_BY_ID / detach (V2-046).
            if mode != WallMode::Off {
                let _ = wall.interfaces.refresh(&obj, mode);
            }
        }
        if guard {
            let protect = |kind: u32, id: u32| -> Result<()> {
                let mut key = [0; 8];
                key[..4].copy_from_slice(&kind.to_ne_bytes());
                key[4..].copy_from_slice(&id.to_ne_bytes());
                put(&obj, "protected_bpf_objs", &key, &1u32.to_ne_bytes())
            };
            // libbpf can keep a non-BPF placeholder FD for a map
            // disabled before load. Only actual maps have kernel IDs.
            for m in obj.maps().filter(|m| m.autocreate()) {
                let info = m
                    .info()
                    .map_err(|e| Error::other(format!("inspect map {:?}: {e}", m.name())))?;
                protect(1, info.info.id)?;
            }
            for link in &links {
                let info = link.info().map_err(Error::other)?;
                protect(2, info.id)?;
                protect(3, info.prog_id)?;
            }
            if let Some(wall) = &wall {
                for id in wall.interfaces.link_ids() {
                    protect(2, id)?;
                }
            }
            // Protect every loaded program ID (including wall_xdp and iter/* programs
            // attached outside the initial link vector) before freezing the map.
            for prog in obj.progs().filter(|p| p.autoload()) {
                let mut info = libbpf_sys::bpf_prog_info::default();
                let mut len = std::mem::size_of_val(&info) as u32;
                // SAFETY: live loaded BPF program fd and zeroed bpf_prog_info buffer.
                let rc = unsafe {
                    libbpf_sys::bpf_prog_get_info_by_fd(
                        prog.as_fd().as_raw_fd(),
                        &mut info,
                        &mut len,
                    )
                };
                if rc == 0 && info.id != 0 {
                    protect(3, info.id)?;
                }
            }
            MapHandle::try_from(&map(&obj, "protected_bpf_objs")?)
                .map_err(Error::other)?
                .freeze()
                .map_err(Error::other)?;
            cfg[4..8].copy_from_slice(&1u32.to_ne_bytes());
        }
        if lsm {
            put(&obj, "self_protect_cfg", &ZERO, &cfg)?;
            if read(&obj, "self_protect_cfg", &ZERO)? != cfg {
                return Err(bad("daemon identity check failed"));
            }
        }
        if let (Some(wall), Some(mode)) = (&mut wall, wall_mode) {
            wall.set_mode(&obj, mode)?;
        }
        Ok(Self {
            _links: links,
            wall,
            udp_reporting,
            priority,
            telemetry,
            _anchors: anchors.into_pins(),
            obj,
            users,
            drops,
            losses: Losses::default(),
            file_rules: BTreeMap::new(),
            stubs: BTreeMap::new(),
            external: BTreeMap::new(),
            epoch: 0,
            slot: 0,
            service_map: 0,
            lsm,
        })
    }

    /// True only when the optional owned-chain UDP observer is attached.
    pub fn udp_reporting(&self) -> bool {
        self.udp_reporting
    }

    /// Per-generation counts of monitored Strict and Lockdown events.
    pub fn delivery(&self) -> Result<Delivery> {
        let data = read(&self.obj, "delivery", &ZERO)?;
        let (
            [candidates, matched, socket, packet, queued, preview_socket, preview_packet, preview_queued, nested, expired, changed, store_fail, output, returned, overflow, lost],
            [],
        ) = data.as_chunks::<8>()
        else {
            return Err(bad("invalid delivery counters"));
        };
        Ok(Delivery {
            udp_candidates: u64::from_ne_bytes(*candidates),
            udp_matched: u64::from_ne_bytes(*matched),
            socket_denied: u64::from_ne_bytes(*socket),
            packet_denied: u64::from_ne_bytes(*packet),
            queued: u64::from_ne_bytes(*queued),
            preview_socket: u64::from_ne_bytes(*preview_socket),
            preview_packet: u64::from_ne_bytes(*preview_packet),
            preview_queued: u64::from_ne_bytes(*preview_queued),
            udp_nested: u64::from_ne_bytes(*nested),
            udp_expired: u64::from_ne_bytes(*expired),
            udp_changed: u64::from_ne_bytes(*changed),
            udp_store_fail: u64::from_ne_bytes(*store_fail),
            udp_output: u64::from_ne_bytes(*output),
            udp_returned: u64::from_ne_bytes(*returned),
            udp_overflow: u64::from_ne_bytes(*overflow),
            udp_lost: u64::from_ne_bytes(*lost),
            udp_session: false,
            drops: self.drop_count()?,
        })
    }

    fn drop_count(&self) -> Result<u64> {
        let total = read(&self.obj, "drops", &DROP_SEQUENCE.to_ne_bytes())?;
        Ok(u64::from_ne_bytes(
            total.try_into().map_err(|_| bad("invalid drop counter"))?,
        ))
    }

    /// Cumulative telemetry ring-buffer drop counts per enrolled UID plus host
    /// audit drops. Read after `delivery()` so every increment reflected in
    /// `DROP_SEQUENCE` is already visible in its owning counter.
    pub fn uid_drops(&self) -> Result<(BTreeMap<u32, u64>, u64)> {
        let mut per_uid = BTreeMap::new();
        for &uid in self.users.keys() {
            let mut value = [0; 8];
            if !self
                .drops
                .lookup_into(&uid.to_ne_bytes(), &mut value, MapFlags::ANY)
                .map_err(Error::other)?
            {
                return Err(bad("missing per-UID drop counter"));
            }
            per_uid.insert(uid, u64::from_ne_bytes(value));
        }
        let mut host = [0; 8];
        if !self
            .drops
            .lookup_into(&HOST_AUDIT_DROPS.to_ne_bytes(), &mut host, MapFlags::ANY)
            .map_err(Error::other)?
        {
            return Err(bad("missing host drop counter"));
        }
        Ok((per_uid, u64::from_ne_bytes(host)))
    }

    pub fn missing_homes(&self) -> Vec<u32> {
        self.users
            .iter()
            .filter_map(|(&uid, a)| a.home.is_none().then_some(uid))
            .collect()
    }

    pub fn missing_home(&self, uid: u32) -> bool {
        self.users.get(&uid).is_none_or(|a| a.home.is_none())
    }

    /// Both lanes use level-triggered epoll. A caller can include them in
    /// its own wait set and then drain both, including on timer wakeups.
    pub fn wait_fds(&self) -> [BorrowedFd<'_>; 2] {
        [self.priority.wait_fd(), self.telemetry.wait_fd()]
    }

    pub fn poll(&mut self, timeout: Duration) -> Result<Vec<[u8; 128]>> {
        let mut fds = [self.priority.pollfd(), self.telemetry.pollfd()];
        // SAFETY: two live pollfds. Both epoll descriptors belong to self.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout.as_millis().min(1000) as i32) } < 0 {
            let e = Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        self.drain()
    }

    pub fn drain(&mut self) -> Result<Vec<[u8; 128]>> {
        self.drain_batch(LANE_BATCH)
    }

    /// Drain up to 256 ordinary frames per pass (service.rs checkpoints every
    /// 32 frames to service control/heartbeat/priority traffic promptly).
    pub fn drain_service(&mut self) -> Result<Vec<[u8; 128]>> {
        self.drain_batch(256)
    }

    fn drain_batch(&mut self, ordinary: usize) -> Result<Vec<[u8; 128]>> {
        let mut frames = Vec::new();
        self.priority.drain(&self.users, &mut frames, LANE_BATCH)?;
        self.telemetry.drain(&self.users, &mut frames, ordinary)?;
        read_losses(&mut self.users, &mut self.losses, &mut frames, |key| {
            let mut value = [0; 8];
            if !self
                .drops
                .lookup_into(&key.to_ne_bytes(), &mut value, MapFlags::ANY)
                .map_err(Error::other)?
            {
                return Err(bad("missing drop counter"));
            }
            Ok(u64::from_ne_bytes(value))
        })?;
        Ok(frames)
    }

    /// Host audit losses have no enrolled identity and must never be fed to
    /// an account's graph, learner or sequence tracker.
    pub fn take_audit_losses(&mut self) -> u64 {
        self.losses.take_audit_losses()
    }
}

// Outside the enrolled UID range. The key set is frozen before attach.
const DROP_SEQUENCE: u32 = u32::MAX;
const HOST_AUDIT_DROPS: u32 = u32::MAX - 1;

#[derive(Default)]
struct Losses {
    sequence: u64,
    host_seen: u64,
    host_pending: u64,
}

impl Losses {
    fn take_audit_losses(&mut self) -> u64 {
        std::mem::take(&mut self.host_pending)
    }
}

fn read_losses(
    users: &mut BTreeMap<u32, Account>,
    losses: &mut Losses,
    frames: &mut Vec<[u8; 128]>,
    mut read: impl FnMut(u32) -> Result<u64>,
) -> Result<()> {
    // Sample the change counter before the scan. A concurrent loss will
    // trigger another scan, while cumulative counters prevent double counts.
    let sequence = read(DROP_SEQUENCE)?;
    if sequence == losses.sequence {
        return Ok(());
    }
    let host = read(HOST_AUDIT_DROPS)?;
    if host > losses.host_seen {
        losses.host_pending = losses.host_pending.saturating_add(host - losses.host_seen);
        losses.host_seen = host;
    }
    let prior = frames.len();
    for (&uid, account) in users {
        let total = read(uid)?;
        if total > account.lost {
            let mut f = [0; 128];
            f[..8].copy_from_slice(&clock(libc::CLOCK_MONOTONIC)?.to_ne_bytes());
            f[40..48].copy_from_slice(&(total - account.lost).to_ne_bytes());
            f[60] = 20;
            f[68..72].copy_from_slice(&uid.to_ne_bytes());
            frames.push(f);
            account.lost = total;
        }
    }
    losses.sequence = sequence;
    // Invalidate pending learning and sequence state before any buffered
    // frame can use it. Preserve lane order within the original batch.
    let added = frames.len() - prior;
    if added != 0 {
        frames.rotate_right(added);
    }
    Ok(())
}
fn clock(which: libc::clockid_t) -> Result<u64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is writable and the kernel initializes both fields on success.
    if unsafe { libc::clock_gettime(which, &mut t) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

fn probe(obj: &Object) -> Result<()> {
    let exe = File::open("/proc/self/exe")?;
    // SAFETY: read-only executable mapping is never dereferenced, only unmapped.
    unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            exe.as_raw_fd(),
            0,
        );
        if page == libc::MAP_FAILED || libc::munmap(page, 4096) < 0 {
            return Err(Error::last_os_error());
        }
    }
    // No packets. Trust the observed map, not the route or connect errno.
    let _ = UdpSocket::bind("127.0.0.1:0")?.connect("127.0.0.1:9");
    if read(obj, "observed", &ZERO)? != 7u32.to_ne_bytes() {
        return Err(bad("open, mmap and socket hooks not all observed"));
    }
    Ok(())
}

// Build only inactive tries. A partially successful batch must never reach
// the selector. Older kernels can reject batch updates on LPM maps, in
// which case replay this whole chunk with idempotent individual updates.
fn fill_trie(map: &MapHandle, prefixes: &[(IpAddr, u8)], v4: bool) -> Result<()> {
    const CHUNK: usize = 512;
    let size = if v4 { 8 } else { 20 };
    if map.key_size() as usize != size || map.value_size() != 4 {
        return Err(bad("unexpected blocklist map layout"));
    }
    let mut items = prefixes
        .iter()
        .filter(|(ip, _)| ip.is_ipv4() == v4)
        .peekable();
    if items.peek().is_none() {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(prefixes.len().min(CHUNK) * size);
    let values = [1u32; CHUNK];
    let mut batch = true;
    while items.peek().is_some() {
        keys.clear();
        for &(ip, bits) in items.by_ref().take(CHUNK) {
            append_prefix(&mut keys, ip, bits)?;
        }
        let n = keys.len() / size;
        if batch && n > 1 {
            let mut written = n as u32;
            let opts = libbpf_sys::bpf_map_batch_opts {
                sz: std::mem::size_of::<libbpf_sys::bpf_map_batch_opts>() as _,
                ..Default::default()
            };
            // SAFETY: n <= CHUNK. Both key widths and the four-byte value
            // width match the live map. All buffers remain live for the call.
            let rc = unsafe {
                libbpf_sys::bpf_map_update_batch(
                    map.as_fd().as_raw_fd(),
                    keys.as_ptr().cast(),
                    values.as_ptr().cast(),
                    &mut written,
                    &opts,
                )
            };
            if rc == 0 {
                if written as usize != n {
                    return Err(bad("incomplete blocklist update"));
                }
                continue;
            }
            let err = Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
            ) {
                return Err(err);
            }
            batch = false;
        }
        for key in keys.chunks_exact(size) {
            map.update(key, &1u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(Error::other)?;
        }
    }
    Ok(())
}

impl Plane {
    pub fn replace_policy(&mut self, policy: &hearth_policy::Policy) -> Result<()> {
        if policy.profile().log_only() && !self.lsm {
            return Err(bad("shadow audit requires LSM"));
        }
        let prefixes = policy
            .bpf_outbound()
            .map_err(Error::other)?
            .into_iter()
            .map(|c| (c.addr(), c.prefix()))
            .collect::<Vec<_>>();
        self.publish(&prefixes, &crate::outgoing::project(policy))
    }

    pub fn replace_blocklist(&mut self, prefixes: &[(IpAddr, u8)]) -> Result<()> {
        self.publish(prefixes, &[])
    }

    // Publish all three frozen tries and the mode via a single slot switch.
    fn publish(
        &mut self,
        prefixes: &[(IpAddr, u8)],
        rules: &[(crate::outgoing::Key, u32)],
    ) -> Result<()> {
        if prefixes.len() > 250000 {
            return Err(bad("too many prefixes"));
        }
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as _,
            map_flags: libbpf_sys::BPF_F_NO_PREALLOC,
            ..Default::default()
        };
        let make = |name: &str, n| {
            MapHandle::create(MapType::LpmTrie, Some(name), n, 4, 250000, &opts)
                .map_err(Error::other)
        };
        let v4 = make("avfw_v4", 8)?;
        let v6 = make("avfw_v6", 20)?;
        let services =
            MapHandle::create(MapType::LpmTrie, Some("avfw_services"), 24, 4, 1025, &opts)
                .map_err(Error::other)?;
        for (key, value) in rules {
            services
                .update(key, &value.to_ne_bytes(), MapFlags::ANY)
                .map_err(Error::other)?;
        }
        fill_trie(&v4, prefixes, true)?;
        fill_trie(&v6, prefixes, false)?;
        let service_map = services.info().map_err(Error::other)?.info.id;
        // The mode key is present only for restricted profiles.
        if let Some((key, mode)) = rules.first() {
            if services
                .lookup(key, MapFlags::ANY)
                .map_err(Error::other)?
                .as_deref()
                != Some(&mode.to_ne_bytes())
            {
                return Err(bad("service policy mode mismatch"));
            }
        }
        let next = self.slot ^ 1;
        for (name, trie) in [
            ("blocklist_v4_outer", v4),
            ("blocklist_v6_outer", v6),
            ("outgoing_slots", services),
        ] {
            trie.freeze().map_err(Error::other)?;
            put(
                &self.obj,
                name,
                &next.to_ne_bytes(),
                &trie.as_fd().as_raw_fd().to_ne_bytes(),
            )?;
        }
        self.bump()?;
        put(&self.obj, "active_slot_idx", &ZERO, &next.to_ne_bytes())?;
        self.slot = next;
        self.service_map = service_map;
        Ok(())
    }
    fn bump(&mut self) -> Result<()> {
        let n = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| bad("epoch overflow"))?;
        put(&self.obj, "global_policy_epoch", &ZERO, &n.to_ne_bytes())?;
        self.epoch = n;
        Ok(())
    }
    fn membership(&mut self, name: &str, id: u64, value: u32) -> Result<()> {
        if id <= 1 {
            return Err(bad("invalid cgroup or lineage"));
        }
        self.bump()?;
        if value == 0 {
            map(&self.obj, name)?
                .delete(&id.to_ne_bytes())
                .map_err(Error::other)
        } else {
            put(&self.obj, name, &id.to_ne_bytes(), &value.to_ne_bytes())
        }
    }
    fn refresh_quarantine_active(&self) -> Result<()> {
        let any = map(&self.obj, "quarantine_cgroup_map")?
            .keys()
            .next()
            .is_some()
            || map(&self.obj, "quarantine_lineage_map")?
                .keys()
                .next()
                .is_some();
        put(
            &self.obj,
            "quarantine_active",
            &ZERO,
            &u32::from(any).to_ne_bytes(),
        )
    }
    /// Caller must resolve a dedicated scope and reject shared session groups.
    pub fn quarantine(&mut self, cgroup: u64, isolate: bool) -> Result<()> {
        if isolate {
            put(&self.obj, "quarantine_active", &ZERO, &1u32.to_ne_bytes())?;
            if let Err(err) = self.membership("quarantine_cgroup_map", cgroup, 1) {
                let _ = self.refresh_quarantine_active();
                return Err(err);
            }
            Ok(())
        } else {
            self.membership("quarantine_cgroup_map", cgroup, 0)?;
            self.refresh_quarantine_active()
        }
    }
    pub fn quarantine_lineage(&mut self, key: u64, isolate: bool) -> Result<()> {
        if !self.lsm {
            return Err(bad("lineage isolation requires LSM"));
        }
        if isolate {
            put(&self.obj, "quarantine_active", &ZERO, &1u32.to_ne_bytes())?;
            if let Err(err) = self.membership("quarantine_lineage_map", key, 1) {
                let _ = self.refresh_quarantine_active();
                return Err(err);
            }
            Ok(())
        } else {
            self.membership("quarantine_lineage_map", key, 0)?;
            self.refresh_quarantine_active()
        }
    }
    /// Enroll up to 64 kernel-attributed `(dev, ino)` honey-credential decoy anchors,
    /// replacing any stale entries and toggling `honey_active`.
    pub fn set_honey_inodes(&mut self, anchors: &[hearth_abi::contracts::Anchor]) -> Result<()> {
        if anchors.len() > 64 {
            return Err(bad("too many honey decoy anchors"));
        }
        let m = map(&self.obj, "honey_inodes")?;
        let stale: Vec<Vec<u8>> = m.keys().collect();
        for key in stale {
            let _ = m.delete(&key);
        }
        let one = 1u32.to_ne_bytes();
        for a in anchors {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&a.ino.to_ne_bytes());
            key[8..12].copy_from_slice(&a.dev.to_ne_bytes());
            m.update(&key, &one, MapFlags::ANY).map_err(Error::other)?;
        }
        put(
            &self.obj,
            "honey_active",
            &ZERO,
            &u32::from(!anchors.is_empty()).to_ne_bytes(),
        )
    }
    /// Toggle battery-aware ringbuffer wakeup coalescing (`rb_battery_mode`).
    pub fn set_battery_mode(&mut self, on_battery: bool) -> Result<()> {
        put(
            &self.obj,
            "rb_battery_mode",
            &ZERO,
            &u32::from(on_battery).to_ne_bytes(),
        )
    }
    fn refresh_zones_active(&self) -> Result<()> {
        let any = map(&self.obj, "agent_cgroups")?.keys().next().is_some();
        put(
            &self.obj,
            "zones_active",
            &ZERO,
            &u32::from(any).to_ne_bytes(),
        )
    }
    pub fn bind_zone(&mut self, cgroup: u64, zone: u32) -> Result<()> {
        if !self.lsm || zone == 0 || !self.stubs.contains_key(&zone) {
            return Err(bad("agent zones require LSM"));
        }
        put(&self.obj, "zones_active", &ZERO, &1u32.to_ne_bytes())?;
        if let Err(err) = self.membership("agent_cgroups", cgroup, zone) {
            let _ = self.refresh_zones_active();
            return Err(err);
        }
        Ok(())
    }
    /// A blocked scope must retain its AF_UNIX zone check as well as the
    /// Internet socket quarantine. No DNS listener is necessary to block.
    pub fn hold_external(&mut self, cgroup: u64, zone: u32) -> Result<()> {
        if !self.lsm || cgroup <= 1 || zone == 0 {
            return Err(bad("invalid external scope"));
        }
        self.quarantine(cgroup, true)?;
        put(&self.obj, "zones_active", &ZERO, &1u32.to_ne_bytes())?;
        if let Err(err) = self.membership("agent_cgroups", cgroup, zone) {
            let _ = self.refresh_zones_active();
            return Err(err);
        }
        self.verify_external(cgroup, zone, true)
    }
    pub fn verify_external(&self, cgroup: u64, zone: u32, held: bool) -> Result<()> {
        let key = cgroup.to_ne_bytes();
        let marker = map(&self.obj, "quarantine_cgroup_map")?
            .lookup(&key, MapFlags::ANY)
            .map_err(Error::other)?;
        if !self.lsm
            || zone == 0
            || cgroup <= 1
            || read(&self.obj, "agent_cgroups", &key)? != zone.to_ne_bytes()
            || marker != held.then(|| 1u32.to_ne_bytes().to_vec())
        {
            return Err(bad("external zone restriction unavailable"));
        }
        Ok(())
    }
    /// Pass only a verified dedicated cgroup directory to the manager.
    /// It is an identity pin and confers no freezer or migration rights.
    pub fn retain_external(
        &mut self,
        zone: u32,
        uid: u32,
        directory: File,
        held: bool,
    ) -> Result<()> {
        let m = directory.metadata()?;
        let id = m.ino();
        if !m.is_dir()
            || m.dev() != fs::metadata("/sys/fs/cgroup")?.dev()
            || !self.users.contains_key(&uid)
            || self.external.contains_key(&id)
            || self.external.len() >= 32
        {
            return Err(bad("unexpected external zone directory"));
        }
        self.verify_external(id, zone, held)?;
        self.external.insert(id, (zone, uid, directory));
        Ok(())
    }
    /// Only retire a previously pinned, empty job scope. A mismatch cannot
    /// detach a different scope or clear another zone's resolver grants.
    pub fn unbind_zone(&mut self, cgroup: u64, zone: u32) -> Result<()> {
        if !self.lsm
            || zone == 0
            || cgroup <= 1
            || read(&self.obj, "agent_cgroups", &cgroup.to_ne_bytes())? != zone.to_ne_bytes()
        {
            return Err(bad("invalid or stale job binding"));
        }
        let grants = map(&self.obj, "zone_dns_allow_map")?;
        let target = zone.to_ne_bytes();
        let keys: Vec<_> = grants
            .keys()
            .take(32768)
            .filter(|k| k.starts_with(&target))
            .collect();
        for key in keys {
            grants.delete(&key).map_err(Error::other)?;
        }
        if map(&self.obj, "quarantine_cgroup_map")?
            .lookup(&cgroup.to_ne_bytes(), MapFlags::ANY)
            .map_err(Error::other)?
            .is_some()
        {
            self.quarantine(cgroup, false)?;
        }
        self.membership("agent_cgroups", cgroup, 0)?;
        let _ = map(&self.obj, "zone_flags")?.delete(&zone.to_ne_bytes());
        self.refresh_zones_active()
    }
    /// Configure optional per-zone BPF flags (`ZONE_FLAG_ALLOW_UNIX`,
    /// `ZONE_FLAG_ALLOW_LOOPBACK_BIND`) for `dev` zones. Agent zones keep `0`.
    pub fn set_zone_flags(&mut self, zone: u32, flags: u32) -> Result<()> {
        if !self.lsm || zone == 0 || (flags & !crate::ZONE_FLAGS_MASK) != 0 {
            return Err(bad("invalid zone flags"));
        }
        let key = zone.to_ne_bytes();
        if flags == 0 {
            let _ = map(&self.obj, "zone_flags")?.delete(&key);
            Ok(())
        } else {
            put(&self.obj, "zone_flags", &key, &flags.to_ne_bytes())
        }
    }
    /// Rotate the listener only after the previous job has been retired.
    /// Never expose a new scope to an old socket or queued answer.
    pub fn retire_stub(&mut self, zone: u32) -> Result<()> {
        let port = self
            .stubs
            .get(&zone)
            .ok_or_else(|| bad("unknown job resolver"))?;
        map(&self.obj, "zone_stubs")?
            .delete(&zone.to_ne_bytes())
            .map_err(Error::other)?;
        map(&self.obj, "stub_owners")?
            .delete(&u32::from(*port).to_ne_bytes())
            .map_err(Error::other)?;
        self.stubs.remove(&zone);
        Ok(())
    }
    pub fn allow_dns(&mut self, zone: u32, addr: IpAddr, expires_boot_ns: u64) -> Result<()> {
        let key = dns_key(zone, addr)?;
        let now = clock(libc::CLOCK_BOOTTIME)?;
        if !self.lsm || expires_boot_ns <= now || expires_boot_ns - now > 86_430_000_000_000 {
            return Err(bad("invalid agent DNS grant"));
        }
        put(
            &self.obj,
            "zone_dns_allow_map",
            &key,
            &expires_boot_ns.to_ne_bytes(),
        )
    }
}
impl Plane {
    fn collect(&self, name: &str) -> Result<Vec<u32>> {
        use std::io::Read;
        let prog = self
            .obj
            .progs_mut()
            .find(|p| p.name() == name && p.autoload())
            .ok_or_else(|| bad("iterator unavailable"))?;
        let link = prog.attach().map_err(Error::other)?;
        let reader = libbpf_rs::Iter::new(&link).map_err(Error::other)?;
        let mut data = Vec::new();
        reader.take(4 * 65536 + 1).read_to_end(&mut data)?;
        if data.len() % 4 != 0 {
            return Err(bad("incomplete kernel iterator"));
        }
        Ok(data
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_ne_bytes)
            .collect())
    }
    /// Return exact kernel nanosecond `(start_boottime, uid)` for every live
    /// thread-group leader via the private `audit_task_starts` BPF iterator.
    /// Never rounds `start_boottime` to 10 ms procfs jiffy ticks.
    pub fn task_start_boottimes(&self) -> Result<std::collections::BTreeMap<u32, (u64, u32)>> {
        use std::io::Read;
        let prog = self
            .obj
            .progs_mut()
            .find(|p| p.name() == "audit_task_starts" && p.autoload())
            .ok_or_else(|| bad("task start iterator unavailable"))?;
        let link = prog.attach().map_err(Error::other)?;
        let reader = libbpf_rs::Iter::new(&link).map_err(Error::other)?;
        let mut data = Vec::new();
        reader.take(16 * 65536 + 1).read_to_end(&mut data)?;
        if data.len() % 16 != 0 {
            return Err(bad("incomplete task start iterator"));
        }
        let mut out = std::collections::BTreeMap::new();
        for chunk in data.chunks_exact(16) {
            let start = u64::from_ne_bytes(chunk[0..8].try_into().unwrap());
            let pid = u32::from_ne_bytes(chunk[8..12].try_into().unwrap());
            let uid = u32::from_ne_bytes(chunk[12..16].try_into().unwrap());
            if pid > 1 && start > 0 {
                out.insert(pid, (start, uid));
            }
        }
        Ok(out)
    }

    /// Return only IDs from private kernel iterators. A mismatch may reflect
    /// churn or a restricted procfs mount. Never take automatic action on it.
    pub fn inventory(&self) -> Result<(Vec<u32>, Vec<u32>)> {
        Ok((self.collect("audit_tasks")?, self.collect("audit_progs")?))
    }
    /// Sweep only the committed threat prefixes. This action is irreversible
    /// for live connections and must not be used for tentative policy changes.
    pub fn terminate_blocked_flows(&mut self) -> Result<(usize, usize)> {
        self.sweep(1)
    }
    /// Sweep exactly one dedicated quarantine, never the pending feed or a
    /// different cgroup. Each iterator item rechecks the isolation map.
    pub fn terminate_quarantined(&mut self, cgroup: u64) -> Result<(usize, usize)> {
        if cgroup <= 1
            || read(&self.obj, "quarantine_cgroup_map", &cgroup.to_ne_bytes())?
                != 1u32.to_ne_bytes()
        {
            return Err(bad("cgroup not isolated"));
        }
        self.sweep(cgroup)
    }
    fn sweep(&mut self, selector: u64) -> Result<(usize, usize)> {
        put(&self.obj, "sweep_target", &ZERO, &selector.to_ne_bytes())?;
        let tcp = self.collect("close_tcp");
        let udp = self.collect("close_udp");
        put(&self.obj, "sweep_target", &ZERO, &[0; 8])?;
        let (tcp, udp) = (tcp?, udp?);
        if tcp.iter().chain(&udp).any(|&n| n != 0) {
            return Err(Error::other("partial socket termination"));
        }
        Ok((tcp.len(), udp.len()))
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub enum Scope {
    Ssh = 2,
    Gnupg,
    Cloud,
    Browser,
    Documents,
    Developer,
    Startup,
}

#[derive(Clone, Copy)]
enum ImageUse {
    Grant,
    Reader,
}

impl ImageUse {
    // Denying an interpreter by inode also denies all its hard-link aliases.
    // No such alias may inherit an application grant.
    fn valid_links(self, nlink: u64) -> bool {
        nlink == 1 || (matches!(self, Self::Reader) && nlink > 1)
    }
}

fn pin_image(path: &Path, usage: ImageUse) -> Result<([u8; 16], File)> {
    use std::os::unix::fs::FileExt;
    use std::path::Component;
    if !path.is_absolute() {
        return Err(bad("image requires absolute path"));
    }
    let mut parent = File::open("/")?;
    let mut parts = path.components().skip(1).peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(component) = part else {
            return Err(bad("invalid image path"));
        };
        let meta = parent.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(bad("untrusted ancestor"));
        }
        let child = Path::new("/proc/self/fd")
            .join(parent.as_raw_fd().to_string())
            .join(component);
        if parts.peek().is_some() {
            parent = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(child)?;
            continue;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(child)?;
        let st = file.metadata()?;
        if !st.is_file()
            || st.uid() != 0
            || st.mode() & 0o6022 != 0
            || st.mode() & 0o111 == 0
            || !usage.valid_links(st.nlink())
        {
            return Err(bad("unsafe native image"));
        }
        #[cfg(target_arch = "x86_64")]
        const ELF_MACHINE: [u8; 2] = [62, 0]; // EM_X86_64
        #[cfg(target_arch = "aarch64")]
        const ELF_MACHINE: [u8; 2] = [183, 0]; // EM_AARCH64
        #[cfg(target_arch = "riscv64")]
        const ELF_MACHINE: [u8; 2] = [243, 0]; // EM_RISCV
        #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
        const ELF_MACHINE: [u8; 2] = [21, 0]; // EM_PPC64 (little-endian)
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            all(target_arch = "powerpc64", target_endian = "little")
        )))]
        compile_error!("Unsupported target architecture for native ELF verification");
        let mut hdr = [0u8; 64];
        file.read_exact_at(&mut hdr, 0)?;
        if &hdr[..6] != b"\x7fELF\x02\x01"
            || !matches!(hdr[16], 2 | 3)
            || hdr[17] != 0
            || hdr[18..20] != ELF_MACHINE
            || hdr[24..32] == [0; 8]
        {
            return Err(bad("expected a native executable"));
        }
        return Ok((identity(st.dev(), st.ino())?, file));
    }
    Err(bad("empty image path"))
}
const READER_LIMIT: usize = 8;
const GRANTS_OFFSET: usize = 144 + READER_LIMIT * 80;
const RESTORER_OFFSET: usize = GRANTS_OFFSET + 16 * 16;
const HOME_ANCHOR_OFFSET: usize = RESTORER_OFFSET + 16;
const POLICY_SIZE: usize = HOME_ANCHOR_OFFSET + 16;
const RESTORER: &str = "/usr/lib/hearthav-core/hearth-desk";

struct FileRule {
    policy: [u8; POLICY_SIZE],
    pins: Vec<(std::path::PathBuf, File, ImageUse)>,
}

impl FileRule {
    fn verify_enrollment(&self, active: &[u8]) -> Result<()> {
        // The kernel selects the managed launch rules using core and the
        // first reader inode. A grant-only rule cannot satisfy readiness.
        if active != self.policy
            || self.policy[8..12] != 1u32.to_ne_bytes()
            || self.policy[144..152] == [0; 8]
            || self.policy[GRANTS_OFFSET..GRANTS_OFFSET + 8] == [0; 8]
        {
            return Err(bad("missing active grants or interpreter enrollment"));
        }
        let readers = self
            .pins
            .iter()
            .filter(|(_, _, usage)| matches!(usage, ImageUse::Reader))
            .count();
        if readers == 0
            || readers
                != self.policy[144..GRANTS_OFFSET]
                    .chunks_exact(80)
                    .filter(|slot| slot[..8] != [0; 8])
                    .count()
        {
            return Err(bad("incomplete interpreter pins"));
        }
        for (path, pin, usage) in &self.pins {
            let st = pin.metadata()?;
            if pin_image(path, *usage)?.0 != identity(st.dev(), st.ino())? {
                return Err(bad("native image replaced, review grants and readers"));
            }
        }
        Ok(())
    }
}

fn supported_reader(name: &str) -> bool {
    fn version_part(part: &str) -> bool {
        (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit())
    }
    matches!(
        name,
        "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "ksh"
            | "python3"
            | "node"
            | "nodejs"
            | "perl"
            | "ruby"
            | "php"
    ) || name.strip_prefix("python3.").is_some_and(version_part)
        || ["php", "ruby"].iter().any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|version| version.split_once('.'))
                .is_some_and(|(major, minor)| version_part(major) && version_part(minor))
        })
}

fn reader_name(path: &Path) -> Result<&[u8]> {
    let raw = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || raw.len() >= 64
        || !raw.iter().all(u8::is_ascii_graphic)
        || raw
            .split(|&b| b == b'/')
            .skip(1)
            .any(|part| matches!(part, b"" | b"." | b".."))
        || !path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(supported_reader)
    {
        return Err(bad(
            "expected a canonical supported interpreter path under 64 bytes",
        ));
    }
    Ok(raw)
}

fn verify_file_rules(
    expected: &BTreeMap<u32, FileRule>,
    enrolled: impl Iterator<Item = u32>,
    mut read: impl FnMut(u32) -> Result<Option<Vec<u8>>>,
) -> Result<BTreeSet<u32>> {
    let mut active = BTreeSet::new();
    for uid in enrolled {
        match (expected.get(&uid), read(uid)?) {
            (None, None) => (),
            (Some(rule), Some(bytes)) if bytes == rule.policy => {
                active.insert(uid);
            }
            _ => return Err(bad("file rule verification failed")),
        }
    }
    if active.len() != expected.len() {
        return Err(bad("incomplete file policy"));
    }
    Ok(active)
}

impl Plane {
    /// Verify the currently selected frozen service trie and guarded mode,
    /// including boot-time expiry of a signed transition. Reopen enrollment
    /// anchors to detect a changed home or a replaced account.
    pub fn verify_managed(&self) -> Result<()> {
        let cfg: [u8; 24] = read(&self.obj, "self_protect_cfg", &ZERO)?
            .try_into()
            .map_err(|_| bad("bad guard state"))?;
        let until = u64::from_ne_bytes(
            cfg[16..24]
                .try_into()
                .map_err(|_| bad("bad guard deadline"))?,
        );
        let mode = u32::from_ne_bytes(cfg[4..8].try_into().map_err(|_| bad("bad guard mode"))?);
        if !self.lsm || !(mode == 1 || (mode == 2 && until <= clock(libc::CLOCK_BOOTTIME)?)) {
            return Err(bad("kernel guard inactive or undergoing maintenance"));
        }
        let delivery = self.delivery()?;
        if !self.udp_reporting || delivery.drops != 0 || delivery.udp_loss_recorded() {
            return Err(bad("UDP observation unavailable or sensor records lost"));
        }
        let slot = self.slot.to_ne_bytes();
        if self.service_map == 0
            || read(&self.obj, "active_slot_idx", &ZERO)? != slot
            || read(&self.obj, "outgoing_slots", &slot)? != self.service_map.to_ne_bytes()
        {
            return Err(bad("kernel service policy mismatch"));
        }
        let mut anchors = Anchors::open()?;
        for (&uid, account) in &self.users {
            let (settings, home) = anchors.account(uid);
            if home.is_none()
                || home != account.home
                || read(&self.obj, "enrolled_uids", &uid.to_ne_bytes())? != settings
            {
                return Err(bad(
                    "account anchors changed, recheck homes and restart protection",
                ));
            }
            let rule = self
                .file_rules
                .get(&uid)
                .ok_or_else(|| bad("missing file grants"))?;
            rule.verify_enrollment(&read(&self.obj, "rules", &uid.to_ne_bytes())?)?;
        }
        Ok(())
    }

    /// A service generation loads file rules only during startup. Freeze even
    /// an empty map so an observed-only account cannot gain an unreported rule.
    /// The firewall, containment and DNS maps remain independently updateable.
    pub fn seal_file_policies(&self) -> Result<BTreeSet<u32>> {
        if !self.lsm {
            return Err(bad("file policies require LSM"));
        }
        let rules = map(&self.obj, "rules")?;
        MapHandle::try_from(&rules)
            .map_err(Error::other)?
            .freeze()
            .map_err(Error::other)?;
        // Always look up every enrolled UID. Key iteration alone cannot
        // distinguish the end of a map from an interrupted enumeration.
        if rules.keys().count() != self.file_rules.len() {
            return Err(bad("unexpected file rule count"));
        }
        verify_file_rules(&self.file_rules, self.users.keys().copied(), |uid| {
            rules
                .lookup(&uid.to_ne_bytes(), MapFlags::ANY)
                .map_err(Error::other)
        })
    }

    /// Explicit, reviewed policies only. Desktop peers never supply grants.
    /// Retain file handles so replacement inodes never inherit permissions.
    pub fn protect_files(&mut self, uid: u32, grants: &[(&Path, Scope)]) -> Result<()> {
        self.protect_with_readers(uid, grants, &[])
    }

    pub fn protect_with_readers(
        &mut self,
        uid: u32,
        grants: &[(&Path, Scope)],
        readers: &[&Path],
    ) -> Result<()> {
        if !self.lsm
            || !self.users.contains_key(&uid)
            || grants.len() > 16
            || readers.len() > READER_LIMIT
        {
            return Err(bad("invalid file protection request"));
        }
        let account = self
            .users
            .get(&uid)
            .ok_or_else(|| bad("no pinned local home"))?;
        let home = account
            .home
            .as_deref()
            .ok_or_else(|| bad("no pinned local home"))?;
        let home_id = account.home_id;
        if !home.starts_with("/home/")
            || home.len() + 1 >= 128
            || home
                .split('/')
                .skip(1)
                .any(|p| matches!(p, "" | "." | ".."))
        {
            return Err(bad("unsupported home path"));
        }
        // lsm/gate.h layout, checked in the BPF translation unit.
        let mut policy = [0; POLICY_SIZE];
        policy[..4].copy_from_slice(&uid.to_ne_bytes());
        policy[8] = 1;
        policy[12] = (home.len() + 1) as u8;
        policy[16..16 + home.len()].copy_from_slice(home.as_bytes());
        policy[16 + home.len()] = b'/';
        policy[HOME_ANCHOR_OFFSET..HOME_ANCHOR_OFFSET + 12].copy_from_slice(&home_id[..12]);
        let mut pinned = Vec::new();
        let mut combined = BTreeMap::new();
        for &(path, scope) in grants {
            let (id, fd) = pin_image(path, ImageUse::Grant)?;
            pinned.push((path.to_path_buf(), fd, ImageUse::Grant));
            *combined.entry(id).or_insert(0u32) |= 1u32 << (scope as u32);
        }
        let mut images = BTreeSet::new();
        for (slot, &path) in policy[144..GRANTS_OFFSET].chunks_exact_mut(80).zip(readers) {
            let name = reader_name(path)?;
            let (id, fd) = pin_image(path, ImageUse::Reader)?;
            if combined.contains_key(&id) || !images.insert(id) {
                return Err(bad(
                    "duplicate interpreter or conflicting trusted application",
                ));
            }
            slot[..12].copy_from_slice(&id[..12]);
            slot[12..12 + name.len()].copy_from_slice(name);
            pinned.push((path.to_path_buf(), fd, ImageUse::Reader));
        }
        // A bare kernel trial may have no desktop installed. Leave restore
        // disabled then. A present launcher must pass all native pin checks.
        let desk = Path::new(RESTORER);
        if !readers.is_empty() && desk.try_exists()? {
            let (id, fd) = pin_image(desk, ImageUse::Grant)?;
            if images.contains(&id) {
                return Err(bad("restore launcher cannot be an interpreter"));
            }
            policy[RESTORER_OFFSET..RESTORER_OFFSET + 12].copy_from_slice(&id[..12]);
            pinned.push((desk.to_path_buf(), fd, ImageUse::Grant));
        }
        for (slot, (inode, rights)) in policy[GRANTS_OFFSET..RESTORER_OFFSET]
            .chunks_exact_mut(16)
            .zip(combined)
        {
            slot[..12].copy_from_slice(&inode[..12]);
            slot[12..].copy_from_slice(&rights.to_ne_bytes());
        }
        put(&self.obj, "rules", &uid.to_ne_bytes(), &policy)?;
        self.file_rules.insert(
            uid,
            FileRule {
                policy,
                pins: pinned,
            },
        );
        Ok(())
    }
}

impl Plane {
    /// Configure only after binding BOTH loopback sockets. The caller owns
    /// their lifetime, validates domains, and commits grants before replying.
    pub fn zone_stub(&mut self, zone: u32, port: u16) -> Result<()> {
        if !self.lsm
            || zone == 0
            || port < 1024
            || self.stubs.contains_key(&zone)
            || self.stubs.values().any(|&v| v == port)
        {
            return Err(bad("invalid or reused zone stub"));
        }
        let port_key = u32::from(port).to_ne_bytes();
        put(&self.obj, "stub_owners", &port_key, &zone.to_ne_bytes())?;
        if let Err(e) = put(&self.obj, "zone_stubs", &zone.to_ne_bytes(), &port_key) {
            map(&self.obj, "stub_owners")?
                .delete(&port_key)
                .map_err(Error::other)?;
            return Err(e);
        }
        self.stubs.insert(zone, port);
        Ok(())
    }
}

impl Plane {
    /// The administrative caller must first validate the root-owned upgrade
    /// record. The kernel re-arms on expiry even if userspace hangs.
    pub fn transition(&mut self, ttl: Duration) -> Result<()> {
        if ttl.is_zero() || ttl > Duration::from_secs(120) {
            return Err(bad("invalid timeout"));
        }
        let until = clock(libc::CLOCK_BOOTTIME)?
            .checked_add(ttl.as_nanos() as u64)
            .ok_or_else(|| bad("timeout overflow"))?;
        self.transition_until(until)
    }

    /// Absolute CLOCK_BOOTTIME deadline in nanoseconds. A delayed map update
    /// or a suspended daemon must never lengthen a signed maintenance window.
    pub fn transition_until(&mut self, until: u64) -> Result<()> {
        let mut cfg: [u8; 24] = read(&self.obj, "self_protect_cfg", &ZERO)?
            .try_into()
            .map_err(|_| bad("invalid guard state"))?;
        let left = until.saturating_sub(clock(libc::CLOCK_BOOTTIME)?);
        if u32::from_ne_bytes(cfg[4..8].try_into().map_err(|_| bad("invalid guard mode"))?) == 0 || !(1..=120_000_000_000).contains(&left) {
            return Err(bad("not armed or invalid timeout"));
        }
        cfg[4..8].copy_from_slice(&2u32.to_ne_bytes());
        cfg[16..24].copy_from_slice(&until.to_ne_bytes());
        put(&self.obj, "self_protect_cfg", &ZERO, &cfg)
    }

    /// Enroll a verified sibling AV process (`(tgid, start_boottime)`) into
    /// `protected_pids` so `lsm/task_kill` and `lsm/ptrace_access_check`
    /// block unprivileged termination or ptrace tampering without PID-reuse risk.
    pub fn protect_sibling_pid(&self, pid: u32, start_boottime: u64) -> Result<()> {
        if !self.lsm || pid <= 1 || start_boottime == 0 {
            return Err(bad("invalid sibling process protection request"));
        }
        put(
            &self.obj,
            "protected_pids",
            &pid.to_ne_bytes(),
            &start_boottime.to_ne_bytes(),
        )
    }

    /// Remove an exited sibling AV process from `protected_pids`.
    pub fn unprotect_sibling_pid(&self, pid: u32) -> Result<()> {
        if !self.lsm || pid <= 1 {
            return Ok(());
        }
        let _ = map(&self.obj, "protected_pids")?.delete(&pid.to_ne_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_observation_faults_exclude_replies_and_unsettled_counters() {
        let counts = Delivery {
            udp_candidates: 10,
            udp_output: 9,
            udp_matched: 7,
            udp_returned: 6,
            udp_nested: 1,
            udp_changed: 1,
            drops: 1,
            ..Delivery::default()
        };
        assert!(!counts.udp_loss_recorded());
        for (store, expired, overflow, lost) in
            [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)]
        {
            let failed = Delivery {
                udp_store_fail: store,
                udp_expired: expired,
                udp_overflow: overflow,
                udp_lost: lost,
                ..Delivery::default()
            };
            assert!(failed.udp_loss_recorded());
        }
    }

    #[test]
    fn readers_are_canonical_supported_interpreters_only() -> Result<()> {
        for path in [
            "/usr/bin/bash",
            "/usr/bin/dash",
            "/bin/fish",
            "/usr/bin/ksh",
            "/usr/bin/zsh",
            "/usr/bin/python3",
            "/usr/bin/python3.9",
            "/usr/bin/python3.14",
            "/usr/bin/node",
            "/usr/bin/nodejs",
            "/usr/bin/php",
            "/usr/bin/php8.2",
            "/usr/bin/perl",
            "/usr/bin/ruby",
            "/usr/bin/ruby3.10",
        ] {
            assert_eq!(reader_name(Path::new(path))?, path.as_bytes());
        }
        for path in [
            "zsh",
            "/usr/bin/python3.",
            "/usr/bin/python3.123",
            "/usr/bin/python3.1a",
            "/usr/bin/python3X11",
            "/usr/bin/python2.7",
            "/usr/bin/ruby.9",
            "/usr/bin/php123.0",
            "/usr/bin/php8.1.1",
            "/usr/bin/node-experimental",
            "/usr/../bin/bash",
            "/usr/./bin/bash",
            "/usr//bash",
            "/usr/bin/bash/",
            "/x /bash",
        ] {
            assert!(reader_name(Path::new(path)).is_err());
        }
        assert!(reader_name(Path::new(&format!("/{}/bash", "x".repeat(58)))).is_err());
        Ok(())
    }
    #[test]
    fn managed_readiness_requires_active_pinned_readers() {
        let mut rule = FileRule {
            policy: [0; POLICY_SIZE],
            pins: vec![],
        };
        rule.policy[8] = 1;
        rule.policy[GRANTS_OFFSET] = 1;
        assert!(rule.verify_enrollment(&rule.policy).is_err());
        let grant_only = rule.policy;
        rule.policy[144] = 1;
        assert!(rule.verify_enrollment(&grant_only).is_err());
        assert!(rule.verify_enrollment(&rule.policy).is_err());
    }

    #[test]
    fn only_verified_file_policies_count_as_active() -> Result<()> {
        let expected = BTreeMap::from([(
            1001,
            FileRule {
                policy: [7; POLICY_SIZE],
                pins: vec![],
            },
        )]);
        let users = 1000..1003;
        let active = verify_file_rules(&expected, users.clone(), |uid| {
            Ok((uid == 1001).then(|| vec![7; POLICY_SIZE]))
        })?;
        assert_eq!(active, BTreeSet::from([1001]));
        assert!(verify_file_rules(&BTreeMap::new(), users, |_| Ok(None))?.is_empty());
        Ok(())
    }

    #[test]
    fn file_policy_readback_rejects_mismatches_and_io_errors() {
        let expected = BTreeMap::from([(
            1001,
            FileRule {
                policy: [7; POLICY_SIZE],
                pins: vec![],
            },
        )]);
        assert!(verify_file_rules(&expected, 1000..1002, |_| Ok(None)).is_err());
        assert!(
            verify_file_rules(&expected, 1000..1002, |_| Ok(Some(vec![7; POLICY_SIZE]))).is_err()
        );
        let mut flipped = vec![7; POLICY_SIZE];
        flipped[POLICY_SIZE - 1] ^= 1;
        for changed in [flipped, vec![7; POLICY_SIZE - 1]] {
            assert!(
                verify_file_rules(&expected, 1001..1002, |_| Ok(Some(changed.clone()))).is_err()
            );
        }
        assert!(verify_file_rules(&expected, 1000..1002, |_| Err(bad("lookup failed"))).is_err());
        assert!(verify_file_rules(&expected, 1000..1001, |_| Ok(None)).is_err());
    }

    #[test]
    fn idle_loss_checks_use_one_read_even_with_maximum_enrollment() -> Result<()> {
        for n in [1, 64] {
            let mut users: BTreeMap<_, _> = (1000..1000 + n)
                .map(|uid| {
                    (
                        uid,
                        Account {
                            home: None,
                            home_id: [0; 16],
                            lost: 0,
                        },
                    )
                })
                .collect();
            let mut reads = Vec::new();
            let mut frames = Vec::new();
            read_losses(&mut users, &mut Losses::default(), &mut frames, |key| {
                reads.push(key);
                Ok(0)
            })?;
            assert_eq!(reads, [DROP_SEQUENCE]);
            assert!(frames.is_empty());
        }
        Ok(())
    }

    #[test]
    fn concurrent_loss_is_counted_privately_and_only_once() -> Result<()> {
        let mut users: BTreeMap<_, _> = [1000, 59999]
            .into_iter()
            .map(|uid| {
                (
                    uid,
                    Account {
                        home: None,
                        home_id: [0; 16],
                        lost: 0,
                    },
                )
            })
            .collect();
        let mut frames = Vec::new();
        let mut losses = Losses::default();
        // A second UID loses a record after the sequence read, before its
        // counter is scanned. The rescan sees another loss on the first UID.
        for (epoch, first) in [(2, 2), (4, 3), (4, 3)] {
            let mut batch = Vec::new();
            read_losses(&mut users, &mut losses, &mut batch, |key| match key {
                DROP_SEQUENCE => Ok(epoch),
                HOST_AUDIT_DROPS => Ok(0),
                1000 => Ok(first),
                59999 => Ok(1),
                _ => Err(bad("invalid loss key")),
            })?;
            frames.extend(batch);
        }
        let records: Vec<_> = frames
            .iter()
            .map(|f| {
                (
                    f[60],
                    u32::from_ne_bytes(f[68..72].try_into().unwrap()),
                    u64::from_ne_bytes(f[40..48].try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(records, [(20, 1000, 2), (20, 59999, 1), (20, 1000, 1)]);
        assert_eq!(losses.sequence, 4);
        Ok(())
    }

    #[test]
    fn racing_host_losses_accumulate_without_user_markers() -> Result<()> {
        let mut users = BTreeMap::from([(
            1000,
            Account {
                home: None,
                home_id: [0; 16],
                lost: 0,
            },
        )]);
        let mut losses = Losses::default();
        let mut frames = vec![[7; 128]];
        // The second host loss arrives between reading the sequence and the
        // cumulative host count. Its publication must not double count it.
        for (sequence, host, changed) in [(1, 2, true), (2, 2, true), (2, 2, false), (4, 4, true)] {
            let mut reads = Vec::new();
            read_losses(&mut users, &mut losses, &mut frames, |key| {
                reads.push(key);
                match key {
                    DROP_SEQUENCE => Ok(sequence),
                    HOST_AUDIT_DROPS => Ok(host),
                    1000 => Ok(0),
                    _ => Err(bad("unexpected counter")),
                }
            })?;
            if changed {
                assert_eq!(reads, [DROP_SEQUENCE, HOST_AUDIT_DROPS, 1000]);
            } else {
                assert_eq!(reads, [DROP_SEQUENCE]);
            }
            assert_eq!(frames, [[7; 128]]);
            assert_eq!(users[&1000].lost, 0);
        }
        assert_eq!(losses.take_audit_losses(), 4);
        assert_eq!(losses.take_audit_losses(), 0);
        // A subsequent simultaneous user and host drop reports only deltas.
        read_losses(&mut users, &mut losses, &mut frames, |key| match key {
            DROP_SEQUENCE => Ok(6),
            HOST_AUDIT_DROPS => Ok(5),
            1000 => Ok(1),
            _ => Err(bad("unexpected counter")),
        })?;
        assert_eq!(losses.take_audit_losses(), 1);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0][60], 20);
        assert_eq!(frames[0][68..72], 1000u32.to_ne_bytes());
        assert_eq!(frames[0][40..48], 1u64.to_ne_bytes());
        assert_eq!(frames[1], [7; 128]);
        Ok(())
    }

    #[test]
    fn account_loss_markers_precede_both_lanes_without_reordering_frames() -> Result<()> {
        let mut users: BTreeMap<_, _> = (1000..1064)
            .map(|uid| {
                (
                    uid,
                    Account {
                        home: None,
                        home_id: [0; 16],
                        lost: 0,
                    },
                )
            })
            .collect();
        let mut losses = Losses::default();
        // Distinct opaque records stand for two frames from each lane.
        let lanes = [[1; 128], [2; 128], [3; 128], [4; 128]];
        let mut frames = lanes.to_vec();
        read_losses(&mut users, &mut losses, &mut frames, |key| match key {
            DROP_SEQUENCE => Ok(65),
            HOST_AUDIT_DROPS | 1000..=1063 => Ok(1),
            _ => Err(bad("unexpected counter")),
        })?;
        assert_eq!(losses.take_audit_losses(), 1);
        assert_eq!(frames.len(), 64 + lanes.len());
        assert_eq!(frames[64..], lanes);
        for (index, frame) in frames[..64].iter().enumerate() {
            assert_eq!(frame[60], 20);
            assert_eq!(frame[40..48], 1u64.to_ne_bytes());
            assert_eq!(frame[68..72], (1000 + index as u32).to_ne_bytes());
            assert!(frame[72..].iter().all(|&b| b == 0));
        }
        Ok(())
    }

    #[test]
    fn only_audits_cross_uid_boundary() {
        let users = BTreeMap::from([(
            1000,
            Account {
                home: None,
                home_id: [0; 16],
                lost: 0,
            },
        )]);
        let mut frame = [0; 128];
        for uid in [0u32, 980, 1000, 1001, u32::MAX] {
            frame[68..72].copy_from_slice(&uid.to_ne_bytes());
            for (kind, category, reason) in [
                (0u32, 0u32, 0u32),
                (1, 0, 0),
                (1, 9, 0),
                (1, 10, 0),
                (7, 0, 0),
                (12, 0, 0),
                (13, 0, 0),
                (14, 0, 0),
                (16, 0, 0),
                (16, 0, 8),
                (0, 0, 8),
                (16, 0, 264),
                (272, 0, 8),
            ] {
                frame[60..64].copy_from_slice(&kind.to_ne_bytes());
                frame[64..68].copy_from_slice(&category.to_ne_bytes());
                frame[124..128].copy_from_slice(&reason.to_ne_bytes());
                let priv_audit = uid < 1000
                    && reason == 0
                    && ((kind == 1 && matches!(category, 9 | 10))
                        || (matches!(kind, 7 | 12 | 13 | 14 | 16) && category == 0));
                assert_eq!(
                    accepted(&frame, &users),
                    uid == 1000 || (kind == 16 && reason == 8) || priv_audit
                );
            }
        }
    }
    #[test]
    fn parse_embedded_object_without_loading_it() {
        let object = ObjectBuilder::default().open_memory(ELF).unwrap();
        for name in [
            "enrolled_uids",
            "proc_lineage_map",
            "rules",
            "btrfs_layout",
            "uid_telemetry_rate",
            "zone_dns_allow_map",
            "zone_flags",
            "quarantine_cgroup_map",
            "quarantine_active",
            "zones_active",
        ] {
            assert!(object.maps().any(|m| m.name() == name));
        }
        let btrfs_map = object.maps().find(|m| m.name() == "btrfs_layout").unwrap();
        assert_eq!(btrfs_map.max_entries(), 1);
        for program in [
            "hearth_open",
            "hearth_file_truncate",
            "guard_file_truncate",
            "on_exec",
            "check_connect",
            "cg_sendmsg6",
            "dns_recvmsg4",
            "close_tcp",
            "close_udp",
        ] {
            assert!(object.progs().any(|p| p.name() == program));
        }
    }
    #[test]
    fn private_wall_object_is_bounded_and_optional() {
        let object = ObjectBuilder::default().open_memory(ELF).unwrap();
        for (name, limit) in [
            ("hw_samples", 4 * 1024 * 1024),
            ("hw_scratch", 1),
            ("hw_taints", 8192),
            ("hw_rules", 4096),
            ("hw_flows", 16384),
            ("hw_outgoing", 8192),
            ("hw_neighbors", 1),
            ("hw_empty", 1024),
            ("hw_xdp_events", 1024 * 1024),
            ("hw_quarantine", 4096),
            ("hw_open_ports", 2048),
            ("hw_mirage_cfg", 1),
            ("hw_mirage_peers", 1024),
        ] {
            let map = object.maps().find(|m| m.name() == name).unwrap();
            assert_eq!(map.max_entries(), limit, "{name}");
            assert!(!WallPrograms::Off.includes(name));
            assert_eq!(
                WallPrograms::Socket.includes(name),
                !matches!(
                    name,
                    "hw_neighbors"
                        | "hw_empty"
                        | "hw_xdp_events"
                        | "hw_quarantine"
                        | "hw_open_ports"
                        | "hw_mirage_cfg"
                        | "hw_mirage_peers"
                )
            );
            assert!(WallPrograms::Complete.includes(name));
        }
        for name in [
            "wall_mmap",
            "wall_mprotect",
            "wall_setuid",
            "wall_receive",
            "wall_create",
            "wall_connect",
            "wall_send",
            "wall_ingress",
            "wall_egress",
            "wall_sockops",
            "wall_xdp",
        ] {
            assert!(object.progs().any(|p| p.name() == name));
            assert!(!WallPrograms::Off.includes(name));
            assert_eq!(WallPrograms::Socket.includes(name), name != "wall_xdp");
            assert!(WallPrograms::Complete.includes(name));
        }
    }

    #[test]
    fn only_reader_denials_can_cover_multiple_links() {
        for usage in [ImageUse::Grant, ImageUse::Reader] {
            assert!(!usage.valid_links(0));
            assert!(usage.valid_links(1));
        }
        assert!(!ImageUse::Grant.valid_links(2));
        assert!(ImageUse::Reader.valid_links(2));
    }

    #[test]
    fn reject_relative_or_untrusted_images() {
        for p in ["relative", "/dev/null", "/tmp/fake", "/usr/../usr/bin/true"] {
            for usage in [ImageUse::Grant, ImageUse::Reader] {
                assert!(pin_image(Path::new(p), usage).is_err(), "{p}");
            }
        }
        assert!(identity(0, 0).is_err());
    }

    #[test]
    fn extract_btrfs_layout_from_raw_btf_file() -> Result<()> {
        // Synthesize a minimal valid standalone BTF image containing:
        //   type 1: int (u32, size 4)
        //   type 2: struct btrfs_root { anon_dev @ byte 148 }
        //   type 3: ptr -> type 2
        //   type 4: struct btrfs_inode { root @ byte 360, vfs_inode @ byte 496 }
        let mut strings = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let s_u32 = add_str("u32");
        let s_btrfs_root = add_str("btrfs_root");
        let s_anon_dev = add_str("anon_dev");
        let s_btrfs_inode = add_str("btrfs_inode");
        let s_root = add_str("root");
        let s_vfs_inode = add_str("vfs_inode");

        let mut types = Vec::<u8>::new();
        let push_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_le_bytes());

        // Type 1: BTF_KIND_INT (kind=1)
        push_u32(&mut types, s_u32);
        push_u32(&mut types, 1u32 << 24);
        push_u32(&mut types, 4);
        push_u32(&mut types, 32); // 32-bit int encoding

        // Type 2: BTF_KIND_STRUCT (kind=4) btrfs_root, 1 member, size 256
        push_u32(&mut types, s_btrfs_root);
        push_u32(&mut types, (4u32 << 24) | 1);
        push_u32(&mut types, 256);
        push_u32(&mut types, s_anon_dev);
        push_u32(&mut types, 1); // type u32
        push_u32(&mut types, 148 * 8); // bit offset

        // Type 3: BTF_KIND_PTR (kind=2) -> type 2
        push_u32(&mut types, 0);
        push_u32(&mut types, 2u32 << 24);
        push_u32(&mut types, 2);

        // Type 4: BTF_KIND_STRUCT (kind=4) btrfs_inode, 2 members, size 1024
        push_u32(&mut types, s_btrfs_inode);
        push_u32(&mut types, (4u32 << 24) | 2);
        push_u32(&mut types, 1024);
        push_u32(&mut types, s_root);
        push_u32(&mut types, 3); // ptr to btrfs_root
        push_u32(&mut types, 360 * 8);
        push_u32(&mut types, s_vfs_inode);
        push_u32(&mut types, 1);
        push_u32(&mut types, 496 * 8);

        let mut raw = Vec::new();
        raw.extend_from_slice(&0xeb9fu16.to_le_bytes()); // BTF_MAGIC
        raw.push(1); // version
        raw.push(0); // flags
        push_u32(&mut raw, 24); // hdr_len
        push_u32(&mut raw, 0); // type_off
        push_u32(&mut raw, types.len() as u32);
        push_u32(&mut raw, types.len() as u32); // str_off
        push_u32(&mut raw, strings.len() as u32);
        raw.extend_from_slice(&types);
        raw.extend_from_slice(&strings);

        let tmp = std::env::temp_dir().join(format!("hearth-btf-test-{}.btf", std::process::id()));
        fs::write(&tmp, &raw)?;
        let parsed = Btf::from_path(&tmp).map_err(Error::other);
        let _ = fs::remove_file(&tmp);
        let btf = parsed?;
        let layout = btrfs_layout_from_btf(&btf).expect("valid btrfs layout");
        assert_eq!(u32::from_ne_bytes(layout[0..4].try_into().unwrap()), 496);
        assert_eq!(u32::from_ne_bytes(layout[4..8].try_into().unwrap()), 360);
        assert_eq!(u32::from_ne_bytes(layout[8..12].try_into().unwrap()), 148);
        assert_eq!(u32::from_ne_bytes(layout[12..16].try_into().unwrap()), 1);
        Ok(())
    }
}

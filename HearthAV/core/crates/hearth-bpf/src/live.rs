// SPDX-License-Identifier: GPL-2.0-only
mod handover;
mod udp;
use crate::{anchors::Anchors, labels::LABELS, safemode, wire::*};
pub use handover::Handover;
use libbpf_rs::{
    btf::{
        types::{Func, FuncProto},
        Btf,
    },
    Link, Map, MapCore, MapFlags, MapHandle, MapType, Object, ObjectBuilder, RingBuffer,
    RingBufferBuilder,
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Error, Result},
    net::{IpAddr, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::mpsc::{sync_channel, Receiver},
    time::Duration,
};

#[path = "apps.rs"]
mod apps;

const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/plane.o"));
const ZERO: [u8; 4] = [0; 4];

fn map<'a>(obj: &'a Object, name: &str) -> Result<Map<'a>> {
    obj.maps()
        .find(|m| m.name() == name)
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

fn prepare(lsm: bool, guard: bool, observe_udp: bool) -> Result<Object> {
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
    for mut prog in open.progs_mut() {
        let enable = match prog.name().to_str().unwrap_or("") {
            "guard_bpf4" => lsm && bpf_arity == 4,
            "guard_bpf3" => lsm && bpf_arity == 3,
            "udp_packet" | "udp_verdict" => lsm && observe_udp,
            name if name.starts_with("guard_") => guard,
            "close_tcp" | "close_udp" => lsm && arity("bpf_sock_destroy") == 1,
            "audit_tasks" | "audit_progs" => lsm,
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
struct Account {
    home: Option<String>,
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

    fn pollfd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.ring.epoll_fd(),
            events: libc::POLLIN,
            revents: 0,
        }
    }

    fn drain(&self, users: &BTreeMap<u32, Account>, out: &mut Vec<[u8; 128]>) -> Result<()> {
        let rc = self.ring.consume_raw_n(LANE_BATCH);
        out.extend(self.receiver.try_iter().filter(|f| accepted(f, users)));
        if rc < 0 {
            return Err(Error::from_raw_os_error(rc.saturating_neg()));
        }
        Ok(())
    }
}

fn accepted(frame: &[u8; 128], users: &BTreeMap<u32, Account>) -> bool {
    let uid = u32::from_ne_bytes([frame[68], frame[69], frame[70], frame[71]]);
    // Only LSM BPF load audits may cross the enrollment boundary. The
    // service routes these separately and never exports another user's data.
    users.contains_key(&uid)
        || (frame[60..64] == 16u32.to_ne_bytes() && frame[124..128] == 8u32.to_ne_bytes())
}

pub struct Plane {
    _links: Vec<Link>,
    udp_reporting: bool,
    priority: Lane,
    telemetry: Lane,
    _anchors: Vec<File>,
    obj: Object,
    users: BTreeMap<u32, Account>,
    pins: BTreeMap<u32, Vec<File>>,
    stubs: BTreeMap<u32, u16>,
    external: BTreeMap<u64, (u32, u32, File)>,
    epoch: u64,
    slot: u32,
    lsm: bool,
}
impl Plane {
    pub fn load(uids: &[u32], lsm: bool) -> Result<Self> {
        Self::start(uids, lsm, false, false)
    }

    /// Experimental opt-in mode. Existing FDs, privileged administrators
    /// and PID 1 stay outside the guard. Handover is explicitly managed
    /// by the service manager and does not use persistent bpffs paths.
    pub fn load_guarded(uids: &[u32]) -> Result<Self> {
        Self::start(uids, true, true, false)
    }

    /// Enable optional UDP observation only for a managed LSM firewall.
    pub fn load_firewall(uids: &[u32], guarded: bool) -> Result<Self> {
        Self::start(uids, true, guarded, true)
    }

    fn start(uids: &[u32], lsm: bool, guard: bool, firewall: bool) -> Result<Self> {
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
        let obj = match prepare(lsm, guard, observe_udp) {
            Err(_) if observe_udp => prepare(lsm, guard, false)?,
            other => other?,
        };
        let mut anchors = Anchors::open()?;
        if guard {
            for identity in anchors.guarded()? {
                put(&obj, "protected_disk", &identity, &1u32.to_ne_bytes())?;
            }
            MapHandle::try_from(&map(&obj, "protected_disk")?)
                .map_err(Error::other)?
                .freeze()
                .map_err(Error::other)?;
        }
        let mut users = BTreeMap::new();
        for &uid in uids {
            let (cfg, home) = anchors.account(uid);
            users.insert(uid, Account { home, lost: 0 });
            put(&obj, "enrolled_uids", &uid.to_ne_bytes(), &cfg)?;
            put(&obj, "drops", &uid.to_ne_bytes(), &[0; 8])?;
        }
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
        for name in ["names", "categories", "drops", "enrolled_uids"] {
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
        let cg = File::open("/sys/fs/cgroup")?;
        let mut links = Vec::new();
        let mut observers = Vec::new();
        for p in obj
            .progs_mut()
            .filter(|p| p.autoload() && !p.section().as_encoded_bytes().starts_with(b"iter/"))
        {
            if p.name() == "udp_verdict" || p.name() == "udp_packet" {
                if let Ok(link) = p.attach() {
                    if handover::native_link(link.as_fd()) {
                        observers.push(link);
                    }
                }
                continue;
            }
            let link = if p.section().as_encoded_bytes().starts_with(b"cgroup/") {
                p.attach_cgroup(cg.as_raw_fd())
            } else {
                p.attach()
            };
            links.push(link.map_err(|e| Error::other(format!("attach {:?}: {e}", p.name())))?);
        }
        let udp_reporting = observers.len() == 2 && udp::enable(&obj).is_ok();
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
        if guard {
            let protect = |kind: u32, id: u32| -> Result<()> {
                let mut key = [0; 8];
                key[..4].copy_from_slice(&kind.to_ne_bytes());
                key[4..].copy_from_slice(&id.to_ne_bytes());
                put(&obj, "protected_bpf_objs", &key, &1u32.to_ne_bytes())
            };
            for m in obj.maps() {
                protect(1, m.info().map_err(Error::other)?.info.id)?;
            }
            for link in &links {
                let info = link.info().map_err(Error::other)?;
                protect(2, info.id)?;
                protect(3, info.prog_id)?;
            }
            MapHandle::try_from(&map(&obj, "protected_bpf_objs")?)
                .map_err(Error::other)?
                .freeze()
                .map_err(Error::other)?;
            cfg[4] = 1;
        }
        if lsm {
            put(&obj, "self_protect_cfg", &ZERO, &cfg)?;
            if read(&obj, "self_protect_cfg", &ZERO)? != cfg {
                return Err(bad("daemon identity check failed"));
            }
        }
        Ok(Self {
            _links: links,
            udp_reporting,
            priority,
            telemetry,
            _anchors: anchors.into_pins(),
            obj,
            users,
            pins: BTreeMap::new(),
            stubs: BTreeMap::new(),
            external: BTreeMap::new(),
            epoch: 0,
            slot: 0,
            lsm,
        })
    }

    /// True only when the optional owned-chain UDP observer is attached.
    pub fn udp_reporting(&self) -> bool {
        self.udp_reporting
    }

    pub fn missing_homes(&self) -> Vec<u32> {
        self.users
            .iter()
            .filter_map(|(&uid, a)| a.home.is_none().then_some(uid))
            .collect()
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
        let mut frames = Vec::new();
        self.priority.drain(&self.users, &mut frames)?;
        for (&uid, account) in &mut self.users {
            let total = u64::from_ne_bytes(
                read(&self.obj, "drops", &uid.to_ne_bytes())?
                    .try_into()
                    .map_err(|_| bad("drops size"))?,
            );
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
        self.telemetry.drain(&self.users, &mut frames)?;
        Ok(frames)
    }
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
        for &(ip, bits) in prefixes {
            let key = prefix(ip, bits)?;
            let m = if ip.is_ipv4() { &v4 } else { &v6 };
            m.update(&key, &1u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(Error::other)?;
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
    /// Caller must resolve a dedicated scope and reject shared session groups.
    pub fn quarantine(&mut self, cgroup: u64, isolate: bool) -> Result<()> {
        self.membership("quarantine_cgroup_map", cgroup, u32::from(isolate))
    }
    pub fn quarantine_lineage(&mut self, key: u64, isolate: bool) -> Result<()> {
        if !self.lsm {
            return Err(bad("lineage isolation requires LSM"));
        }
        self.membership("quarantine_lineage_map", key, u32::from(isolate))
    }
    pub fn bind_zone(&mut self, cgroup: u64, zone: u32) -> Result<()> {
        if !self.lsm || zone == 0 || !self.stubs.contains_key(&zone) {
            return Err(bad("agent zones require LSM"));
        }
        self.membership("agent_cgroups", cgroup, zone)
    }
    /// A blocked scope must retain its AF_UNIX zone check as well as the
    /// Internet socket quarantine. No DNS listener is necessary to block.
    pub fn hold_external(&mut self, cgroup: u64, zone: u32) -> Result<()> {
        if !self.lsm || cgroup <= 1 || zone == 0 {
            return Err(bad("invalid external scope"));
        }
        self.quarantine(cgroup, true)?;
        self.membership("agent_cgroups", cgroup, zone)?;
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
        self.membership("agent_cgroups", cgroup, 0)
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

fn pin_image(path: &Path) -> Result<([u8; 16], File)> {
    use std::os::unix::fs::FileExt;
    use std::path::Component;
    if !path.is_absolute() {
        return Err(bad("grant requires absolute path"));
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
            || st.nlink() != 1
        {
            return Err(bad("unsafe grant target"));
        }
        let mut hdr = [0u8; 64];
        file.read_exact_at(&mut hdr, 0)?;
        if &hdr[..6] != b"\x7fELF\x02\x01"
            || !matches!(hdr[16], 2 | 3)
            || hdr[17] != 0
            || hdr[18..20] != [62, 0]
            || hdr[24..32] == [0; 8]
        {
            return Err(bad("grant requires a native executable"));
        }
        return Ok((identity(st.dev(), st.ino())?, file));
    }
    Err(bad("empty image path"))
}
impl Plane {
    /// Explicit, reviewed policies only. Desktop peers never supply grants.
    /// Retain file handles so replacement inodes never inherit permissions.
    pub fn protect_files(&mut self, uid: u32, grants: &[(&Path, Scope)]) -> Result<()> {
        if !self.lsm || !self.users.contains_key(&uid) || grants.len() > 16 {
            return Err(bad("invalid file protection request"));
        }
        let home = self
            .users
            .get(&uid)
            .and_then(|account| account.home.as_deref())
            .ok_or_else(|| bad("no pinned local home"))?;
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
        let mut policy = [0; 640];
        policy[..4].copy_from_slice(&uid.to_ne_bytes());
        policy[8] = 1;
        policy[12] = (home.len() + 1) as u8;
        policy[16..16 + home.len()].copy_from_slice(home.as_bytes());
        policy[16 + home.len()] = b'/';
        let mut pinned = Vec::new();
        let mut combined = BTreeMap::new();
        for &(path, scope) in grants {
            let (id, fd) = pin_image(path)?;
            pinned.push(fd);
            *combined.entry(id).or_insert(0u32) |= 1u32 << (scope as u32);
        }
        for (slot, (inode, rights)) in policy[384..].chunks_exact_mut(16).zip(combined) {
            slot[..12].copy_from_slice(&inode[..12]);
            slot[12..].copy_from_slice(&rights.to_ne_bytes());
        }
        put(&self.obj, "rules", &uid.to_ne_bytes(), &policy)?;
        self.pins.insert(uid, pinned);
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
        if cfg[4] == 0 || !(1..=120_000_000_000).contains(&left) {
            return Err(bad("not armed or invalid timeout"));
        }
        cfg[4] = 2;
        cfg[16..24].copy_from_slice(&until.to_ne_bytes());
        put(&self.obj, "self_protect_cfg", &ZERO, &cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_audits_cross_uid_boundary() {
        let users = BTreeMap::from([(
            1000,
            Account {
                home: None,
                lost: 0,
            },
        )]);
        let mut frame = [0; 128];
        for uid in [0u32, 980, 1000, 1001, u32::MAX] {
            frame[68..72].copy_from_slice(&uid.to_ne_bytes());
            for (kind, reason) in [(0u32, 0u32), (16, 0), (16, 8), (0, 8), (16, 264), (272, 8)] {
                frame[60..64].copy_from_slice(&kind.to_ne_bytes());
                frame[124..128].copy_from_slice(&reason.to_ne_bytes());
                assert_eq!(
                    accepted(&frame, &users),
                    uid == 1000 || (kind == 16 && reason == 8)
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
            "zone_dns_allow_map",
            "quarantine_cgroup_map",
        ] {
            assert!(object.maps().any(|m| m.name() == name));
        }
        for program in [
            "hearth_open",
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
    fn reject_relative_or_untrusted_images() {
        for p in ["relative", "/dev/null", "/tmp/fake", "/usr/../usr/bin/true"] {
            assert!(pin_image(Path::new(p)).is_err(), "{p}");
        }
        assert!(identity(0, 0).is_err());
    }
}

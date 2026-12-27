// SPDX-License-Identifier: GPL-2.0-only
//! Enroll a stopped external scope, or reserve a resolver and zone ID for a
//! systemd job. The latter is dormant until its root preflight is verified.
use super::*;
use hearth_contain::Scope;
use hearth_dns::{Resolver, Stub};
use std::{
    cell::Cell,
    fs::File,
    os::unix::{net::UnixDatagram, process::CommandExt},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
};

const DRAIN: Duration = Duration::from_millis(350);
const FREEZE: Duration = Duration::from_secs(2);

pub(super) fn boot_time() -> io::Result<Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes to one live timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if t.tv_sec < 0 || !(0..1_000_000_000).contains(&t.tv_nsec) {
        return Err(io::Error::other("invalid boot clock"));
    }
    Ok(Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// Never reuse a child, channel or pending replies across zone rotations.
/// Drop reaps the worker even if enrollment fails after the handshake.
struct Worker(Mutex<Child>);
impl Drop for Worker {
    fn drop(&mut self) {
        let child = self.0.get_mut().unwrap_or_else(|p| p.into_inner());
        let _ = child.kill();
        let _ = child.wait();
    }
}
impl Worker {
    fn alive(&self) -> io::Result<()> {
        if self
            .0
            .lock()
            .map_err(|_| io::Error::other("DNS worker lock"))?
            .try_wait()?
            .is_some()
        {
            return Err(io::Error::other("isolated DNS worker unavailable"));
        }
        Ok(())
    }

    fn launch() -> io::Result<(Self, Resolver)> {
        let (client, server) = UnixDatagram::pair()
            .map_err(|e| io::Error::other(format!("DNS private socketpair: {e}")))?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.set_write_timeout(Some(Duration::from_millis(100)))?;
        let mut command = Command::new("/proc/self/exe");
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(not(test))]
        command.arg("dns-worker");
        #[cfg(test)]
        command
            .args([
                "--include-ignored",
                "--exact",
                "service::zones::tests::confined_dns_exchange",
                "--test-threads=1",
            ])
            .env("HEARTH_TEST_DNS_CHILD", "1");
        let parent = std::process::id();
        // SAFETY: the child runs only direct Linux syscalls before exec.
        // V3 capset clears both words of permitted, effective and inheritable
        // sets, also clearing ambient capabilities. No service/store descriptors
        // survive exec. In particular the child cannot inherit pinned BPF FDs.
        unsafe {
            command.pre_exec(move || {
                let header = [0x20080522u32, 0];
                let empty = [0u32; 6];
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(libc::SYS_capset, header.as_ptr(), empty.as_ptr()) != 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let worker = Self(Mutex::new(command.spawn().map_err(|e| {
            io::Error::other(format!("DNS worker confinement or exec: {e}"))
        })?));
        let mut hello = [0; 7];
        let n = client
            .recv(&mut hello)
            .map_err(|e| io::Error::other(format!("DNS sandbox handshake: {e}")))?;
        if hello.get(..n) != Some(b"dns-v1") {
            return Err(io::Error::other("DNS sandbox unavailable"));
        }
        client.set_read_timeout(Some(Duration::from_millis(650)))?;
        let channel = Mutex::new(client);
        let lookup: Resolver = Arc::new(move |query, udp| {
            let client = channel
                .lock()
                .map_err(|_| io::Error::other("DNS channel lock"))?;
            let mut nonce = [0u8; 16];
            File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let mut request = nonce.to_vec();
            request.extend_from_slice(query);
            ipc::send(&*client, &request, Some(&OwnedFd::from(udp)))?;
            // A timed-out exchange can leave a late datagram. Never use it
            // for another lookup. One extra bounded read drains a stale reply.
            for _ in 0..2 {
                let mut bytes = [0u8; 16 + hearth_dns::MAX_RESPONSE + 1];
                let n = client.recv(&mut bytes)?;
                let Some(records) = bytes.get(..n).and_then(|data| data.strip_prefix(&nonce))
                else {
                    continue;
                };
                if records.is_empty() || records.len() > hearth_dns::MAX_RESPONSE {
                    break;
                }
                return Ok(records.to_vec());
            }
            Err(io::Error::other("DNS lookup refused"))
        });
        Ok((worker, lookup))
    }
}

pub(super) struct Zone {
    scope: Option<Scope>,
    managed: bool,
    target: String,
    former: Vec<Scope>,
    paused: bool,
    names: Vec<String>,
    flags: u32,
    registered: bool,
    dns: Stub,
    worker: Worker,
    worker_failure: Cell<Option<Instant>>,
    uid: u32,
}

fn parse_zone_spec<'a>(tokens: impl Iterator<Item = &'a str>) -> Result<(Vec<String>, u32)> {
    let mut names = Vec::new();
    let mut flags = 0u32;
    let mut push_unique = |domain: &str| {
        if !names.iter().any(|existing: &String| existing == domain) {
            names.push(domain.to_owned());
        }
    };
    for token in tokens {
        match token {
            "@dev" => {
                flags |= hearth_bpf::ZONE_FLAG_ALLOW_UNIX
                    | hearth_bpf::ZONE_FLAG_ALLOW_LOOPBACK_BIND;
                for &domain in hearth_dns::dev_default_domains() {
                    push_unique(domain);
                }
            }
            "@agent" => {
                for &domain in hearth_dns::agent_default_domains() {
                    push_unique(domain);
                }
            }
            "@allow-unix" => {
                flags |= hearth_bpf::ZONE_FLAG_ALLOW_UNIX;
            }
            "@allow-loopback-bind" => {
                flags |= hearth_bpf::ZONE_FLAG_ALLOW_LOOPBACK_BIND;
            }
            other if other.starts_with('@') => {
                return Err("unknown zone profile token".into());
            }
            domain => {
                if !hearth_dns::valid_domain_rule(domain) {
                    return Err("invalid zone domain rule".into());
                }
                push_unique(domain);
            }
        }
    }
    if names.is_empty() || names.len() > 64 {
        return Err("zone requires 1 to 64 allowed domains".into());
    }
    Ok((names, flags))
}
fn restore_zone_flags_after_rotate<F>(zone: u32, flags: u32, mut set_flags: F) -> io::Result<()>
where
    F: FnMut(u32, u32) -> io::Result<()>,
{
    set_flags(zone, flags)
}

fn clear_former_if_retired<T, F>(former: &mut Vec<T>, mut is_retired: F) -> io::Result<()>
where
    F: FnMut(&T) -> io::Result<bool>,
{
    for old in former.iter() {
        if !is_retired(old)? {
            return Err(io::Error::other("previous scope still occupied"));
        }
    }
    former.clear();
    Ok(())
}

impl Zone {
    pub(super) fn enroll(
        text: &str,
        plane: &mut Plane,
        ids: &[u32],
        retained: Vec<(u32, u32, File)>,
    ) -> Result<BTreeMap<u32, Self>> {
        let mut zones = BTreeMap::new();
        for line in text.lines() {
            let mut words = line.split_whitespace();
            let zone = words.next().ok_or("no zone")?.parse::<u32>()?;
            let uid = words.next().ok_or("no zone account")?.parse::<u32>()?;
            let target = words.next().ok_or("no delegation")?;
            let managed = target == "service";
            let scope = if managed {
                if !hearth_abi::is_user_uid(uid) {
                    return Err("invalid service account".into());
                }
                None
            } else {
                Scope::candidate(target)?
            };
            if zones.len() >= 8
                || !ids.contains(&uid)
                || zone == 0
                || zones.contains_key(&zone)
                || zones.values().any(|z: &Self| {
                    (!managed && z.target == target)
                        || ((managed || z.managed) && z.uid == uid)
                        || scope.as_ref().is_some_and(|s| z.cgroup() == Some(s.id))
                })
            {
                return Err("invalid or duplicate zone".into());
            }
            let (names, flags) = parse_zone_spec(words)?;
            let name_refs = names.iter().map(String::as_str).collect::<Vec<_>>();
            let (worker, lookup) = Worker::launch()?;
            let dns = Stub::open(zone, &name_refs, boot_time, lookup)?;
            zones.insert(
                zone,
                Self {
                    scope,
                    managed,
                    target: target.to_owned(),
                    former: Vec::new(),
                    paused: false,
                    registered: false,
                    names,
                    flags,
                    dns,
                    worker,
                    worker_failure: Cell::new(None),
                    uid,
                },
            );
        }
        // The previous directory can still be populated after an administrator
        // points the same zone at a fresh scope during a restart. Only the
        // retained kernel object identifies the old work in that case.
        for (id, uid, pin) in retained {
            let Some(old) = Scope::previous(pin)? else {
                continue;
            };
            if zones
                .iter()
                .any(|(&other, z)| other != id && z.owns_scope(old.id))
            {
                return Err("occupied scope cannot change zones".into());
            }
            let zone = zones
                .get_mut(&id)
                .filter(|z| !z.managed && z.uid == uid)
                .ok_or("drain occupied external scopes before removing their configuration")?;
            if zone.cgroup() != Some(old.id) {
                zone.former.push(old);
            }
        }

        // One bounded grace period for the entire set. Old links stay attached.
        // Fence every occupied candidate immediately, including AF_UNIX traffic.
        let mut grace = false;
        for (&id, z) in zones.iter_mut().filter(|(_, z)| !z.managed) {
            for old in &z.former {
                plane.hold_external(old.id, id)?;
            }
            z.paused = true;
            if let Some(s) = &z.scope {
                let state = s.state()?;
                if state.ready() && z.former.is_empty() {
                    z.paused = false;
                } else {
                    plane.hold_external(s.id, id)?;
                    grace |= state.populated && !state.freeze_requested && !state.frozen;
                }
            }
        }
        if grace {
            std::thread::sleep(DRAIN);
        }
        for (&id, z) in zones.iter_mut().filter(|(_, z)| !z.managed) {
            for old in &mut z.former {
                Self::fence(plane, id, z.uid, old)?;
            }
            let Some(s) = &mut z.scope else { continue };
            if !s.same_path(&z.target)? {
                return Err("scope changed during startup".into());
            }
            let ready = z.former.is_empty() && s.state()?.ready();
            if ready {
                // Nothing may enter until the supervisor observes readiness.
                plane.zone_stub(id, z.dns.port()?)?;
                plane.set_zone_flags(id, z.flags)?;
                z.registered = true;
                plane.bind_zone(s.id, id)?;
                if z.paused {
                    plane.quarantine(s.id, false)?;
                }
                z.paused = false;
                plane.retain_external(id, z.uid, s.pin()?, false)?;
            } else {
                z.paused = true;
                Self::fence(plane, id, z.uid, s)?;
            }
        }
        Ok(zones)
    }
    fn fence(p: &mut Plane, id: u32, uid: u32, s: &mut Scope) -> Result<()> {
        p.hold_external(s.id, id)?;
        let state = s.state()?;
        if state.populated {
            if !state.freeze_requested {
                s.freeze(true)?;
            }
            let start = Instant::now();
            loop {
                let status = s.state()?;
                if !status.populated || status.frozen && status.freeze_requested {
                    break;
                }
                if start.elapsed() >= FREEZE {
                    return Err("could not verify external scope freeze".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // An unavailable socket iterator must not tear down verified
            // freezer and socket restrictions. The zone remains unavailable.
            if let Err(error) = p.terminate_quarantined(s.id) {
                eprintln!("External zone {id} is paused. Socket cleanup was incomplete ({error}).");
            }
        }
        s.isolated = true;
        p.retain_external(id, uid, s.pin()?, true)?;
        Ok(())
    }
    pub(super) fn paused(&self) -> bool {
        self.paused
    }
    /// Point-in-time preflight by a trusted supervisor immediately
    /// before admission. Daemon-wide readiness alone is insufficient.
    pub(super) fn ready_for(&self, p: &Plane, inode: u64) -> Result<()> {
        self.worker.alive()?;
        let scope = self.scope.as_ref().ok_or("missing scope")?;
        if self.managed
            || self.paused
            || !self.registered
            || scope.isolated
            || scope.id != inode
            || !scope.same_path(&self.target)?
            || !scope.state()?.ready()
        {
            return Err("external scope is not ready".into());
        }
        p.verify_external(inode, self.dns.zone, false)?;
        Ok(())
    }
    pub(super) fn verify(&self, p: &Plane) -> Result<()> {
        self.worker.alive()?;
        if self.managed {
            return Ok(());
        }
        let id = self.dns.zone;
        for s in &self.former {
            p.verify_external(s.id, id, true)?;
            if !s.retired()? {
                let state = s.state()?;
                if !state.frozen || !state.freeze_requested {
                    return Err("former scope thawed".into());
                }
            }
        }
        if let Some(s) = &self.scope {
            if !s.same_path(&self.target)? {
                return Err("external scope changed before handover".into());
            }
            p.verify_external(s.id, id, self.paused)?;
            let state = s.state()?;
            if self.paused {
                if state.populated && (!state.frozen || !state.freeze_requested) {
                    return Err("occupied scope thawed".into());
                }
            } else if !state.ready() {
                return Err("premature external scope admission".into());
            }
        }
        Ok(())
    }
    pub(super) fn cgroup(&self) -> Option<u64> {
        self.scope.as_ref().map(|scope| scope.id)
    }
    pub(super) fn owns_scope(&self, id: u64) -> bool {
        self.cgroup() == Some(id) || self.former.iter().any(|old| old.id == id)
    }
    pub(super) fn service_for(&self, uid: u32) -> bool {
        self.managed && self.uid == uid
    }
    pub(super) fn bind(&mut self, p: &mut Plane, inode: u64, pid: u32) -> Result<()> {
        if !self.managed {
            return Err("not a service".into());
        }
        let scope = Scope::job(self.uid, inode, pid)?;
        // Never retire a binding during the unpopulated gap between
        // ExecStartPre and ExecStart. Only another validated start may rotate it.
        if let Some(old) = &self.scope {
            if old.id == scope.id || !old.retired()? {
                return Err("service already running".into());
            }
            p.unbind_zone(old.id, self.dns.zone)?;
            self.scope = None;
        }
        self.rotate(p)?;
        p.bind_zone(scope.id, self.dns.zone)?;
        self.scope = Some(scope);
        Ok(())
    }
    // Never admit a new job with queued responses from a previous
    // activation or an unregistered listener in a paused zone.
    fn rotate(&mut self, p: &mut Plane) -> Result<()> {
        let (worker, lookup) = Worker::launch()?;
        let dns = Stub::open(
            self.dns.zone,
            &self.names.iter().map(String::as_str).collect::<Vec<_>>(),
            boot_time,
            lookup,
        )?;
        if self.registered {
            p.retire_stub(self.dns.zone)?;
            self.registered = false;
        }
        p.zone_stub(dns.zone, dns.port()?)?;
        restore_zone_flags_after_rotate(dns.zone, self.flags, |z, f| p.set_zone_flags(z, f))?;
        self.dns = dns;
        self.worker = worker;
        self.worker_failure.set(None);
        self.registered = true;
        Ok(())
    }
    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn wait_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        (self.scope.is_some() && !self.paused).then(|| self.dns.wait_fd())
    }
    pub(super) fn poll(&self, p: &mut Plane) -> io::Result<hearth_dns::PollStats> {
        if self.scope.is_none() || self.paused {
            return Ok(Default::default());
        }
        // A failed worker cannot produce new grants. Repeat the delivery
        // warning at most once a minute so other desktop alerts survive.
        if self
            .worker_failure
            .get()
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
        {
            return Ok(Default::default());
        }
        self.worker
            .alive()
            .inspect_err(|_| self.worker_failure.set(Some(Instant::now())))?;
        self.dns.poll(|ip, deadline| {
            let expiry = u64::try_from(deadline.as_nanos())
                .map_err(|_| io::Error::other("invalid DNS expiry"))?;
            p.allow_dns(self.dns.zone, ip, expiry)
        })
    }
    pub(super) fn matches(&self, c: &Card) -> bool {
        c.major && self.matches_scope(c.uid, c.zone_id, c.cgroup)
    }
    pub(super) fn matches_scope(&self, uid: u32, zone_id: u32, cgroup: u64) -> bool {
        !self.paused
            && zone_id == self.dns.zone
            && uid == self.uid
            && self
                .scope
                .as_ref()
                .is_some_and(|s| cgroup == s.id && !s.isolated)
    }
    /// Recheck both service and external leaves at response time. The
    /// startup and admission checks deliberately require an empty leaf.
    pub(super) fn verify_wall(&self, p: &Plane, d: &hearth_wall::Decision) -> Result<()> {
        if !self.matches_scope(d.uid, d.zone_id, d.cgroup)
            || !self.registered
            || !self.former.is_empty()
        {
            return Err("unavailable response scope".into());
        }
        self.worker.alive()?;
        let scope = self.scope.as_ref().ok_or("inactive response scope")?;
        if (!self.managed && !scope.same_path(&self.target)?)
            || scope.retired()?
            || !scope.state()?.running()
        {
            return Err("response scope changed or inactive".into());
        }
        // A supervisor can reuse an external leaf between two jobs. Require
        // the sampled leader, exact boot-time start and credentials to still
        // belong to this unquarantined binding just before acting.
        p.verify_wall_actor(d.uid, d.pid, d.start, d.cgroup, d.zone_id)?;
        Ok(())
    }
    pub(super) fn isolate(&mut self, p: &mut Plane) -> Result<()> {
        let scope = self.scope.as_mut().ok_or("inactive service")?;
        p.quarantine(scope.id, true)?;
        scope.isolated = true;
        scope.freeze(true)?;
        // Existing peers remain denied by the cgroup map even on iterator failure.
        p.terminate_quarantined(scope.id)?;
        Ok(())
    }
    pub(super) fn release(&mut self, p: &mut Plane) -> Result<u32> {
        let scope = self
            .scope
            .as_mut()
            .ok_or("missing scope, restore the delegation and restart")?;
        if !self.managed && !scope.same_path(&self.target)? {
            return Err("scope changed, restart to verify the replacement".into());
        }
        if self.paused {
            clear_former_if_retired(&mut self.former, Scope::retired)?;
            if !scope.state()?.ready() {
                return Err("drain the job and thaw only the empty scope first".into());
            }
            p.verify_external(scope.id, self.dns.zone, true)?;
            self.rotate(p)?;
            let scope = self.scope.as_mut().ok_or("missing scope")?;
            // Do not thaw a surviving job. Only a fresh, verified leaf can
            // begin service. Keep the quarantine until every check succeeds.
            if !scope.same_path(&self.target)? || !scope.state()?.ready() {
                return Err("scope changed before release".into());
            }
            p.quarantine(scope.id, false)?;
            scope.isolated = false;
            self.paused = false;
            return Ok(self.uid);
        }
        if !scope.isolated {
            return Err("not isolated".into());
        }
        self.worker.alive()?;
        scope.freeze(false)?;
        p.quarantine(scope.id, false)?;
        scope.isolated = false;
        Ok(self.uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    const QUERY: &[u8] =
        b"\x01\x02\x01\x00\x00\x01\0\0\0\0\0\0\x03api\x07example\x03org\0\0\x01\0\x01";

    fn positive() -> Vec<u8> {
        let mut packet = vec![1, 2, 0x81, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        packet.extend(QUERY.iter().skip(12));
        packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 31, 196, 2]);
        packet
    }

    #[test]
    fn zone_spec_expands_dev_and_agent_presets_and_flags() -> Result<()> {
        let (dev_names, dev_flags) =
            parse_zone_spec(["@dev", "docs.rs", "*.crates.io"].into_iter())?;
        assert_eq!(
            dev_flags,
            hearth_bpf::ZONE_FLAG_ALLOW_UNIX | hearth_bpf::ZONE_FLAG_ALLOW_LOOPBACK_BIND
        );
        assert!(dev_names.iter().any(|n| n == "*.crates.io"));
        assert!(dev_names.iter().any(|n| n == "docs.rs"));
        assert_eq!(
            dev_names.iter().filter(|n| n.as_str() == "*.crates.io").count(),
            1
        );

        let (agent_names, agent_flags) = parse_zone_spec(["@agent"].into_iter())?;
        assert_eq!(agent_flags, 0);
        assert!(agent_names.iter().any(|n| n == "*.anthropic.com"));
        assert!(!agent_names.iter().any(|n| n == "*.crates.io"));

        let (plain_names, plain_flags) =
            parse_zone_spec(["api.example.org", "*.example.org"].into_iter())?;
        assert_eq!(plain_flags, 0);
        assert_eq!(plain_names, vec!["api.example.org", "*.example.org"]);

        assert!(parse_zone_spec(["@unknown"].into_iter()).is_err());
        assert!(parse_zone_spec(["*.local"].into_iter()).is_err());
        assert!(parse_zone_spec(std::iter::empty()).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "Requires UNIX peer credentials and a loopback UDP fixture"]
    fn confined_dns_exchange() -> Result<()> {
        if std::env::var_os("HEARTH_TEST_DNS_CHILD").is_some() {
            return Ok(crate::dns_worker()?);
        }
        let (worker, lookup) = Worker::launch()?;
        worker.alive()?;
        let server = UdpSocket::bind("127.0.0.1:0")?;
        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        let addr = server.local_addr()?;
        let client = || -> io::Result<UdpSocket> {
            let udp = UdpSocket::bind("127.0.0.1:0")?;
            udp.connect(addr)?;
            udp.set_read_timeout(Some(Duration::from_millis(400)))?;
            Ok(udp)
        };
        let exchange = std::thread::spawn(move || -> io::Result<()> {
            for response in [QUERY, &positive()] {
                let mut buf = [0; 512];
                let (n, peer) = server.recv_from(&mut buf)?;
                assert_eq!(buf.get(..n), Some(QUERY));
                server.send_to(response, peer)?;
            }
            Ok(())
        });
        assert!(lookup(b"short", client()?).is_err());
        assert!(lookup(QUERY, client()?).is_err());
        assert_eq!(lookup(QUERY, client()?)?, [1, 0, 0, 0, 10, 192, 31, 196, 2]);
        exchange.join().map_err(|_| "resolver fixture failed")??;
        drop(worker);
        assert!(lookup(QUERY, client()?).is_err());
        Ok(())
    }

    #[test]
    fn m_core4_rotate_restores_flags_and_release_clears_retired_former() -> Result<()> {
        let mut recorded = Vec::new();
        let dev_flags =
            hearth_bpf::ZONE_FLAG_ALLOW_UNIX | hearth_bpf::ZONE_FLAG_ALLOW_LOOPBACK_BIND;
        restore_zone_flags_after_rotate(7, dev_flags, |z, f| {
            recorded.push((z, f));
            Ok(())
        })?;
        restore_zone_flags_after_rotate(8, 0, |z, f| {
            recorded.push((z, f));
            Ok(())
        })?;
        assert_eq!(recorded, vec![(7, dev_flags), (8, 0)]);

        // If any former scope is still occupied, former MUST remain populated.
        let mut occupied = vec![true, false];
        assert!(clear_former_if_retired(&mut occupied, |&done| Ok(done)).is_err());
        assert_eq!(occupied.len(), 2);

        // Once all former scopes are confirmed retired, former MUST be cleared.
        let mut retired = vec![true, true];
        clear_former_if_retired(&mut retired, |&done| Ok(done))?;
        assert!(retired.is_empty());
        Ok(())
    }
}

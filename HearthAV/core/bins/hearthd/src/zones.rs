// SPDX-License-Identifier: GPL-2.0-only
//! Enroll a stopped external scope, or reserve a resolver and zone ID for a
//! systemd job. The latter is dormant until its root preflight is verified.
use super::*;
use hearth_contain::Scope;
use hearth_dns::Stub;
use std::fs::File;

const DRAIN: Duration = Duration::from_millis(350);
const FREEZE: Duration = Duration::from_secs(2);

pub(super) struct Zone {
    scope: Option<Scope>,
    managed: bool,
    target: String,
    former: Vec<Scope>,
    paused: bool,
    names: Vec<String>,
    registered: bool,
    dns: Stub,
    uid: u32,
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
                if !(1000..60000).contains(&uid) {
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
            let names = words.collect::<Vec<_>>();
            let dns = Stub::open(zone, &names)?;
            zones.insert(
                zone,
                Self {
                    scope,
                    managed,
                    target: target.to_owned(),
                    former: Vec::new(),
                    paused: false,
                    registered: false,
                    names: names.into_iter().map(str::to_owned).collect(),
                    dns,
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
        let dns = Stub::open(
            self.dns.zone,
            &self.names.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
        if self.registered {
            p.retire_stub(self.dns.zone)?;
            self.registered = false;
        }
        p.zone_stub(dns.zone, dns.port()?)?;
        self.dns = dns;
        self.registered = true;
        Ok(())
    }
    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn poll(&self, p: &mut Plane) -> io::Result<hearth_dns::PollStats> {
        if self.scope.is_none() || self.paused {
            return Ok(Default::default());
        }
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let now = Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
        self.dns.poll(|ip, ttl| {
            let expiry = now
                .checked_add(Duration::from_secs(ttl.into()))
                .and_then(|time| u64::try_from(time.as_nanos()).ok())
                .ok_or_else(|| io::Error::other("invalid DNS expiry"))?;
            p.allow_dns(self.dns.zone, ip, expiry)
        })
    }
    pub(super) fn matches(&self, c: &Card) -> bool {
        !self.paused
            && c.major
            && c.zone_id == self.dns.zone
            && c.uid == self.uid
            && self
                .scope
                .as_ref()
                .is_some_and(|s| c.cgroup == s.id && !s.isolated)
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
            for old in &self.former {
                if !old.retired()? {
                    return Err("previous scope still occupied".into());
                }
            }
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
        scope.freeze(false)?;
        p.quarantine(scope.id, false)?;
        scope.isolated = false;
        Ok(self.uid)
    }
}

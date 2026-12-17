// SPDX-License-Identifier: GPL-2.0-only
//! Enroll a stopped external scope, or reserve a resolver and zone ID for a
//! systemd job. The latter is dormant until its root preflight is verified.
use super::*;
use hearth_contain::Scope;
use hearth_dns::Stub;

pub(super) struct Zone {
    scope: Option<Scope>,
    managed: bool,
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
                Some(Scope::open(target)?)
            };
            if zones.len() >= 8
                || !ids.contains(&uid)
                || zone == 0
                || zones.contains_key(&zone)
                || zones.values().any(|z: &Self| {
                    ((managed || z.managed) && z.uid == uid)
                        || scope.as_ref().is_some_and(|s| z.cgroup() == Some(s.id))
                })
            {
                return Err("invalid or duplicate zone".into());
            }
            let names = words.collect::<Vec<_>>();
            let dns = Stub::open(zone, &names)?;
            if let Some(s) = &scope {
                plane.zone_stub(zone, dns.port()?)?;
                plane.bind_zone(s.id, zone)?;
            }
            zones.insert(
                zone,
                Self {
                    scope,
                    managed,
                    registered: !managed,
                    names: names.into_iter().map(str::to_owned).collect(),
                    dns,
                    uid,
                },
            );
        }
        Ok(zones)
    }
    pub(super) fn cgroup(&self) -> Option<u64> {
        self.scope.as_ref().map(|scope| scope.id)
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
        p.bind_zone(scope.id, self.dns.zone)?;
        self.scope = Some(scope);
        Ok(())
    }
    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn poll(&self, p: &mut Plane) -> io::Result<hearth_dns::PollStats> {
        if self.scope.is_none() {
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
        c.major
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
        let scope = self.scope.as_mut().ok_or("inactive service")?;
        if !scope.isolated {
            return Err("not isolated".into());
        }
        scope.freeze(false)?;
        p.quarantine(scope.id, false)?;
        scope.isolated = false;
        Ok(self.uid)
    }
}

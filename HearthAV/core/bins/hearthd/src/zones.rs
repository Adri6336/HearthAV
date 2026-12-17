// SPDX-License-Identifier: GPL-2.0-only
//! External supervisor must keep jobs stopped until the empty scope has been
//! bound, and tear them down on daemon death. No host app freeze by inference.
use super::*;
use hearth_contain::Scope;
use hearth_dns::Stub;

pub(super) struct Zone {
    scope: Scope,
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
            let scope = Scope::open(words.next().ok_or("no delegation")?)?;
            if zones.len() >= 8
                || !ids.contains(&uid)
                || zone == 0
                || zones.contains_key(&zone)
                || zones.values().any(|z: &Self| z.scope.id == scope.id)
            {
                return Err("invalid or duplicate zone".into());
            }
            let dns = Stub::open(zone, &words.collect::<Vec<_>>())?;
            plane.zone_stub(zone, dns.port()?)?;
            plane.bind_zone(scope.id, zone)?;
            zones.insert(zone, Self { scope, dns, uid });
        }
        Ok(zones)
    }
    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn poll(&self, p: &mut Plane) -> io::Result<hearth_dns::PollStats> {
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
            && c.cgroup == self.scope.id
            && !self.scope.isolated
    }
    pub(super) fn isolate(&mut self, p: &mut Plane) -> Result<()> {
        p.quarantine(self.scope.id, true)?;
        self.scope.isolated = true;
        self.scope.freeze(true)?;
        // Existing peers remain denied by the cgroup map even on iterator failure.
        p.terminate_quarantined(self.scope.id)?;
        Ok(())
    }
    pub(super) fn release(&mut self, p: &mut Plane) -> Result<u32> {
        if !self.scope.isolated {
            return Err("not isolated".into());
        }
        self.scope.freeze(false)?;
        p.quarantine(self.scope.id, false)?;
        self.scope.isolated = false;
        Ok(self.uid)
    }
}

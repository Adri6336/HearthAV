// SPDX-License-Identifier: GPL-2.0-only
//! The local administrator supplies the full roster and an activation digest.
//! Desktop peers can neither select managed mode nor vouch for readiness.
use super::*;

fn parse_marker(raw: &str) -> Result<&str> {
    raw.strip_suffix('\n')
        .filter(|s| hearth_trust::is_digest(s))
        .ok_or_else(|| "expected a managed SHA256 digest followed by a newline".into())
}

pub(super) fn marker() -> Result<Option<String>> {
    match root_text(Path::new("/etc/hearthd/managed"), 65, false)? {
        Some(text) => Ok(Some(parse_marker(&text)?.to_owned())),
        None if hearth_netlink::managed_boot_enabled()? => {
            Err("managed boot enabled but its generation marker is missing".into())
        }
        None => Ok(None),
    }
}

pub(super) fn requirements(mode: &str, controlled: bool, store: bool) -> Result<()> {
    if mode != "guarded" || !controlled || !store {
        return Err("managed operation needs guarded kernel mode, firewall control and systemd link retention".into());
    }
    Ok(())
}

pub(super) fn check_accounts(
    ids: impl Iterator<Item = u32>,
    policies: &BTreeSet<u32>,
) -> Result<()> {
    let mut count = 0;
    for id in ids {
        if !policies.contains(&id) {
            return Err(format!("missing verified file policy for UID {id}").into());
        }
        count += 1;
    }
    if count == 0 || count != policies.len() {
        return Err("account roster and file policies differ".into());
    }
    Ok(())
}

// Editing a setting or creating a new exception invalidates the reviewed
// configuration. A signed feed is allowed through its usual trial path.
pub(super) fn allowed(command: &str) -> bool {
    matches!(
        command,
        "settings"
            | "transition"
            | "use-feed"
            | "delivery"
            | "wall-status"
            | "wall-crossview"
            | "wall-neighbors"
    ) || command.starts_with("wall-status ")
        || [
            "zone-ready ",
            "job-bind ",
            "release ",
            "terminate ",
            "app pause ",
            "app block ",
            "app resume ",
            "confirm ",
            "rollback ",
        ]
        .iter()
        .any(|prefix| command.starts_with(prefix))
}

impl Host {
    pub(super) fn managed_trial(&self, roster: &str) -> Result<()> {
        if self.managed.is_some() {
            return Err("already enrolled in managed mode".into());
        }
        check_accounts(enroll(roster)?.into_iter(), &self.file_policies)?;
        self.check_live()
    }

    pub(super) fn managed_ready(&self, request: &str) -> Result<()> {
        let (expected, roster) = request.split_once(' ').ok_or("missing managed roster")?;
        if self.managed.as_deref() != Some(expected) {
            return Err("managed generation mismatch".into());
        }
        check_accounts(enroll(roster)?.into_iter(), &self.file_policies)?;
        self.check_live()
    }

    fn check_live(&self) -> Result<()> {
        if self.managed != marker()? {
            return Err("managed configuration changed, restart protection".into());
        }
        if !self.retained || self.coverage != "lsm" || self.syncing || self.pending.is_some() {
            return Err("requires retained LSM and a confirmed firewall".into());
        }
        if !self.wall.ready(self.managed.is_none(), self.plane.as_ref()) {
            return Err("HearthWall configuration or coverage changed".into());
        }
        if !self.gate.ready() {
            return Err("HearthGate configuration or coverage changed".into());
        }
        if self.degraded || self.apps.unavailable || self.zones.values().any(Zone::paused) {
            return Err("coverage degraded, review the protection record".into());
        }
        check_accounts(self.clients.keys().copied(), &self.file_policies)?;
        check_accounts(
            enroll(&config("enroll")?.ok_or("missing enrollment")?)?.into_iter(),
            &self.file_policies,
        )?;
        self.firewall
            .as_ref()
            .ok_or("missing firewall")?
            .verify_managed()?;
        self.plane
            .as_ref()
            .ok_or("missing kernel provider")?
            .verify_managed()?;
        Ok(())
    }

    pub(super) fn check_admission(&self) -> Result<()> {
        if let Some(expected) = &self.managed {
            self.check_live()?;
            ipc::check_dir(Path::new("/run"), 0)?;
            let approval = root_text(Path::new("/run/hearth-managed/ready"), 65, true)?
                .ok_or("no watchdog approval for new work")?;
            if parse_marker(&approval)? != expected {
                return Err("watchdog approval is for a different generation".into());
            }
        } else if marker()?.is_some() {
            return Err("managed activation in progress, wait for restart".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_never_implicitly_selects_weaker_providers() -> Result<()> {
        let digest = "b".repeat(64);
        assert_eq!(parse_marker(&format!("{digest}\n"))?, digest);
        for bad in [
            digest.clone(),
            format!("{digest} \n"),
            format!("{digest}\n\n"),
            format!("{}\n", digest.to_uppercase()),
            "enabled\n".to_string(),
        ] {
            assert!(parse_marker(&bad).is_err());
        }
        requirements("guarded", true, true)?;
        for (mode, firewall, retained) in [
            ("lsm", true, true),
            ("guarded", false, true),
            ("guarded", true, false),
        ] {
            assert!(requirements(mode, firewall, retained).is_err());
        }
        Ok(())
    }

    #[test]
    fn all_and_only_enrolled_accounts_and_restricted_changes() -> Result<()> {
        let policies = BTreeSet::from([1000, 1002]);
        check_accounts(enroll("1002 1000")?.into_iter(), &policies)?;
        for other in ["1000", "1002 1001", "1002 1000 1001"] {
            assert!(check_accounts(enroll(other)?.into_iter(), &policies).is_err());
        }
        for request in [
            "profile shadow",
            "apply\nprofile='balanced'",
            "edit x\n",
            "app always x",
            "app once x",
            "app blocked x",
        ] {
            assert!(!allowed(request));
        }
        for request in [
            "app block x",
            "settings",
            "rollback abc",
            "transition",
            "delivery",
        ] {
            assert!(allowed(request));
        }
        Ok(())
    }
}

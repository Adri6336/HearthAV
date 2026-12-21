// SPDX-License-Identifier: GPL-2.0-only
//! One explicitly provisioned leaf group, including processes forked in place.
//! Desktop labels, task names and PIDs can never select a freeze target.
//! Permanent choices are keyed by the whole root-controlled configuration.
use super::*;
use hearth_contain::Scope;
use hearth_netlink::AppGrant;
use std::{net::IpAddr, os::unix::fs::OpenOptionsExt, path::PathBuf};

enum Retry {
    Publishing,
    Waiting(Instant),
}
struct App {
    scope: Scope,
    grant: AppGrant,
    auto: bool,
    key: String,
    token: String,
    permanent: bool,
    retry: Option<Retry>,
    published: bool,
}
fn governed(g: &AppGrant, policy: Option<&Policy>) -> bool {
    use hearth_policy::{Direction, Flow, Protocol};
    let flow = Flow {
        direction: Direction::Out,
        protocol: Protocol::Tcp,
        peer: g.peer,
        port: g.port,
    };
    policy.is_some_and(|p| {
        p.explicit(flow).is_some() || p.outbound().iter().any(|n| n.contains(g.peer))
    })
}
impl App {
    fn window(&self, p: &mut Plane, seconds: u64, once: bool) -> Result<()> {
        let g = &self.grant;
        Ok(p.app_window(
            self.scope.id,
            g.uid,
            g.peer,
            g.port,
            Duration::from_secs(seconds),
            once,
        )?)
    }
    fn waiting(&self, p: &Plane) -> Result<bool> {
        let g = &self.grant;
        Ok(p.app_pending(self.scope.id, g.uid, g.peer, g.port)?)
    }
    fn pause(&mut self, p: &mut Plane) -> Result<()> {
        p.quarantine(self.scope.id, true)?;
        self.scope.isolated = true;
        self.retry = None;
        self.window(p, 0, false)?;
        self.scope.freeze(true)?;
        p.terminate_quarantined(self.scope.id)?;
        Ok(())
    }
    fn selected(&self) -> bool {
        self.permanent || self.retry.is_some()
    }
}

#[derive(Default)]
pub(super) struct Applications {
    list: Vec<App>,
    path: PathBuf,
    last: Option<Instant>,
    next: Option<Instant>,
    pub(super) unavailable: bool,
}
fn parse(line: &str, ids: &[u32]) -> Result<(AppGrant, bool)> {
    let words = line.split_whitespace().collect::<Vec<_>>();
    let [name, uid, ip, port, mode] = words.as_slice() else {
        return Err("expected scope, uid, address, TCP port and response mode".into());
    };
    hearth_contain::scope_name(name)?;
    let uid = uid.parse()?;
    let peer: IpAddr = ip.parse()?;
    let port = port.parse()?;
    if !ids.contains(&uid)
        || port == 0
        || peer.is_loopback()
        || peer.is_multicast()
        || peer.is_unspecified()
        || peer != peer.to_canonical()
        || !matches!(*mode, "review" | "freeze")
    {
        return Err("invalid app registration".into());
    }
    Ok((
        AppGrant {
            name: name.to_string(),
            uid,
            peer,
            port,
            seconds: 600,
        },
        *mode == "freeze",
    ))
}
impl Applications {
    pub(super) fn managed(&self) -> bool {
        !self.list.is_empty()
    }

    pub(super) fn until_refresh(&self) -> Option<Duration> {
        if self.list.is_empty() {
            return None;
        }
        Some(
            self.next
                .map_or(Duration::ZERO, |t| t.saturating_duration_since(Instant::now())),
        )
    }

    pub(super) fn open(
        text: &str,
        ids: &[u32],
        zones: &BTreeMap<u32, Zone>,
        state: &Path,
        p: &mut Plane,
        managed: bool,
    ) -> Result<Self> {
        let path = state.join("app-choices");
        let saved = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => {
                let m = file.metadata()?;
                if !m.is_file()
                    || m.nlink() != 1
                    || m.uid() != state.metadata()?.uid()
                    || m.mode() & 0o077 != 0
                    || m.len() > 4096
                {
                    return Err("untrusted app choices".into());
                }
                let mut text = String::new();
                file.take(4097).read_to_string(&mut text)?;
                text
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut list: Vec<App> = vec![];
        for line in text.lines() {
            let (grant, auto) = parse(line, ids)?;
            let scope = Scope::app(&grant.name)?;
            if list.len() >= 32
                || list.iter().any(|a| a.scope.id == scope.id)
                || zones
                    .values()
                    .any(|z| z.owns_scope(scope.id) || z.service_for(grant.uid))
            {
                return Err("duplicate or overlapping application scope".into());
            }
            if scope.isolated {
                p.quarantine(scope.id, true)?;
            }
            let key = digest(&format!("app-v1 {line}"));
            let token = digest(&format!("{}:{}:{key}", now(), scope.id));
            // A prior trial is not authority to grant a managed exception.
            // Keep model-driven freezes advisory pending held-out validation.
            let permanent = !managed && saved.lines().any(|k| k == key);
            list.push(App {
                scope,
                grant,
                auto: !managed && auto,
                key,
                token,
                permanent,
                retry: None,
                published: false,
            });
        }
        Ok(Self {
            list,
            path,
            ..Self::default()
        })
    }
    fn save(&self) -> Result<()> {
        let tmp = self.path.with_extension("pending");
        match fs::remove_file(&tmp) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let mut f = fs::OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        for app in self.list.iter().filter(|a| a.permanent) {
            writeln!(f, "{}", app.key)?
        }
        f.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        fs::File::open(self.path.parent().ok_or("no state")?)?.sync_all()?;
        Ok(())
    }
    pub(super) fn status(&self, uid: u32, policy: Option<&Policy>) -> Result<Vec<u8>> {
        let rows = self
            .list
            .iter()
            .filter(|a| a.grant.uid == uid)
            .map(|a| {
                json!([
                    a.token,
                    a.grant.name,
                    a.grant.port,
                    a.auto,
                    a.scope.isolated,
                    a.permanent,
                    a.retry.is_some(),
                    governed(&a.grant, policy),
                    self.unavailable
                ])
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_vec(&rows)?)
    }
    pub(super) fn contain(&mut self, c: &Card, p: &mut Plane) -> Option<&'static str> {
        if !c.major {
            return None;
        }
        let a = self.list.iter_mut().find(|a| {
            a.auto && a.grant.uid == c.uid && a.scope.id == c.cgroup && !a.scope.isolated
        })?;
        Some(if a.pause(p).is_ok() {
            "app.paused"
        } else {
            "coverage.isolation"
        })
    }
    pub(super) fn decide(
        &mut self,
        action: &str,
        token: &str,
        p: &mut Plane,
        fw: Option<&Firewall>,
        ledger: &mut Ledger,
    ) -> Result<String> {
        let a = self
            .list
            .iter_mut()
            .find(|a| a.token == token)
            .ok_or("unknown or stale app")?;
        if !a.scope.same_path(&a.grant.name)? {
            return Err("scope changed".into());
        }
        let uid = a.grant.uid;
        let id = a.scope.id;
        if !matches!(action, "pause" | "resume" | "once" | "always" | "block") {
            return Err("invalid decision".into());
        }
        ledger.add("app.request", json!({"uid":uid,"group":id,"choice":action}))?;
        match action {
            "pause" if !a.scope.isolated => a.pause(p)?,
            "resume" if a.scope.isolated => {
                a.scope.freeze(false)?;
                p.quarantine(id, false)?;
                a.scope.isolated = false;
            }
            "block" | "always" | "once" => {
                if action != "block" && (a.scope.isolated || !strict(fw)) {
                    return Err("requires an active scope and confirmed Strict mode".into());
                }
                if action != "block" && governed(&a.grant, fw.and_then(Firewall::current)) {
                    return Err("a firewall rule already controls this destination".into());
                }
                a.window(p, 0, false)?;
                a.retry = None;
                a.permanent = false;
                self.save()?;
                let a = self
                    .list
                    .iter_mut()
                    .find(|a| a.scope.id == id)
                    .ok_or("scope changed")?;
                match action {
                    "once" => {
                        a.retry = Some(Retry::Publishing);
                    }
                    "always" => {
                        a.permanent = true;
                    }
                    _ => (),
                }
            }
            _ => return Err("app state changed".into()),
        }
        if let Err(e) = self.refresh(Some(p), fw, true).and_then(|()| {
            if self.unavailable && matches!(action, "once" | "always") {
                return Err("application filtering unavailable".into());
            }
            self.save()
        }) {
            if let Some(a) = self.list.iter_mut().find(|a| a.scope.id == id) {
                a.retry = None;
                a.permanent = false;
                a.window(p, 0, false)?;
            }
            return Err(e);
        }
        ledger.add("app.changed", json!({"uid":uid,"group":id,"choice":action}))?;
        Ok("updated".into())
    }
    pub(super) fn refresh(
        &mut self,
        p: Option<&mut Plane>,
        fw: Option<&Firewall>,
        force: bool,
    ) -> Result<()> {
        if self.list.is_empty() || (!force && self.next.is_some_and(|t| Instant::now() < t)) {
            return Ok(());
        }
        self.next = Some(Instant::now() + Duration::from_secs(1));
        let Some(p) = p else { return Ok(()) };
        let active = strict(fw);
        if !active {
            self.unavailable = false;
        }
        let mut changed = force
            || self
                .last
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(240));
        let mut grants = Vec::new();
        for a in &mut self.list {
            if !a.selected()
                || !active
                || governed(&a.grant, fw.and_then(Firewall::current))
                || a.scope.isolated
                || !a.scope.same_path(&a.grant.name).unwrap_or(false)
            {
                if a.published || a.retry.is_some() {
                    a.window(p, 0, false)?;
                    changed = true;
                }
                a.retry = None;
                if !active {
                    a.published = false;
                }
                continue;
            }
            let mut grant = a.grant.clone();
            match a.retry {
                Some(Retry::Waiting(start)) => {
                    if start.elapsed() >= Duration::from_secs(60) || !a.waiting(p)? {
                        a.retry = None;
                        a.window(p, 0, false)?;
                        changed = true;
                        continue;
                    }
                    grant.seconds = 60u32
                        .saturating_sub(start.elapsed().as_secs() as u32)
                        .max(1);
                }
                Some(Retry::Publishing) => {
                    changed = true;
                    grant.seconds = 60;
                }
                None => {
                    if !a.waiting(p)? {
                        changed = true;
                    }
                }
            }
            grants.push(grant);
        }
        if active && changed {
            // Publish the packet path first. No process can use or consume
            // its single retry before nftables is ready to carry that flow.
            if fw.ok_or("no firewall")?.app_grants(&grants).is_err() {
                // Some kernels lack nft_socket. Refuse every optional exception
                // at the LSM and keep the rest of protection running. Failure
                // to revoke a kernel grant remains fatal.
                for a in &mut self.list {
                    a.window(p, 0, false)?;
                    a.published = false;
                    a.retry = None;
                }
                self.unavailable = true;
                self.next = Some(Instant::now() + Duration::from_secs(60));
                self.last = None;
                return Ok(());
            }
            self.unavailable = false;
            for a in &mut self.list {
                a.published = grants.iter().any(|g| g.name == a.grant.name);
                if !a.published {
                    continue;
                }
                if a.permanent {
                    a.window(p, 600, false)?;
                } else if matches!(a.retry, Some(Retry::Publishing)) {
                    a.window(p, 60, true)?;
                    a.retry = Some(Retry::Waiting(Instant::now()));
                }
            }
        }
        if changed {
            self.last = Some(Instant::now())
        }
        Ok(())
    }
}
fn strict(fw: Option<&Firewall>) -> bool {
    fw.is_some_and(|f| !f.pending() && f.current().is_some_and(|p| p.profile() == Profile::Strict))
}
#[test]
fn reject_shared_or_ambiguous_app_config() {
    for line in [
        "session-1.scope 1000 203.0.113.4 443 freeze",
        "editor 1000 ::ffff:192.0.2.1 22 review",
        "editor 1001 10.0.0.1 80 freeze",
        "editor 1000 :: 22 review",
        "editor 1000 203.0.113.4 0 review",
        "editor 1000 203.0.113.4 443 unknown",
    ] {
        assert!(parse(line, &[1000]).is_err())
    }
    assert!(parse("editor 1000 2001:db8::4 443 review", &[1000]).is_ok())
}

#[test]
fn app_permissions_never_supersede_manual_rules_or_threats() -> Result<()> {
    let (g, _) = parse("editor 1000 198.51.100.2 4443 review", &[1000])?;
    let strict = Policy::parse("profile='strict'")?;
    assert!(!governed(&g, Some(&strict)));
    let blocked = Policy::parse("profile='strict'\nc2=['198.51.100.2']")?;
    assert!(governed(&g, Some(&blocked)));
    for action in ["allow", "deny"] {
        let policy = Policy::parse(&format!("profile='strict'\n[[rules]]\ndirection='out'\naction='{action}'\nprotocol='tcp'\nport=4443"))?;
        assert!(governed(&g, Some(&policy)));
    }
    Ok(())
}

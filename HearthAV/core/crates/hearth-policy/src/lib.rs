#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
//! A single typed policy for the desktop, simulator, BPF map projection and nft compiler.
//! No value originating in TOML is ever used as a command, table name or path.
mod feed;
pub use feed::*;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Balanced,
    Public,
    Server,
    Lockdown,
    Strict,
    Shadow,
}
impl Profile {
    pub fn restricts_output(self) -> bool {
        matches!(self, Self::Lockdown | Self::Strict | Self::Shadow)
    }
    pub fn log_only(self) -> bool {
        self == Self::Shadow
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub cidr: Option<Cidr>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy)]
pub struct Flow {
    pub direction: Direction,
    pub protocol: Protocol,
    pub peer: IpAddr,
    /// Destination port for this direction.
    pub port: u16,
}

// Canonicalize at construction so a failed serialization rejects the
// candidate before any state file, ledger entry or kernel update is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Policy(
    Document,
    #[serde(skip)] String,
    #[serde(skip)] Vec<Cidr>,
    #[serde(skip)] Vec<Cidr>,
);

impl Default for Policy {
    fn default() -> Self {
        Self(
            Document::default(),
            "profile = \"balanced\"\n".into(),
            Vec::new(),
            Vec::new(),
        )
    }
}

/// An administrator-declared management or VPN endpoint. This supplies
/// preflight inputs, never an implicit service allow rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointKind {
    Ssh,
    Wireguard,
    OpenvpnUdp,
    OpenvpnTcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub kind: EndpointKind,
    pub direction: Direction,
    pub peer: IpAddr,
    pub port: u16,
    /// Destination port in the reverse direction, when static.
    pub reply_port: Option<u16>,
}
impl Endpoint {
    pub fn flow(self) -> Flow {
        Flow {
            direction: self.direction,
            protocol: match self.kind {
                EndpointKind::Ssh | EndpointKind::OpenvpnTcp => Protocol::Tcp,
                EndpointKind::Wireguard | EndpointKind::OpenvpnUdp => Protocol::Udp,
            },
            peer: self.peer,
            port: self.port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    expires: u64,
    ranges: Vec<Cidr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    profile: Profile,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    protected: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inbound: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    c2: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<Endpoint>,
    inbound_feed: Option<Snapshot>,
    c2_feed: Option<Snapshot>,
}

impl Policy {
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > 32 * 1024 * 1024 || source.as_bytes().contains(&0) {
            return Err("Oversized or binary policy".into());
        }
        // Suppress raw input and parser diagnostics in potentially public logs.
        let mut doc: Document =
            toml::from_str(source).map_err(|_| "Invalid TOML or unknown policy field")?;
        if doc.protected.len() > 2048 || doc.endpoints.len() > 128 {
            return Err("Too many policy entries".into());
        }
        for endpoint in &doc.endpoints {
            if endpoint.port == 0
                || endpoint.reply_port == Some(0)
                || endpoint.peer.is_unspecified()
                || endpoint.peer.is_multicast()
                || endpoint.peer.to_canonical() != endpoint.peer
                || endpoint.peer == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            {
                return Err("An endpoint requires a unicast peer and nonzero ports".into());
            }
        }
        for snapshot in [doc.inbound_feed.as_mut(), doc.c2_feed.as_mut()]
            .into_iter()
            .flatten()
        {
            if snapshot.expires == 0 {
                return Err("Missing feed expiry".into());
            }
            snapshot.ranges = filtered(&snapshot.ranges, &[])?;
            validate_change(&[], &snapshot.ranges)?;
        }
        Self::validate_rules(&doc.rules)?;
        if doc.protected.iter().any(|c| c.prefix() == 0) {
            return Err("The entire internet cannot be protected".into());
        }
        doc.protected.sort_unstable();
        doc.protected.dedup();
        doc.inbound = filtered(&doc.inbound, &doc.protected)?;
        doc.c2 = filtered(&doc.c2, &doc.protected)?;
        Self::canonical(doc)
    }
    fn canonical(doc: Document) -> Result<Self, String> {
        // Manual indicators retain independent provenance. Expiring a signed
        // range can never remove or widen an administrator's manual deny.
        let merge = |manual: &[Cidr], snapshot: &Option<Snapshot>| -> Result<Vec<Cidr>, String> {
            let Some(feed) = snapshot else {
                return Ok(manual.to_vec());
            };
            let mut ranges = manual.to_vec();
            ranges.extend_from_slice(&feed.ranges);
            filtered(&ranges, &doc.protected)
        };
        let inbound = merge(&doc.inbound, &doc.inbound_feed)?;
        let outbound = merge(&doc.c2, &doc.c2_feed)?;
        let text = toml::to_string(&doc).map_err(|_| "Unable to serialize policy")?;
        if text.len() > 32 * 1024 * 1024 {
            return Err("Canonical policy exceeds checkpoint limit".into());
        }
        Ok(Self(doc, text, inbound, outbound))
    }
    pub fn render(&self) -> String {
        self.1.clone()
    }
    pub fn summary(&self) -> String {
        format!(
            "{:?}, {} user rules, {} inbound and {} high-confidence network ranges",
            self.profile(),
            self.rules().len(),
            self.inbound().len(),
            self.outbound().len()
        )
    }
    pub fn profile(&self) -> Profile {
        self.0.profile
    }
    pub fn protected(&self) -> &[Cidr] {
        &self.0.protected
    }
    pub fn rules(&self) -> &[Rule] {
        &self.0.rules
    }
    pub fn inbound(&self) -> &[Cidr] {
        &self.2
    }
    pub fn outbound(&self) -> &[Cidr] {
        &self.3
    }
    /// Evaluate a tier without its optional signed snapshot. A covering
    /// feed entry can otherwise hide many manual hosts until expiry.
    pub fn manual_indicators(&self, c2: bool) -> &[Cidr] {
        if c2 {
            &self.0.c2
        } else {
            &self.0.inbound
        }
    }

    /// Return only administrator-editable fields. Signed snapshots are
    /// managed separately from the policy editor and its size limit.
    pub fn settings(&self) -> Result<Self, String> {
        let mut manual = self.0.clone();
        manual.inbound_feed = None;
        manual.c2_feed = None;
        Self::canonical(manual)
    }
    pub fn with_settings(&self, settings: &Self) -> Result<Self, String> {
        if settings.0.inbound_feed.is_some() || settings.0.c2_feed.is_some() {
            return Err("Signed feed snapshots cannot be submitted as manual settings".into());
        }
        let mut next = settings.0.clone();
        next.inbound_feed = self.0.inbound_feed.clone();
        next.c2_feed = self.0.c2_feed.clone();
        Self::canonical(next)
    }
    fn validate_rules(rules: &[Rule]) -> Result<(), String> {
        if rules.len() > 512 {
            return Err("Too many service rules".into());
        }
        for rule in rules {
            if rule.port == Some(0) || rule.cidr.is_none() && rule.port.is_none() {
                return Err("Provide a network or a nonzero port for each rule".into());
            }
            if let Some(cidr) = rule.cidr {
                if cidr.prefix() == 0 {
                    return Err(
                        "Prefix-0 networks (0.0.0.0/0, ::/0) are not allowed in rules; omit cidr instead"
                            .into(),
                    );
                }
                if rule.action == Action::Allow {
                    let min_prefix = if cidr.addr().is_ipv4() { 8 } else { 16 };
                    if cidr.prefix() < min_prefix {
                        return Err(
                            "Allow rule network is too broad; minimum prefix is /8 (IPv4) or /16 (IPv6)"
                                .into(),
                        );
                    }
                }
            }
        }
        Ok(())
    }
    /// Build an editor document. Merge via with_settings on the receiver to
    /// retain the receiver's current signed snapshots.
    pub fn with_rules(&self, rules: Vec<Rule>) -> Result<Self, String> {
        Self::validate_rules(&rules)?;
        let mut manual = self.settings()?.0;
        manual.rules = rules;
        Self::canonical(manual)
    }
    pub fn with_profile(&self, profile: Profile) -> Result<Self, String> {
        let mut next = self.0.clone();
        next.profile = profile;
        Self::canonical(next)
    }
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.0.endpoints
    }

    fn snapshot(&self, c2: bool) -> Option<&Snapshot> {
        if c2 {
            self.0.c2_feed.as_ref()
        } else {
            self.0.inbound_feed.as_ref()
        }
    }
    /// Previous sanitized snapshot for this tier before local network carving.
    pub fn feed(&self, c2: bool) -> &[Cidr] {
        self.snapshot(c2)
            .map_or(&[], |entry| entry.ranges.as_slice())
    }
    pub fn feed_expiry(&self, c2: bool) -> Option<u64> {
        self.snapshot(c2).map(|entry| entry.expires)
    }
    fn replace_snapshot(&self, c2: bool, snapshot: Option<Snapshot>) -> Result<Self, String> {
        let mut next = self.0.clone();
        if c2 {
            next.c2_feed = snapshot;
        } else {
            next.inbound_feed = snapshot;
        }
        Self::canonical(next)
    }
    /// A caller verifies the signature and freshness before publishing a tier.
    pub fn with_feed(&self, c2: bool, ranges: &[Cidr], expires: u64) -> Result<Self, String> {
        if expires == 0 || self.feed_expiry(c2).is_some_and(|old| expires < old) {
            return Err("Missing or regressing feed expiry".into());
        }
        let ranges = filtered(ranges, &[])?;
        if self.feed_expiry(c2) == Some(expires) && ranges != self.feed(c2) {
            return Err("Conflicting feed snapshots share the same expiry".into());
        }
        validate_change(self.feed(c2), &ranges)?;
        if filtered(&ranges, self.protected())?.is_empty() {
            return Err("No usable indicators after exclusions".into());
        }
        self.replace_snapshot(c2, Some(Snapshot { expires, ranges }))
    }
    pub fn without_feed(&self, c2: bool) -> Result<Self, String> {
        self.replace_snapshot(c2, None)
    }

    /// Replace the manual indicator lists, leaving expiring snapshots intact.
    pub fn with_feeds(&self, inbound: &[Cidr], c2: &[Cidr]) -> Result<Self, String> {
        let mut next = self.0.clone();
        next.inbound = filtered(inbound, self.protected())?;
        next.c2 = filtered(c2, self.protected())?;
        if !inbound.is_empty() || !self.0.inbound.is_empty() {
            validate_change(&self.0.inbound, &next.inbound)?;
        }
        if !c2.is_empty() || !self.0.c2.is_empty() {
            validate_change(&self.0.c2, &next.c2)?;
        }
        Self::canonical(next)
    }

    /// IP-only maps cannot express per-service (port) or single-protocol exceptions
    /// for a specific CIDR. Carve a CIDR out of the protocol-agnostic eBPF C2
    /// blocklist ONLY when explicit portless (`port.is_none()`) CIDR-scoped outbound
    /// allowances cover BOTH TCP and UDP without being shadowed by any earlier
    /// outbound deny on either protocol.
    pub fn bpf_outbound(&self) -> Result<Vec<Cidr>, String> {
        if self.profile().log_only() {
            return Ok(Vec::new());
        }
        let mut tcp_denies = Vec::new();
        let mut udp_denies = Vec::new();
        let mut deny_all_tcp = false;
        let mut deny_all_udp = false;
        let mut tcp_allows = Vec::new();
        let mut udp_allows = Vec::new();
        for rule in self.rules() {
            if rule.direction != Direction::Out {
                continue;
            }
            match (rule.action, rule.protocol) {
                (Action::Deny, Protocol::Tcp) => match rule.cidr {
                    Some(c) => tcp_denies.push(c),
                    None => deny_all_tcp = true,
                },
                (Action::Deny, Protocol::Udp) => match rule.cidr {
                    Some(c) => udp_denies.push(c),
                    None => deny_all_udp = true,
                },
                (Action::Allow, Protocol::Tcp) if rule.port.is_none() && !deny_all_tcp => {
                    if let Some(cidr) = rule.cidr {
                        tcp_allows.extend(carve(&[cidr], &tcp_denies)?);
                    }
                }
                (Action::Allow, Protocol::Udp) if rule.port.is_none() && !deny_all_udp => {
                    if let Some(cidr) = rule.cidr {
                        udp_allows.extend(carve(&[cidr], &udp_denies)?);
                    }
                }
                _ => {}
            }
        }
        let mut exclusions = Vec::new();
        for &t in &tcp_allows {
            for &u in &udp_allows {
                if let Some(both) = cidr_overlap(t, u) {
                    exclusions.push(both);
                }
            }
        }
        carve(self.outbound(), &exclusions)
    }

    pub fn protecting(&self, extra: &[Cidr]) -> Result<Self, String> {
        let mut next = self.0.clone();
        next.protected.extend_from_slice(extra);
        next.protected.sort_unstable();
        next.protected.dedup();
        if next.protected.len() > 2048 {
            return Err("Too many protected peers".into());
        }
        next.c2 = filtered(&self.0.c2, &next.protected)?;
        next.inbound = filtered(&self.0.inbound, &next.protected)?;
        Self::canonical(next)
    }

    /// First matching service rule, before the profile's default action.
    pub fn explicit(&self, flow: Flow) -> Option<Action> {
        self.rules()
            .iter()
            .find(|r| {
                r.direction == flow.direction
                    && r.protocol == flow.protocol
                    && r.port.is_none_or(|p| p == flow.port)
                    && r.cidr.is_none_or(|c| c.contains(flow.peer))
            })
            .map(|rule| rule.action)
    }

    /// Simulate a new connection (including a reconnection after a dropped session).
    /// Quarantine and the default-deny agent gate are always outside shadow mode.
    pub fn decide(&self, flow: Flow, quarantined: bool, agent: bool) -> Action {
        use Action::*;
        if quarantined || agent {
            return Deny;
        }
        if flow.peer.is_loopback() || self.profile().log_only() {
            return Allow;
        }
        let feed_hit = if flow.direction == Direction::Out {
            hit(self.outbound(), flow.peer)
        } else {
            hit(self.outbound(), flow.peer) || hit(self.inbound(), flow.peer)
        };
        // Strict first-match precedence with threat-feed enforcement:
        // - An earlier Deny always takes precedence over any later Allow (even CIDR-scoped).
        // - Only explicit CIDR-scoped Allow rules (prefix > 0) may override threat feeds.
        // - CIDR-less Allow rules evaluate AFTER threat feeds (@c2_*/@inbound*).
        let mut deferred_allow = false;
        for rule in self.rules() {
            if rule.direction != flow.direction
                || rule.protocol != flow.protocol
                || rule.port.is_some_and(|p| p != flow.port)
                || rule.cidr.is_some_and(|c| !c.contains(flow.peer))
            {
                continue;
            }
            match (rule.action, rule.cidr.is_some()) {
                (Deny, _) => {
                    return if deferred_allow && !feed_hit {
                        Allow
                    } else {
                        Deny
                    };
                }
                (Allow, true) => return Allow,
                (Allow, false) => {
                    if !feed_hit {
                        return Allow;
                    }
                    deferred_allow = true;
                }
            }
        }
        if feed_hit {
            return Deny;
        }
        if deferred_allow {
            return Allow;
        }
        if flow.direction == Direction::In || self.profile().restricts_output() {
            Deny
        } else {
            Allow
        }
    }
    pub fn preflight(&self, active: &[Flow]) -> Result<(), String> {
        if active
            .iter()
            .any(|f| self.decide(*f, false, false) == Action::Deny)
        {
            return Err(
                "Policy would interrupt a protected connection. Allow it before applying.".into(),
            );
        }
        Ok(())
    }
}
fn cidr_overlap(a: Cidr, b: Cidr) -> Option<Cidr> {
    if a.addr().is_ipv4() != b.addr().is_ipv4() {
        return None;
    }
    if a.prefix() <= b.prefix() && a.contains(b.addr()) {
        Some(b)
    } else if b.prefix() <= a.prefix() && b.contains(a.addr()) {
        Some(a)
    } else {
        None
    }
}

fn hit(prefixes: &[Cidr], ip: IpAddr) -> bool {
    let pos = prefixes.partition_point(|c| c.addr() <= ip);
    prefixes
        .get(..pos)
        .and_then(|prior| prior.last())
        .is_some_and(|p| p.contains(ip))
}

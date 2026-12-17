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
pub struct Policy(Document, #[serde(skip)] String);

impl Default for Policy {
    fn default() -> Self {
        Self(Document::default(), "profile = \"balanced\"\n".into())
    }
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
}

impl Policy {
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > 32 * 1024 * 1024 || source.as_bytes().contains(&0) {
            return Err("Oversized or binary policy".into());
        }
        // Suppress raw input and parser diagnostics in potentially public logs.
        let mut doc: Document =
            toml::from_str(source).map_err(|_| "Invalid TOML or unknown policy field")?;
        if doc.rules.len() > 512 || doc.protected.len() > 2048 {
            return Err("Too many policy entries".into());
        }
        for rule in &doc.rules {
            if rule.port == Some(0) || rule.cidr.is_none() && rule.port.is_none() {
                return Err("Provide a network or a nonzero port for each rule".into());
            }
        }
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
        let text = toml::to_string(&doc).map_err(|_| "Unable to serialize policy")?;
        Ok(Self(doc, text))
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
        &self.0.inbound
    }
    pub fn outbound(&self) -> &[Cidr] {
        &self.0.c2
    }

    pub fn with_feeds(&self, inbound: &[Cidr], c2: &[Cidr]) -> Result<Self, String> {
        let mut next = self.0.clone();
        next.inbound = filtered(inbound, self.protected())?;
        next.c2 = filtered(c2, self.protected())?;
        if !inbound.is_empty() || !self.inbound().is_empty() {
            validate_change(self.inbound(), &next.inbound)?;
        }
        if !c2.is_empty() || !self.outbound().is_empty() {
            validate_change(self.outbound(), &next.c2)?;
        }
        Self::canonical(next)
    }

    /// IP-only maps cannot express service exceptions. Defer affected ranges to nftables.
    pub fn bpf_outbound(&self) -> Result<Vec<Cidr>, String> {
        if self.profile().log_only() {
            return Ok(Vec::new());
        }
        let mut exclusions = Vec::new();
        for rule in self.rules() {
            if rule.direction == Direction::Out && rule.action == Action::Allow {
                if let Some(cidr) = rule.cidr {
                    exclusions.push(cidr);
                } else {
                    return Ok(Vec::new());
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
        next.c2 = filtered(self.outbound(), &next.protected)?;
        next.inbound = filtered(self.inbound(), &next.protected)?;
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
        if let Some(action) = self.explicit(flow) {
            return action;
        }
        if hit(self.outbound(), flow.peer)
            || (flow.direction == Direction::In && hit(self.inbound(), flow.peer))
        {
            return Deny;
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
fn hit(prefixes: &[Cidr], ip: IpAddr) -> bool {
    let pos = prefixes.partition_point(|c| c.addr() <= ip);
    prefixes
        .get(..pos)
        .and_then(|prior| prior.last())
        .is_some_and(|p| p.contains(ip))
}

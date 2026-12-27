use hearth_policy::{Action, Cidr, Direction, EndpointKind, Policy, Profile, Protocol};
use std::net::IpAddr;

pub(crate) const MARKER: &str = "HearthAV unified firewall v1";

fn set(out: &mut String, name: &str, v6: bool, values: &[Cidr]) {
    let family = if v6 { "ipv6_addr" } else { "ipv4_addr" };
    let mut entries = values
        .iter()
        .filter(|x| x.addr().is_ipv6() == v6)
        .peekable();
    // Host lists require one exact key per address. Encoding them as
    // intervals creates two endpoints per key and excessive batch memory.
    let hosts = (name.starts_with("inbound") || name.starts_with("c2_"))
        && entries
            .clone()
            .all(|c| c.prefix() == if v6 { 128 } else { 32 });
    let flags = if hosts {
        ""
    } else {
        "flags interval; auto-merge; "
    };
    out.push_str(&format!(
        "  set {name} {{ type {family}; {flags}size 250000;"
    ));
    if entries.peek().is_some() {
        out.push_str(" elements = { ");
        while let Some(cidr) = entries.next() {
            if hosts {
                out.push_str(&cidr.addr().to_string());
            } else {
                out.push_str(&cidr.to_string());
            }
            if entries.peek().is_some() {
                out.push_str(", ");
            }
        }
        out.push_str(" };");
    }
    out.push_str(" }\n");
}

// Count drops without logging addresses, packet headers or content in shadow mode.
fn deny(policy: &Policy) -> &'static str {
    if policy.profile().log_only() {
        "counter return"
    } else {
        "counter drop"
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RulePhase {
    All,
    PreFeed,
    PostFeed,
}

fn shadowed_by_earlier_cidrless_allow(rules: &[hearth_policy::Rule], idx: usize) -> bool {
    let Some(rule) = rules.get(idx) else {
        return false;
    };
    rules.get(..idx).is_some_and(|prior| {
        prior.iter().any(|earlier| {
            earlier.direction == rule.direction
                && earlier.action == Action::Allow
                && earlier.cidr.is_none()
                && earlier.protocol == rule.protocol
                && earlier.port.is_none_or(|p| Some(p) == rule.port)
        })
    })
}

fn allow_cidr_eligible(cidr: Cidr) -> bool {
    cidr.prefix() >= if cidr.addr().is_ipv4() { 8 } else { 16 }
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

struct RuleEmitter<'a> {
    out: &'a mut String,
    policy: &'a Policy,
    direction: Direction,
    early: bool,
    reply: bool,
}

impl RuleEmitter<'_> {
    fn emit(
        &mut self,
        action: Action,
        protocol: Protocol,
        cidr: Option<Cidr>,
        port: Option<u16>,
        feed_set: Option<&str>,
    ) {
        self.out.push_str("    ");
        if self.reply {
            self.out
                .push_str("ct direction reply ct state established ");
        }
        if let Some(c) = cidr {
            let ip = if c.addr().is_ipv4() { "ip" } else { "ip6" };
            let side = if self.direction == Direction::In {
                "saddr"
            } else {
                "daddr"
            };
            if let Some(set_name) = feed_set {
                self.out.push_str(&format!("{ip} {side} @{set_name} "));
            }
            self.out.push_str(&format!("{ip} {side} {c} "));
        }
        let proto = match protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        if let Some(p) = port {
            let side = if self.reply { "sport" } else { "dport" };
            self.out.push_str(&format!("{proto} {side} {p} "));
        } else {
            self.out.push_str(&format!(
                "meta l4proto {} ",
                if protocol == Protocol::Tcp { 6 } else { 17 }
            ));
        }
        let verdict = match (action, self.early) {
            (Action::Deny, _) => deny(self.policy),
            (Action::Allow, true) => "return",
            (Action::Allow, false) => "counter accept",
        };
        self.out.push_str(verdict);
        self.out.push('\n');
    }
}

// A permitted service needs the same exemption on its conntrack reply path.
// A source-port match by itself must never become an inbound grant.
// Mirrors Policy::decide() strictly:
// - PreFeed emits CIDR-scoped Allow rules (with any sub-prefixes covered by
//   earlier Deny rules carved out) and unshadowed Deny rules in exact original
//   rule order ahead of @c2_*/@inbound* sets so an earlier Deny ALWAYS takes
//   precedence over a later CIDR-scoped Allow (including when an even-earlier
//   CIDR-less Allow shadowed the Deny for non-feed traffic).
// - PostFeed emits CIDR-less Allow rules AFTER @c2_*/@inbound* sets.
fn user_rules_phase(
    out: &mut String,
    policy: &Policy,
    direction: Direction,
    early: bool,
    reply: bool,
    phase: RulePhase,
) {
    let rules = policy.rules();
    let mut emitter = RuleEmitter {
        out,
        policy,
        direction,
        early,
        reply,
    };
    for (idx, r) in rules.iter().enumerate() {
        if (r.direction != direction) != reply {
            continue;
        }
        match phase {
            RulePhase::All => {
                emitter.emit(r.action, r.protocol, r.cidr, r.port, None);
            }
            RulePhase::PostFeed => {
                if r.action == Action::Allow && r.cidr.is_none() {
                    emitter.emit(r.action, r.protocol, None, r.port, None);
                }
            }
            RulePhase::PreFeed => match r.action {
                Action::Deny => {
                    if !shadowed_by_earlier_cidrless_allow(rules, idx) {
                        emitter.emit(r.action, r.protocol, r.cidr, r.port, None);
                    }
                }
                Action::Allow => {
                    let Some(allow_cidr) = r.cidr.filter(|&c| allow_cidr_eligible(c)) else {
                        continue;
                    };
                    let mut wildcard_denied = false;
                    let mut covering_denies = Vec::new();
                    let mut port_guards: Vec<(Option<Cidr>, u16)> = Vec::new();
                    if let Some(prior) = rules.get(..idx) {
                        for (e_idx, earlier) in prior.iter().enumerate() {
                            if earlier.direction != r.direction
                                || earlier.protocol != r.protocol
                                || earlier.action != Action::Deny
                            {
                                continue;
                            }
                            // Unshadowed earlier Deny rules are already emitted ahead of `r`
                            // in PreFeed and take precedence directly in nftables. Only
                            // shadowed earlier Deny rules (omitted from PreFeed so non-feed
                            // traffic still reaches an earlier CIDR-less Allow) must carve
                            // or guard this later CIDR-scoped Allow.
                            if !shadowed_by_earlier_cidrless_allow(rules, e_idx) {
                                continue;
                            }
                            if earlier.port.is_none() || earlier.port == r.port {
                                match earlier.cidr {
                                    None => {
                                        wildcard_denied = true;
                                        break;
                                    }
                                    Some(d_cidr) => covering_denies.push(d_cidr),
                                }
                            } else if r.port.is_none() {
                                if let Some(d_port) = earlier.port {
                                    port_guards.push((earlier.cidr, d_port));
                                }
                            }
                        }
                    }
                    if wildcard_denied {
                        continue;
                    }
                    let Ok(effective) = hearth_policy::carve(&[allow_cidr], &covering_denies)
                    else {
                        continue;
                    };
                    if effective.is_empty() {
                        continue;
                    }
                    // For any earlier shadowed port-specific Deny preceding a portless
                    // CIDR Allow, emit a feed-scoped Deny guard ahead of the carved Allow
                    // so feed hits on that port still match Policy::decide() == Deny while
                    // non-feed hits still fall through to the earlier CIDR-less Allow.
                    for &(guard_cidr, guard_port) in &port_guards {
                        for &sub in &effective {
                            let Some(ov) = guard_cidr.map_or(Some(sub), |g| cidr_overlap(g, sub))
                            else {
                                continue;
                            };
                            let v6 = ov.addr().is_ipv6();
                            let feed_sets: &[&str] = match (direction, v6) {
                                (Direction::Out, false) => &["c2_4"],
                                (Direction::Out, true) => &["c2_6"],
                                (Direction::In, false) => &["c2_4", "inbound4"],
                                (Direction::In, true) => &["c2_6", "inbound6"],
                            };
                            for &set_name in feed_sets {
                                emitter.emit(
                                    Action::Deny,
                                    r.protocol,
                                    Some(ov),
                                    Some(guard_port),
                                    Some(set_name),
                                );
                            }
                        }
                    }
                    for sub in effective {
                        emitter.emit(r.action, r.protocol, Some(sub), r.port, None);
                    }
                }
            },
        }
    }
}

fn user_rules(out: &mut String, policy: &Policy, direction: Direction, early: bool, reply: bool) {
    user_rules_phase(out, policy, direction, early, reply, RulePhase::All);
}

fn meter_sets(out: &mut String, v6: bool) {
    let (n, addr) = if v6 {
        (6, "ipv6_addr")
    } else {
        (4, "ipv4_addr")
    };
    for (name, interval) in [
        ("seen", "10s"),
        ("burst", "10s"),
        ("ssh", "1m"),
        ("ban", "15m"),
        ("repeat", "2h"),
        ("serial", "24h"),
        ("history", "24h"),
        ("prior", "24h"),
    ] {
        let suffix = if name == "seen" {
            " . inet_service"
        } else {
            ""
        };
        out.push_str(&format!("  set {name}{n} {{ type {addr}{suffix}; flags dynamic,timeout; timeout {interval}; size 65536; }}\n"));
    }
}

fn escalation(out: &mut String, v6: bool) {
    let (n, ip) = if v6 { (6, "ip6") } else { (4, "ip") };
    out.push_str(&format!("  chain escalate{n} {{
    {ip} saddr @prior{n} add @serial{n} {{ {ip} saddr }} counter drop
    {ip} saddr @history{n} add @prior{n} {{ {ip} saddr }} add @repeat{n} {{ {ip} saddr }} counter drop
    add @history{n} {{ {ip} saddr }} add @ban{n} {{ {ip} saddr }} counter drop
  }}\n"));
}

fn rate_rules(out: &mut String, v6: bool, policy: &Policy) {
    let (n, ip) = if v6 { (6, "ip6") } else { (4, "ip") };
    let ssh = match policy.profile() {
        Profile::Public => 6,
        Profile::Server => 24,
        _ => 12,
    };
    out.push_str(&format!(
        "    {ip} saddr @ban{n} drop
    {ip} saddr @repeat{n} drop
    {ip} saddr @serial{n} drop
"
    ));
    let mut ports = std::collections::BTreeSet::from([22u16]);
    for endpoint in policy.endpoints() {
        if endpoint.kind == EndpointKind::Ssh && endpoint.direction == Direction::In {
            ports.insert(endpoint.port);
        }
    }
    for port in ports {
        out.push_str(&format!("    ct state new tcp dport {port} update @ssh{n} {{ {ip} saddr limit rate over {ssh}/minute burst 12 packets }} jump escalate{n}\n"));
    }
}

/// Generate the only text accepted by the nftnl/mnl backend. Identifiers are
/// constants. Values are typed IP addresses, numeric ports and closed enums.
pub fn preview(policy: &Policy) -> String {
    render(policy, &[])
}

pub(super) fn render(policy: &Policy, rate_exempt: &[IpAddr]) -> String {
    // CREATE enforces exclusivity. libnftables 1.0 expands nested chain and
    // set definitions on ADD, so keep both commands in the same transaction.
    let mut out =
        format!("create table inet avfw {{ comment \"{MARKER}\"; }}\nadd table inet avfw {{\n");
    body(&mut out, policy, rate_exempt, false);
    out
}

// Preserve timed kernel objects without dumping peer addresses into user
// space, resetting timeouts or losing packets in a dump/recreate race. Old
// chains are released before their static sets, all in one transaction.
pub(super) fn refresh(
    policy: &Policy,
    rate_exempt: &[IpAddr],
    old: &Layout,
    app_sets: u32,
) -> String {
    let mut out = format!("delete chain inet avfw {}\n", old.marker);
    for action in ["flush", "delete"] {
        for chain in old.chains() {
            out.push_str(&format!("{action} chain inet avfw {chain}\n"));
        }
    }
    super::apps::remove_sets(&mut out, app_sets);
    for n in [4, 6] {
        for set in ["protected", "inbound", "c2_", "rate_exempt"] {
            out.push_str(&format!("delete set inet avfw {set}{n}\n"));
        }
        // Dynamic expressions retain the token rate used at creation.
        // Changing SSH profiles must switch to the new rate immediately.
        if old.marker != Layout::marker(policy.profile()) {
            out.push_str(&format!("flush set inet avfw ssh{n}\n"));
        }
    }
    out.push_str("add table inet avfw {\n");
    body(&mut out, policy, rate_exempt, true);
    out
}

pub(super) struct Layout {
    marker: &'static str,
    strict: bool,
}
impl Layout {
    pub(super) fn matches(&self, profile: Profile) -> bool {
        self.marker == Self::marker(profile) && self.strict == (profile == Profile::Strict)
    }
    const PUBLIC: &'static str = "hearth_public_v2";
    const SERVER: &'static str = "hearth_server_v2";
    const STANDARD: &'static str = "hearth_standard_v2";
    const SHADOW: &'static str = "hearth_shadow_v2";
    fn marker(profile: Profile) -> &'static str {
        match profile {
            Profile::Public => Self::PUBLIC,
            Profile::Server => Self::SERVER,
            Profile::Shadow => Self::SHADOW,
            _ => Self::STANDARD,
        }
    }
    fn chains(&self) -> Vec<&'static str> {
        let mut chains = vec![
            "early_threat_drop",
            "host_input",
            "host_output",
            "host_forward",
        ];
        if self.marker != Self::SHADOW {
            chains.extend(["rate_guard", "escalate4", "escalate6"]);
        }
        if self.strict {
            chains.push("app_services");
        }
        chains
    }
    // Never interpolate arbitrary kernel object names into a command. An
    // unknown or tampered layout requires rebuilding the entire owned table.
    pub(super) fn recognized(names: &[String]) -> Option<Self> {
        let marker = [Self::PUBLIC, Self::SERVER, Self::STANDARD, Self::SHADOW]
            .into_iter()
            .find(|s| names.iter().any(|n| n == s))?;
        let layout = Self {
            marker,
            strict: names.iter().any(|n| n == "app_services"),
        };
        let chains = layout.chains();
        (names.len() == chains.len() + 1 && chains.iter().all(|s| names.iter().any(|n| n == s)))
            .then_some(layout)
    }
}

fn icmp_rules(out: &mut String, strict: bool) {
    // RFC 4890 essential ICMPv6 errors and Neighbor Discovery, plus essential
    // ICMPv4 errors only. Never allow unrestricted echo tunneling in Strict/Lockdown.
    out.push_str(
        "    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n\
    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n",
    );
    if !strict {
        out.push_str(
            "    icmpv6 type { echo-request, echo-reply } limit rate 10/second accept\n\
    icmp type { echo-request, echo-reply } limit rate 10/second accept\n",
        );
    }
}

fn body(out: &mut String, policy: &Policy, rate_exempt: &[IpAddr], retain: bool) {
    out.push_str(&format!(
        "  chain {} {{}}\n",
        Layout::marker(policy.profile())
    ));
    let shadow = policy.profile().log_only();
    let strict_egress = policy.profile().restricts_output() && !shadow;
    let blocked = deny(policy);
    let input = if shadow { "accept" } else { "drop" };
    let output = if strict_egress { "drop" } else { "accept" };
    let forward = output;
    let exempt: Vec<_> = rate_exempt.iter().copied().map(Cidr::host).collect();
    let mut protect = hearth_policy::reserved();
    protect.extend_from_slice(policy.protected());
    for (n, v6) in [(4, false), (6, true)] {
        set(out, &format!("protected{n}"), v6, &protect);
        set(out, &format!("inbound{n}"), v6, policy.inbound());
        set(out, &format!("c2_{n}"), v6, policy.outbound());
        // Shadow retains timers without consulting or updating them.
        set(out, &format!("rate_exempt{n}"), v6, &exempt);
        if !retain {
            meter_sets(out, v6);
        }
        if !shadow {
            escalation(out, v6);
        }
    }
    if policy.profile() == Profile::Strict {
        out.push_str("  chain app_services {\n  }\n");
    }
    // Enforce prior bans and SSH meters before application/service allowances.
    // Returning from this subchain preserves all subsequent user and feed checks.
    if !shadow {
        out.push_str("  chain rate_guard {\n    ip saddr @rate_exempt4 return\n    ip6 saddr @rate_exempt6 return\n");
        rate_rules(out, false, policy);
        rate_rules(out, true, policy);
        out.push_str("  }\n");
    }
    out.push_str(&format!(
        "  chain early_threat_drop {{
    type filter hook input priority -20; policy accept;
    iifname \"lo\" return
    ct state invalid {blocked}
    tcp flags & (syn | fin) == (syn | fin) {blocked}
    tcp flags & (syn | rst) == (syn | rst) {blocked}\n"
    ));
    if !shadow {
        out.push_str("    jump rate_guard\n");
    }
    // Honor explicit outbound Deny and CIDR-scoped Allow reply rules before @protected
    // exemptions so LAN/VPN outbound deny rules cannot be bypassed on reply packets;
    // CIDR-less outbound allow replies evaluate AFTER @c2_*/@inbound* threat feeds.
    user_rules_phase(out, policy, Direction::In, true, true, RulePhase::PreFeed);
    out.push_str("    ip saddr @protected4 return\n    ip6 saddr @protected6 return\n");
    // Only CIDR-scoped inbound allowances (prefix > 0) and unshadowed denies precede
    // @c2_*/@inbound*; CIDR-less inbound port allows evaluate AFTER threat feeds.
    user_rules_phase(out, policy, Direction::In, true, false, RulePhase::PreFeed);
    for (n, ip) in [(4, "ip"), (6, "ip6")] {
        out.push_str(&format!(
            "    {ip} saddr @c2_{n} {blocked}\n    {ip} saddr @inbound{n} {blocked}\n"
        ));
    }
    user_rules_phase(out, policy, Direction::In, true, true, RulePhase::PostFeed);
    user_rules_phase(out, policy, Direction::In, true, false, RulePhase::PostFeed);
    out.push_str(&format!(
        "  }}
  chain host_input {{
    type filter hook input priority 10; policy {input};
    iifname \"lo\" accept
    ct state invalid {blocked}\n"
    ));
    user_rules(out, policy, Direction::In, false, false);
    out.push_str("    ct state established,related accept\n");
    icmp_rules(out, strict_egress);
    out.push_str(
        "    udp sport 67 udp dport 68 accept
    ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n",
    );
    if !shadow {
        // Count distinct destination ports for otherwise unaccepted new SYNs.
        for (n, ip) in [(4, "ip"), (6, "ip6")] {
            out.push_str(&format!("    ct state new tcp flags & syn == syn {ip} saddr != @rate_exempt{n} {ip} saddr . tcp dport != @seen{n} add @seen{n} {{ {ip} saddr . tcp dport }} update @burst{n} {{ {ip} saddr limit rate over 90/minute burst 15 packets }} jump escalate{n}\n"));
        }
    }
    out.push_str(&format!(
        "    {blocked}
  }}
  chain host_output {{
    type filter hook output priority 10; policy {output};
    oifname \"lo\" accept
    ct state invalid {blocked}\n"
    ));
    // Only CIDR-scoped outbound rules (prefix > 0) and unshadowed Deny rules precede
    // @c2_4/@c2_6 threat feeds, preserving strict first-match order. CIDR-less allow
    // rules (e.g. `allow out tcp 443`) evaluate AFTER @c2_4/@c2_6.
    user_rules_phase(out, policy, Direction::Out, false, false, RulePhase::PreFeed);
    user_rules_phase(out, policy, Direction::Out, false, true, RulePhase::PreFeed);
    out.push_str(&format!(
        "    ip daddr @c2_4 {blocked}
    ip6 daddr @c2_6 {blocked}\n"
    ));
    user_rules_phase(out, policy, Direction::Out, false, false, RulePhase::PostFeed);
    user_rules_phase(out, policy, Direction::Out, false, true, RulePhase::PostFeed);
    out.push_str("    ct state established,related accept\n");
    icmp_rules(out, strict_egress);
    // Renewals can be unicast after conntrack expiry. Restrict them to
    // system-owned client sockets after explicit rules and threat lists.
    out.push_str(
        "    ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
    ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept
    meta nfproto ipv4 meta skuid 0-999 udp sport 68 udp dport 67 accept
    meta nfproto ipv6 meta skuid 0-999 udp sport 546 udp dport 547 accept\n",
    );
    if policy.profile() == Profile::Strict {
        out.push_str("    jump app_services\n");
    }
    if policy.profile().restricts_output() {
        out.push_str(&format!("    {blocked}\n"));
    }
    out.push_str(&format!(
        "  }}
  chain host_forward {{
    type filter hook forward priority 10; policy {forward};
    ip daddr @c2_4 {blocked}
    ip6 daddr @c2_6 {blocked}
    ip saddr @c2_4 {blocked}
    ip6 saddr @c2_6 {blocked}
  }}
}}\n"
    ));
}

pub(super) fn local_recovery() -> String {
    format!(
        "create table inet avfw {{ comment \"{MARKER}\"; }}
add table inet avfw {{
  chain recovery_input {{
    type filter hook input priority 10; policy drop;
    iifname \"lo\" accept
  }}
  chain recovery_output {{
    type filter hook output priority 10; policy drop;
    oifname \"lo\" accept
  }}
  chain recovery_forward {{
    type filter hook forward priority 10; policy drop;
  }}
}}\n"
    )
}

/// Explicit boot recovery only. This intentionally accepts SSH on the standard
/// port, never a range of ports read from a damaged or unconfirmed checkpoint.
pub(super) fn recovery() -> String {
    format!(
        "create table inet avfw {{ comment \"{MARKER}\"; }}
add table inet avfw {{
  chain recovery_input {{
    type filter hook input priority 10; policy drop;
    iifname \"lo\" accept
    ct state invalid drop
    ct state established,related accept
    meta l4proto 58 accept
    ip protocol 1 accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    ct state new tcp dport 22 accept
  }}
  chain recovery_output {{
    type filter hook output priority 10; policy accept;
  }}
}}\n"
    )
}

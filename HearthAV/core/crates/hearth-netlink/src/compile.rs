use hearth_policy::{Action, Cidr, Direction, Policy, Profile, Protocol};
use std::net::IpAddr;

pub(crate) const MARKER: &str = "HearthAV unified firewall v1";

fn set(out: &mut String, name: &str, v6: bool, values: &[Cidr]) {
    let family = if v6 { "ipv6_addr" } else { "ipv4_addr" };
    let mut entries = values
        .iter()
        .filter(|x| x.addr().is_ipv6() == v6)
        .peekable();
    out.push_str(&format!(
        "  set {name} {{ type {family}; flags interval; auto-merge; size 250000;"
    ));
    if entries.peek().is_some() {
        out.push_str(" elements = { ");
        while let Some(cidr) = entries.next() {
            out.push_str(&cidr.to_string());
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
// A permitted service needs the same exemption on its conntrack reply path.
// A source-port match by itself must never become an inbound grant.
fn user_rules(out: &mut String, policy: &Policy, direction: Direction, early: bool, reply: bool) {
    for r in policy
        .rules()
        .iter()
        .filter(|r| (r.direction != direction) == reply)
    {
        out.push_str("    ");
        if reply {
            out.push_str("ct direction reply ct state established ");
        }
        if let Some(cidr) = r.cidr {
            let ip = if cidr.addr().is_ipv4() { "ip" } else { "ip6" };
            let side = if direction == Direction::In {
                "saddr"
            } else {
                "daddr"
            };
            out.push_str(&format!("{ip} {side} {cidr} "));
        }
        let proto = match r.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        if let Some(port) = r.port {
            let side = if reply { "sport" } else { "dport" };
            out.push_str(&format!("{proto} {side} {port} "));
        } else {
            out.push_str(&format!(
                "meta l4proto {} ",
                if r.protocol == Protocol::Tcp { 6 } else { 17 }
            ));
        }
        let verdict = match (r.action, early) {
            (Action::Deny, _) => deny(policy),
            (Action::Allow, true) => "return",
            (Action::Allow, false) => "counter accept",
        };
        out.push_str(verdict);
        out.push('\n');
    }
}

fn meters(out: &mut String, v6: bool) {
    let (n, addr, ip) = if v6 {
        (6, "ipv6_addr", "ip6")
    } else {
        (4, "ipv4_addr", "ip")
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
    out.push_str(&format!("  chain escalate{n} {{
    {ip} saddr @prior{n} add @serial{n} {{ {ip} saddr }} counter drop
    {ip} saddr @history{n} add @prior{n} {{ {ip} saddr }} add @repeat{n} {{ {ip} saddr }} counter drop
    add @history{n} {{ {ip} saddr }} add @ban{n} {{ {ip} saddr }} counter drop
  }}\n"));
}

fn rate_rules(out: &mut String, v6: bool, profile: Profile) {
    let (n, ip) = if v6 { (6, "ip6") } else { (4, "ip") };
    let ssh = match profile {
        Profile::Public => 6,
        Profile::Server => 24,
        _ => 12,
    };
    out.push_str(&format!("    {ip} saddr @ban{n} drop
    {ip} saddr @repeat{n} drop
    {ip} saddr @serial{n} drop
    ct state new tcp dport 22 update @ssh{n} {{ {ip} saddr limit rate over {ssh}/minute burst 12 packets }} jump escalate{n}\n"));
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
    let shadow = policy.profile().log_only();
    let blocked = deny(policy);
    let input = if shadow { "accept" } else { "drop" };
    let output = if policy.profile().restricts_output() && !shadow {
        "drop"
    } else {
        "accept"
    };
    let exempt: Vec<_> = rate_exempt.iter().copied().map(Cidr::host).collect();
    let mut protect = hearth_policy::reserved();
    protect.extend_from_slice(policy.protected());
    for (n, v6) in [(4, false), (6, true)] {
        set(&mut out, &format!("protected{n}"), v6, &protect);
        set(&mut out, &format!("inbound{n}"), v6, policy.inbound());
        set(&mut out, &format!("c2_{n}"), v6, policy.outbound());
        if !shadow {
            // No feed-protected prefix can enter the local exemption set.
            set(&mut out, &format!("rate_exempt{n}"), v6, &exempt);
            meters(&mut out, v6);
        }
    }
    // Enforce prior bans and SSH meters before application/service allowances.
    // Returning from this subchain preserves all subsequent user and feed checks.
    if !shadow {
        out.push_str("  chain rate_guard {\n    ip saddr @rate_exempt4 return\n    ip6 saddr @rate_exempt6 return\n");
        rate_rules(&mut out, false, policy.profile());
        rate_rules(&mut out, true, policy.profile());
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
    out.push_str("    ip saddr @protected4 return\n    ip6 saddr @protected6 return\n");
    user_rules(&mut out, policy, Direction::In, true, false);
    user_rules(&mut out, policy, Direction::In, true, true);
    for (n, ip) in [(4, "ip"), (6, "ip6")] {
        out.push_str(&format!(
            "    {ip} saddr @c2_{n} {blocked}\n    {ip} saddr @inbound{n} {blocked}\n"
        ));
    }
    out.push_str(&format!(
        "  }}
  chain host_input {{
    type filter hook input priority 10; policy {input};
    iifname \"lo\" accept
    ct state invalid {blocked}\n"
    ));
    user_rules(&mut out, policy, Direction::In, false, false);
    out.push_str(
        "    ct state established,related accept
    meta l4proto 58 accept
    ip protocol 1 accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept\n",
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
    user_rules(&mut out, policy, Direction::Out, false, false);
    user_rules(&mut out, policy, Direction::Out, false, true);
    out.push_str(&format!(
        "    ip daddr @c2_4 {blocked}
    ip6 daddr @c2_6 {blocked}
    ct state established,related accept
    meta l4proto 58 accept
    ip protocol 1 accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept\n"
    ));
    if policy.profile().restricts_output() {
        out.push_str(&format!("    {blocked}\n"));
    }
    out.push_str(&format!(
        "  }}
  chain host_forward {{
    type filter hook forward priority 10; policy accept;
    ip daddr @c2_4 {blocked}
    ip6 daddr @c2_6 {blocked}
    ip saddr @c2_4 {blocked}
    ip6 saddr @c2_6 {blocked}
  }}
}}\n"
    ));
    out
}

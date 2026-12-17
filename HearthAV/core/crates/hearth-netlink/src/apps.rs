// SPDX-License-Identifier: GPL-2.0-only
//! Strict-only scoped TCP exceptions. A separate BPF gate consumes a single
//! retry at connect time. nftables also checks socket ownership and cgroup,
//! and expires the packet rule even if the controller stops responding.
use super::{runtime, Firewall};
use hearth_policy::Profile;
use std::{fmt::Write, net::IpAddr};

#[derive(Clone, Debug)]
pub struct AppGrant {
    pub name: String,
    pub uid: u32,
    pub peer: IpAddr,
    pub port: u16,
    pub seconds: u32,
}

fn commands(grants: &[AppGrant]) -> Result<String, String> {
    if grants.len() > 32 {
        return Err("too many application grants".into());
    }
    let mut out = String::from("flush chain inet avfw app_services\n");
    for (i, g) in grants.iter().enumerate() {
        if !(1000..60000).contains(&g.uid)
            || g.name.is_empty()
            || g.name.len() > 32
            || !g
                .name
                .bytes()
                .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'-')
            || g.port == 0
            || g.peer != g.peer.to_canonical()
            || g.peer.is_loopback()
            || g.peer.is_unspecified()
            || g.peer.is_multicast()
            || !(1..=600).contains(&g.seconds)
        {
            return Err("invalid application exception".into());
        }
        let family = if g.peer.is_ipv4() { "ip" } else { "ip6" };
        writeln!(out,"add set inet avfw app_uid{i} {{ type uid; flags timeout; size 1; }}
flush set inet avfw app_uid{i}
add element inet avfw app_uid{i} {{ {} timeout {}s }}
add rule inet avfw app_services meta skuid @app_uid{i} {family} daddr {} tcp dport {} socket cgroupv2 level 3 \"hearth.slice/hearth-agent.slice/hearth-agent-{}.scope\" counter accept", g.uid,g.seconds,g.peer,g.port,g.name).map_err(|_|"cannot render app exception")?;
    }
    Ok(out)
}

impl Firewall {
    pub fn app_grants(&self, grants: &[AppGrant]) -> Result<(), String> {
        if self.pending()
            || self
                .current()
                .is_none_or(|p| p.profile() != Profile::Strict)
            || runtime::existing()?.is_none()
        {
            return Err("a confirmed Strict profile is required".into());
        }
        runtime::transact(&commands(grants)?)
    }
}
#[test]
fn grants_are_scoped_bounded_and_literal() -> Result<(), String> {
    let mut g = AppGrant {
        name: "editor".into(),
        uid: 1000,
        port: 443,
        peer: "2001:db8::1".parse().map_err(|_| "test address")?,
        seconds: 60,
    };
    let cmd = commands(std::slice::from_ref(&g))?;
    assert!(cmd.contains("ip6 daddr 2001:db8::1 tcp dport 443 socket cgroupv2 level 3"));
    assert!(cmd.contains("1000 timeout 60s"));
    for name in ["", "../", "test.scope", "a;delete", "app\\name", "\n"] {
        g.name = name.into();
        assert!(commands(std::slice::from_ref(&g)).is_err());
    }
    Ok(())
}

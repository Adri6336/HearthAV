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

// Only the compiler's fixed 32 names are eligible for cleanup. Never put
// strings obtained from a netlink dump into the transaction.
pub(super) fn set_bit(name: &[u8]) -> u32 {
    let Some(number) = name
        .strip_prefix(b"app_uid")
        .and_then(|x| x.strip_suffix(&[0]))
    else {
        return 0;
    };
    match number {
        [n @ b'0'..=b'9'] => 1 << (n - b'0'),
        [d @ b'1'..=b'3', n @ b'0'..=b'9'] => 1u32
            .checked_shl(u32::from((d - b'0') * 10 + n - b'0'))
            .unwrap_or(0),
        _ => 0,
    }
}

pub(super) fn remove_sets(out: &mut String, mut previous: u32) {
    while previous != 0 {
        let index = previous.trailing_zeros();
        out.push_str(&format!("delete set inet avfw app_uid{index}\n"));
        previous &= previous - 1;
    }
}

fn commands(grants: &[AppGrant], previous: u32) -> Result<String, String> {
    if grants.len() > 32 {
        return Err("too many application grants".into());
    }
    let mut out = String::from("flush chain inet avfw app_services\n");
    // Replacement slots are flushed below. Delete unused slots in this
    // same batch once their referencing rules have been flushed.
    remove_sets(
        &mut out,
        previous & u32::MAX.checked_shl(grants.len() as u32).unwrap_or(0),
    );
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
        {
            return Err("a confirmed Strict profile is required".into());
        }
        let handle = runtime::existing()?.ok_or("missing owned firewall table")?;
        let update = commands(grants, runtime::app_sets()?)?;
        if runtime::existing()? != Some(handle) {
            return Err("Firewall changed during grant update".into());
        }
        runtime::transact(&update)?;
        if let Ok(genid) = runtime::current_genid() {
            self.app_genid.set(Some(genid));
        }
        Ok(())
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
    let cmd = commands(std::slice::from_ref(&g), 0)?;
    assert!(cmd.contains("ip6 daddr 2001:db8::1 tcp dport 443 socket cgroupv2 level 3"));
    assert!(cmd.contains("1000 timeout 60s"));
    let shrunk = commands(std::slice::from_ref(&g), 0b1011)?;
    assert!(!shrunk.contains("delete set inet avfw app_uid0"));
    assert!(shrunk.contains("delete set inet avfw app_uid1"));
    assert!(shrunk.contains("delete set inet avfw app_uid3"));
    assert!(!shrunk.contains("delete set inet avfw app_uid2"));
    assert_eq!(commands(&[], u32::MAX)?.matches("delete set").count(), 32);
    assert!(!commands(&vec![g.clone(); 32], u32::MAX)?.contains("delete set"));
    assert!(commands(&vec![g.clone(); 33], 0).is_err());
    for i in 0..32 {
        assert_eq!(set_bit(format!("app_uid{i}\0").as_bytes()), 1 << i);
    }
    for invalid in [
        "app_uid32",
        "app_uid00",
        "app_uid",
        "app_uid-1",
        "app_uid1;",
        "app_uid1\0bad",
        "app_uid+3",
        "app_uid99",
    ] {
        assert_eq!(set_bit(format!("{invalid}\0").as_bytes()), 0);
    }
    for name in ["", "../", "test.scope", "a;delete", "app\\name", "\n"] {
        g.name = name.into();
        assert!(commands(std::slice::from_ref(&g), 0).is_err());
    }
    Ok(())
}

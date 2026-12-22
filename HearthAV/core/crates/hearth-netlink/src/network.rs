// SPDX-License-Identifier: GPL-2.0-only
//! Local route and resolver observations. No address lookup, external
//! command, public network traffic or WireGuard configuration dump.
use crate::{diag, socket::Socket};
use hearth_policy::{Action, Cidr, Direction, Flow, Policy, Protocol};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const PATHS: [&str; 3] = [
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/run/NetworkManager/no-stub-resolv.conf",
];
const LIMIT: usize = 128;
const INVALID: &str = "Check trusted system DNS settings before changing the firewall";
const CONFLICT: &str =
    "A system or VPN DNS server needs an explicit rule for UDP and TCP port 53 and replies";

// The primary resolver and the resolved upstream list are existing preflight
// inputs. NetworkManager's split-DNS list is advisory only. It may veto a
// risky proposal but it can never exempt a host from a feed or rate meter.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Resolvers {
    primary: Vec<IpAddr>,
    all: Vec<IpAddr>,
}

fn servers(text: &str) -> Result<Vec<IpAddr>, String> {
    let mut result = Vec::new();
    if text.len() > 65536 || text.as_bytes().contains(&0) {
        return Err(INVALID.into());
    }
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let literal = words.next().ok_or(INVALID)?;
        let (ip, scope) = literal
            .split_once('%')
            .map_or((literal, None), |(a, b)| (a, Some(b)));
        let peer = ip.parse::<IpAddr>().map_err(|_| INVALID)?.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(x) if x.is_broadcast())
            || scope.is_some_and(|zone| {
                !peer.is_ipv6()
                    || zone.is_empty()
                    || zone.len() > 15
                    || !zone
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            })
        {
            return Err(INVALID.into());
        }
        result.push(peer);
        if result.len() > LIMIT {
            return Err(INVALID.into());
        }
    }
    Ok(result)
}

fn is_system_resolver_dir(dir: &Path) -> bool {
    dir == Path::new("/run/systemd/resolve")
        || dir == Path::new("/run/NetworkManager")
        || dir == Path::new("/run/resolvconf")
        || dir.starts_with("/run/resolvconf/")
}

fn resolver_file_trusted(path: &Path, target: &Path, uid: u32, mode: u32) -> bool {
    if mode & 0o022 != 0 || uid >= 1000 {
        return false;
    }
    if uid == 0 {
        return true;
    }
    path == Path::new("/etc/resolv.conf")
        || target == Path::new("/etc/resolv.conf")
        || target.starts_with("/run/systemd/resolve/")
        || target.starts_with("/run/NetworkManager/")
        || target.starts_with("/run/resolvconf/")
}

fn normalize_symlink_target(link_path: &Path, raw_target: &Path) -> Option<PathBuf> {
    let combined = if raw_target.is_absolute() {
        raw_target.to_path_buf()
    } else {
        link_path.parent()?.join(raw_target)
    };
    let mut normalized = PathBuf::new();
    for component in combined.components() {
        match component {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => return None,
        }
    }
    normalized.is_absolute().then_some(normalized)
}

fn is_trusted_runtime_resolver_target(target: &Path) -> bool {
    let Some(parent) = target.parent() else {
        return false;
    };
    is_system_resolver_dir(parent) && target.file_name().is_some()
}

fn dangling_system_resolver_link(path: &Path, link: &fs::Metadata) -> bool {
    if path != Path::new("/etc/resolv.conf") || link.uid() != 0 {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    for dir in parent.ancestors() {
        let Ok(md) = fs::symlink_metadata(dir) else {
            return false;
        };
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
            return false;
        }
    }
    let Ok(raw_target) = fs::read_link(path) else {
        return false;
    };
    normalize_symlink_target(path, &raw_target)
        .is_some_and(|resolved| is_trusted_runtime_resolver_target(&resolved))
}

fn trusted_regular_file(path: &Path) -> Result<Option<String>, String> {
    // /etc/resolv.conf is frequently a symlink into /run. Accept root-owned
    // or system-UID (< 1000) resolver files under trusted resolver runtime
    // directories or /etc/resolv.conf, rejecting group/world-writable files,
    // user-owned files, devices, pipes and writable parent paths.
    let link = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(INVALID.into()),
    };
    if link.file_type().is_symlink() && link.uid() >= 1000 {
        return Err(INVALID.into());
    }
    let target = match fs::canonicalize(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound && link.file_type().is_symlink() => {
            // Early boot (Before=network-pre.target) may run before systemd-resolved
            // populates /run/systemd/resolve/stub-resolv.conf. Treat a root-owned
            // /etc/resolv.conf symlink to a trusted runtime resolver path as absent
            // until the resolver service creates it; reject all other dangling links.
            if dangling_system_resolver_link(path, &link) {
                return Ok(None);
            }
            return Err(INVALID.into());
        }
        Err(_) => return Err(INVALID.into()),
    };
    for full in [path, &target] {
        for dir in full.parent().ok_or(INVALID)?.ancestors() {
            let md = fs::symlink_metadata(dir).map_err(|_| INVALID)?;
            let system_dir = is_system_resolver_dir(dir) && md.uid() < 1000;
            if !md.is_dir() || md.mode() & 0o022 != 0 || (md.uid() != 0 && !system_dir) {
                return Err(INVALID.into());
            }
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(&target)
        .map_err(|_| INVALID)?;
    let md = file.metadata().map_err(|_| INVALID)?;
    if !md.is_file()
        || !resolver_file_trusted(path, &target, md.uid(), md.mode())
        || md.size() > 65536
    {
        return Err(INVALID.into());
    }
    let mut text = String::new();
    file.take(65537)
        .read_to_string(&mut text)
        .map_err(|_| INVALID)?;
    Ok(Some(text))
}

impl Resolvers {
    fn read() -> Result<Self, String> {
        let mut values = Self::default();
        for path in PATHS {
            let Some(text) = trusted_regular_file(Path::new(path))? else {
                continue;
            };
            let addresses = servers(&text)?;
            if path != "/run/NetworkManager/no-stub-resolv.conf" {
                values.primary.extend_from_slice(&addresses);
            }
            values.all.extend(addresses);
        }
        for ips in [&mut values.primary, &mut values.all] {
            ips.sort_unstable();
            ips.dedup();
            if ips.len() > LIMIT {
                return Err(INVALID.into());
            }
        }
        Ok(values)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Network {
    local: Vec<Cidr>,
    gateways: Vec<IpAddr>,
    dns: Result<Resolvers, String>,
}
impl Network {
    pub(super) fn read() -> Result<Self, String> {
        let mut gateways = Vec::new();
        let mut local = diag::local_networks(&mut gateways)?;
        gateways.sort_unstable();
        gateways.dedup();
        // A new private tunnel subnet already covered by a reserved block
        // does not alter the compiled exemption set.
        let reserved = hearth_policy::reserved();
        local.retain(|net| {
            !reserved
                .iter()
                .any(|block| block.prefix() <= net.prefix() && block.contains(net.addr()))
        });
        local.sort_unstable();
        local.dedup();
        Ok(Self {
            local,
            gateways,
            dns: Resolvers::read(),
        })
    }
    pub(super) fn check(&self, policy: &Policy) -> Result<(), String> {
        let dns = self.dns.as_ref().map_err(Clone::clone)?;
        if policy.profile().log_only() {
            return Ok(());
        }
        for &peer in &dns.all {
            if peer.is_loopback() {
                continue;
            }
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                let query = Flow {
                    direction: Direction::Out,
                    protocol,
                    peer,
                    port: 53,
                };
                let reply = Flow {
                    direction: Direction::In,
                    port: 0,
                    ..query
                };
                // Without an explicit service exception, the early inbound
                // list runs before conntrack accepts an established reply.
                let reply_rule = policy.explicit(reply);
                let inbound = policy.inbound();
                let listed = inbound
                    .get(..inbound.partition_point(|c| c.addr() <= peer))
                    .and_then(|prior| prior.last())
                    .is_some_and(|net| net.contains(peer));
                if policy.decide(query, false, false) == Action::Deny
                    || reply_rule == Some(Action::Deny)
                    || (listed && reply_rule.is_none() && policy.explicit(query).is_none())
                {
                    return Err(CONFLICT.into());
                }
            }
        }
        Ok(())
    }
}

// Session evidence is sampled only on a reviewed policy change. A route
// event cannot turn traffic to an arbitrary UDP peer into an exemption.
#[derive(Clone)]
pub(super) struct Inputs {
    pub network: Network,
    protected: Vec<Cidr>,
    rates: Vec<IpAddr>,
    approved_dns: Vec<IpAddr>,
    approved_networks: Vec<Cidr>,
}

impl Inputs {
    pub fn new(protected: Vec<Cidr>, rates: Vec<IpAddr>) -> Result<Self, String> {
        let network = Network::read()?;
        let approved_dns = network
            .dns
            .as_ref()
            .map(|d| d.primary.clone())
            .unwrap_or_default();
        Ok(Self {
            approved_networks: network.local.clone(),
            network,
            protected,
            rates,
            approved_dns,
        })
    }
    pub fn projection(&self, network: &Network) -> (Vec<Cidr>, Vec<IpAddr>) {
        let mut protected = self.protected.clone();
        // Follow interface and gateway hosts, but a new tunnel route
        // alone must never exempt an entire public range from threat lists.
        protected.extend(network.local.iter().filter(|net| {
            **net == Cidr::host(net.addr()) || self.approved_networks.binary_search(net).is_ok()
        }));
        let mut rates = self.rates.clone();
        rates.extend_from_slice(&network.gateways);
        if let Ok(dns) = &network.dns {
            for &server in &dns.primary {
                if self.approved_dns.binary_search(&server).is_ok() {
                    rates.push(server);
                    protected.push(Cidr::host(server));
                }
            }
        }
        protected.sort_unstable();
        protected.dedup();
        rates.sort_unstable();
        rates.dedup();
        (protected, rates)
    }
}

// A fixed-size route multicast receiver plus file metadata observations.
// Recheck the complete snapshot after a lost datagram. Idle ticks neither
// enumerate sockets nor parse/serialize large policy documents.
type Stamp = Option<(u64, u64, i64, i64)>;
fn stamps() -> [Stamp; PATHS.len()] {
    PATHS.map(|name| {
        fs::metadata(name)
            .ok()
            .map(|m| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
    })
}
pub(super) struct Watch {
    route: Option<Socket>,
    next: Instant,
    retry: Instant,
    files: [Stamp; PATHS.len()],
    warned: bool,
}
impl Watch {
    pub fn open() -> Self {
        // RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE
        let route = Socket::open(libc::NETLINK_ROUTE, 0x10 | 0x40 | 0x100 | 0x400).ok();
        let now = Instant::now();
        Self {
            route,
            next: now,
            retry: now + Duration::from_secs(60),
            files: stamps(),
            warned: false,
        }
    }
    pub fn until_check(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }
    pub fn changed(&mut self) -> bool {
        let at = Instant::now();
        if at < self.next {
            return false;
        }
        self.next = at + Duration::from_secs(2);
        let mut dirty = false;
        if let Some(socket) = &self.route {
            let mut buf = [0u8; 8192];
            for _ in 0..64 {
                match socket.receive(&mut buf, 0) {
                    Ok(None) => break,
                    Ok(Some(_)) => dirty = true,
                    Err(_) => {
                        dirty = true;
                        break;
                    }
                }
            }
        }
        dirty |= self.files != stamps();
        if self.route.is_none() || self.warned {
            dirty |= at >= self.retry;
        }
        if dirty {
            self.files = stamps();
            self.retry = at + Duration::from_secs(60);
        }
        dirty
    }
    pub fn needs_review(&self) -> bool {
        self.warned
    }
    pub fn review(&mut self, unsafe_network: bool) -> Option<&'static str> {
        let previous = std::mem::replace(&mut self.warned, unsafe_network);
        (unsafe_network && !previous).then_some("fw.network_review")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn literal_resolvers_only() -> Result<(), String> {
        let v4: IpAddr = Ipv4Addr::new(198, 51, 100, 2).into();
        assert_eq!(
            servers("# split DNS\nsearch private.test\nnameserver ::ffff:198.51.100.2\n")?,
            [v4]
        );
        assert_eq!(
            servers("nameserver fe80::2%tunnel0\n")?,
            [IpAddr::from(std::net::Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0, 0, 0, 2
            ))]
        );
        for bad in [
            "",
            "bad.test",
            "0.0.0.0",
            "::",
            "::1%",
            "192.0.2.1%lo",
            "fe80::2%a%b",
            "ff02::1",
            "224.0.0.1",
            "::1%/dev",
            "::1\0",
        ] {
            assert!(servers(&format!("nameserver {bad}")).is_err());
        }
        assert!(servers(&"nameserver 127.0.0.1\n".repeat(LIMIT + 1)).is_err());
        assert!(servers(&" ".repeat(65537)).is_err());
        Ok(())
    }

    #[test]
    fn split_servers_check_both_transports_and_never_authorize() -> Result<(), String> {
        let peer: IpAddr = Ipv4Addr::new(203, 0, 113, 66).into();
        let primary: IpAddr = Ipv4Addr::new(203, 0, 113, 53).into();
        let network = Network {
            local: vec![],
            gateways: vec![],
            dns: Ok(Resolvers {
                primary: vec![primary],
                all: vec![primary, peer],
            }),
        };
        let inputs = Inputs {
            network: network.clone(),
            approved_dns: vec![primary],
            approved_networks: vec![],
            rates: vec![],
            protected: vec![],
        };
        assert_eq!(
            inputs.projection(&network),
            (vec![Cidr::host(primary)], vec![primary])
        );
        let mut replacement = network.clone();
        replacement.dns = Ok(Resolvers {
            primary: vec![peer],
            all: vec![peer],
        });
        assert_eq!(inputs.projection(&replacement), (vec![], vec![]));
        replacement.local = vec!["203.0.113.0/24".parse()?, Cidr::host(primary)];
        assert_eq!(
            inputs.projection(&replacement),
            (vec![Cidr::host(primary)], vec![])
        );
        assert!(network
            .check(&Policy::parse("profile='balanced'\nc2=['203.0.113.66']")?)
            .is_err());
        assert!(network
            .check(&Policy::parse(
                "profile='balanced'\ninbound=['203.0.113.66']"
            )?)
            .is_err());
        let allow =
            "profile='strict'\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=53";
        assert!(network.check(&Policy::parse(allow)?).is_err());
        let both =
            format!("{allow}\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=53");
        network.check(&Policy::parse(&both)?)?;
        network.check(&Policy::parse(&format!(
            "inbound=['203.0.113.66']\n{both}"
        ))?)?;
        let denied = format!(
            "{both}\n[[rules]]\naction='deny'\ndirection='in'\nprotocol='tcp'\ncidr='203.0.113.66'"
        );
        assert!(network.check(&Policy::parse(&denied)?).is_err());
        Ok(())
    }

    #[test]
    fn resolver_trust_allows_system_uid_and_rejects_writable_or_user_owned() {
        let nm = Path::new("/run/NetworkManager/no-stub-resolv.conf");
        let etc = Path::new("/etc/resolv.conf");
        let tmp = Path::new("/tmp/resolv.conf");
        assert!(resolver_file_trusted(nm, nm, 0, 0o644));
        assert!(resolver_file_trusted(nm, nm, 998, 0o644));
        assert!(resolver_file_trusted(etc, etc, 998, 0o644));
        assert!(resolver_file_trusted(etc, nm, 998, 0o644));
        assert!(!resolver_file_trusted(nm, nm, 1000, 0o644));
        assert!(!resolver_file_trusted(nm, nm, 0, 0o664));
        assert!(!resolver_file_trusted(nm, nm, 0, 0o646));
        assert!(!resolver_file_trusted(tmp, tmp, 998, 0o644));
    }

    #[test]
    fn early_boot_dangling_resolver_symlink_policy_is_fail_closed() {
        let etc = Path::new("/etc/resolv.conf");
        for raw in [
            "../run/systemd/resolve/stub-resolv.conf",
            "/run/systemd/resolve/resolv.conf",
            "../run/NetworkManager/no-stub-resolv.conf",
            "/run/resolvconf/resolv.conf",
        ] {
            let resolved = normalize_symlink_target(etc, Path::new(raw));
            assert!(
                resolved
                    .as_deref()
                    .is_some_and(is_trusted_runtime_resolver_target),
                "expected trusted runtime resolver target for {raw}"
            );
        }
        for bad in [
            "/tmp/resolv.conf",
            "../tmp/resolv.conf",
            "../../../../tmp/resolv.conf",
            "/run/systemd/resolve",
            "/run/other/resolv.conf",
            "stub-resolv.conf",
        ] {
            let resolved = normalize_symlink_target(etc, Path::new(bad));
            assert!(
                !resolved
                    .as_deref()
                    .is_some_and(is_trusted_runtime_resolver_target),
                "must reject untrusted dangling target {bad}"
            );
        }
        // Any dangling symlink outside /etc/resolv.conf must fail closed.
        let dir = std::env::temp_dir().join(format!("hearth-netlink-dangling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir(&dir).is_ok());
        let link = dir.join("resolv.conf");
        assert!(std::os::unix::fs::symlink("/run/systemd/resolve/does-not-exist-fixture", &link).is_ok());
        assert!(trusted_regular_file(&link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

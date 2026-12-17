//! Socket diagnostics, protected networks, and cookie-scoped termination for
//! confirmed outbound denials. No wildcard conntrack or SOCK_DESTROY requests.
use crate::socket::{attr, field, request};
use hearth_policy::{Action, Cidr, Direction, EndpointKind, Flow, Policy, Protocol};
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

fn ip(family: u8, bytes: &[u8]) -> Result<IpAddr, String> {
    match family as i32 {
        libc::AF_INET if bytes.len() >= 4 => Ok(IpAddr::V4(Ipv4Addr::from(field::<4>(bytes, 0)?))),
        libc::AF_INET6 if bytes.len() >= 16 => {
            Ok(IpAddr::V6(Ipv6Addr::from(field::<16>(bytes, 0)?)))
        }
        _ => Err("Unexpected address family or length".into()),
    }
}

struct Connection {
    family: u8,
    proto: Protocol,
    sport: u16,
    dport: u16,
    remote: IpAddr,
    id: [u8; 48],
}
fn number(proto: Protocol) -> u8 {
    match proto {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
    }
}
fn connections(mut visit: impl FnMut(Connection) -> Result<(), String>) -> Result<(), String> {
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for proto in [Protocol::Tcp, Protocol::Udp] {
            let mut query = vec![family, number(proto), 0, 0]; // inet_diag_req_v2
            query.extend(2u32.to_ne_bytes()); // established
            query.resize(56, 0);
            request(libc::NETLINK_SOCK_DIAG, 20, &query, Some(20), |data| {
                if data.len() < 72 || data.first() != Some(&family) {
                    return Err("Bad INET_DIAG reply".into());
                }
                let sport = u16::from_be_bytes(field(data, 4)?);
                let dport = u16::from_be_bytes(field(data, 6)?);
                let remote = ip(family, data.get(24..40).ok_or("Missing socket peer")?)?;
                if sport != 0 && dport != 0 && !remote.is_unspecified() {
                    visit(Connection {
                        family,
                        proto,
                        sport,
                        dport,
                        remote,
                        id: field(data, 4)?,
                    })?;
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

fn local_networks(rate_exempt: &mut Vec<IpAddr>) -> Result<Vec<Cidr>, String> {
    let mut result = Vec::new();
    // RTM_GETROUTE: connected prefixes and gateway hosts in both IP families.
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let query = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        request(libc::NETLINK_ROUTE, 26, &query, Some(24), |data| {
            let [returned, bits, _, _, _, proto, _, kind, _, _, _, _, attrs @ ..] = data else {
                return Err("Truncated route".into());
            };
            if *returned != family {
                return Err("Unexpected route".into());
            }
            if let Some(bytes) = attr(attrs, 5)? {
                let gateway = ip(family, bytes)?.to_canonical();
                rate_exempt.push(gateway);
                result.push(Cidr::host(gateway));
            } else if *kind == 2 && *proto == 2 {
                // RTN_LOCAL covers host-only /32 and /128 interface addresses
                // with no connected subnet, including point-to-point tunnels.
                if let Some(bytes) = attr(attrs, 1)? {
                    result.push(Cidr::host(ip(family, bytes)?.to_canonical()));
                }
            } else if *bits > 0 && *kind == 1 && *proto == 2 {
                // RTN_UNICAST, RTPROT_KERNEL
                if let Some(bytes) = attr(attrs, 1)? {
                    result.push(format!("{}/{bits}", ip(family, bytes)?).parse()?);
                }
            }
            if result.len() > 2048 {
                return Err("Route table exceeds safety limits".into());
            }
            Ok(())
        })?;
    }
    Ok(result)
}

fn resolver_servers() -> Result<Vec<IpAddr>, String> {
    let mut servers = Vec::new();
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        let mut text = String::new();
        match File::open(path) {
            Ok(file) => file
                .take(65537)
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        if text.len() > 65536 {
            return Err("Resolver configuration too large".into());
        }
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if words.next() == Some("nameserver") {
                let addr = words
                    .next()
                    .ok_or("Missing DNS server")?
                    .split('%')
                    .next()
                    .ok_or("Missing resolver address")?;
                servers.push(addr.parse().map_err(|_| "Invalid DNS server")?);
            }
        }
    }
    Ok(servers)
}

fn protected_port(protocol: Protocol, port: u16) -> bool {
    match protocol {
        Protocol::Tcp => matches!(port, 22 | 53 | 853 | 1194 | 3389),
        Protocol::Udp => matches!(port, 53 | 500 | 853 | 1194 | 4500 | 41641 | 51820),
    }
}

pub fn prepare(policy: &Policy) -> Result<Policy, String> {
    prepare_with_rates(policy, None).map(|(effective, _)| effective)
}

// Rate exemptions are individual infrastructure and active SSH endpoints only.
// Neither connected prefixes nor configured feed carve-outs grant these rights.
pub(super) fn prepare_with_rates(
    policy: &Policy,
    previous: Option<&Policy>,
) -> Result<(Policy, Vec<IpAddr>), String> {
    let mut rate_exempt = Vec::new();
    let mut protected = local_networks(&mut rate_exempt)?;
    let mut flows = Vec::new();
    for peer in resolver_servers()? {
        let peer = peer.to_canonical();
        rate_exempt.push(peer);
        protected.push(Cidr::host(peer));
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            flows.push(Flow {
                direction: Direction::Out,
                protocol,
                peer,
                port: 53,
            });
        }
    }
    // WireGuard's unconnected UDP socket does not identify a peer via
    // SOCK_DIAG. Use only declared endpoints. WG_CMD_GET_DEVICE would
    // disclose the interface private key and its peers' preshared keys.
    for endpoint in policy.endpoints() {
        let flow = endpoint.flow();
        protected.push(Cidr::host(flow.peer));
        flows.push(flow);
        if !flow.peer.is_loopback() && !policy.profile().log_only() {
            // A reply may use an ephemeral port. In that case test any
            // matching all-port deny, or a deny covering a known reply port.
            let reply = Flow {
                direction: match flow.direction {
                    Direction::In => Direction::Out,
                    Direction::Out => Direction::In,
                },
                port: endpoint.reply_port.unwrap_or_default(),
                ..flow
            };
            if policy.explicit(reply) == Some(Action::Deny) {
                return Err("A rule blocks replies for a configured management endpoint".into());
            }
        }
    }
    connections(|conn| {
        let peer = conn.remote.to_canonical();
        for (direction, port, reply, reply_port) in [
            (Direction::In, conn.sport, Direction::Out, conn.dport),
            (Direction::Out, conn.dport, Direction::In, conn.sport),
        ] {
            // Removing a custom endpoint from a candidate must not hide an
            // existing SSH or connected VPN session from this preflight.
            let declared = policy
                .endpoints()
                .iter()
                .chain(previous.into_iter().flat_map(Policy::endpoints))
                .find(|e| {
                    e.peer == peer
                        && e.port == port
                        && e.direction == direction
                        && e.flow().protocol == conn.proto
                        && e.reply_port.is_none_or(|p| p == reply_port)
                });
            if protected_port(conn.proto, port) || declared.is_some() {
                if conn.proto == Protocol::Tcp
                    && (port == 22 || declared.is_some_and(|e| e.kind == EndpointKind::Ssh))
                {
                    rate_exempt.push(peer);
                }
                let response = Flow {
                    direction: reply,
                    protocol: conn.proto,
                    peer,
                    port: reply_port,
                };
                if !peer.is_loopback()
                    && !policy.profile().log_only()
                    && policy.explicit(response) == Some(Action::Deny)
                {
                    return Err("A rule blocks responses for an active protected connection".into());
                }
                protected.push(Cidr::host(peer));
                flows.push(Flow {
                    direction,
                    protocol: conn.proto,
                    peer,
                    port,
                });
            }
        }
        if flows.len() > 4096 {
            return Err("Too many protected connections".into());
        }
        Ok(())
    })?;
    let result = policy.protecting(&protected)?;
    result.preflight(&flows)?;
    rate_exempt.sort_unstable();
    rate_exempt.dedup();
    Ok((result, rate_exempt))
}

fn add(out: &mut Vec<u8>, key: u16, value: &[u8]) {
    out.extend(((value.len() + 4) as u16).to_ne_bytes());
    out.extend(key.to_ne_bytes());
    out.extend(value);
    out.resize((out.len() + 3) & !3, 0);
}
// An unconnected UDP socket has no peer in INET_DIAG. Enumerate its
// conntrack records independently, restricting deletion to original tuples
// from local addresses in the default zone. Never delete a NAT reply tuple,
// an interface's whole subnet, or a forwarded container flow.
pub(crate) fn purge_requests(peer: IpAddr) -> Result<Vec<Vec<u8>>, String> {
    let family = if peer.is_ipv4() {
        libc::AF_INET as u8
    } else {
        libc::AF_INET6 as u8
    };
    let mut local = std::collections::BTreeSet::new();
    let address_query = [family, 0, 0, 0, 0, 0, 0, 0];
    request(libc::NETLINK_ROUTE, 22, &address_query, Some(20), |data| {
        let attrs = data.get(8..).ok_or("Truncated interface address")?;
        if data.first() != Some(&family) {
            return Err("Unexpected interface address".into());
        }
        if let Some(address) = attr(attrs, 2)?.or(attr(attrs, 1)?) {
            local.insert(ip(family, address)?);
            if local.len() > 4096 {
                return Err("Interface address limit".into());
            }
        }
        Ok(())
    })?;
    let mut selected = Vec::new();
    let header = [family, 0, 0, 0];
    request(
        libc::NETLINK_NETFILTER,
        0x101,
        &header,
        Some(0x100),
        |data| {
            let attrs = data.get(4..).ok_or("Truncated conntrack header")?;
            if data.first() != Some(&family) || attr(attrs, 18)?.is_some() {
                return Ok(());
            }
            let tuple = attr(attrs, 1)?.ok_or("Missing conntrack tuple")?;
            if attr(tuple, 3)?.is_some() {
                return Ok(());
            }
            let addresses = attr(tuple, 1)?.ok_or("Missing conntrack addresses")?;
            let (src, dst) = if peer.is_ipv4() { (1, 2) } else { (3, 4) };
            if ip(family, attr(addresses, dst)?.ok_or("Missing destination")?)? != peer
                || !local.contains(&ip(family, attr(addresses, src)?.ok_or("Missing source")?)?)
            {
                return Ok(());
            }
            let protocol = attr(tuple, 2)?.ok_or("Missing protocol")?;
            if !matches!(attr(protocol, 1)?, Some([6]) | Some([17])) {
                return Ok(());
            }
            let id = attr(attrs, 12)?.ok_or("Missing conntrack ID")?;
            if id.len() != 4
                || tuple.len() > 128
                || ![2, 3]
                    .iter()
                    .all(|&key| matches!(attr(protocol, key), Ok(Some([_, _]))))
            {
                return Err("Invalid conntrack tuple".into());
            }
            if selected.len() >= 4096 {
                return Err("Conntrack batch over limit".into());
            }
            let mut msg = header.to_vec();
            add(&mut msg, 0x8001, tuple);
            add(&mut msg, 12, id);
            selected.push(msg);
            Ok(())
        },
    )?;
    Ok(selected)
}
impl Connection {
    fn destroy_request(&self) -> Vec<u8> {
        let mut req = vec![self.family, number(self.proto), 0, 0];
        req.extend(2u32.to_ne_bytes());
        req.extend(self.id); // includes interface and both inode-independent cookies
        req
    }
}

pub(crate) fn terminate(policy: &Policy, peer: IpAddr) -> Result<usize, String> {
    let peer = peer.to_canonical();
    let protected = prepare(policy)?;
    if peer.is_loopback() || !protected.bpf_outbound()?.iter().any(|c| c.contains(peer)) {
        return Err("Peer must be denied without exceptions".into());
    }
    let mut selected = Vec::new();
    connections(|conn| {
        if conn.remote.to_canonical() == peer && field::<8>(&conn.id, 40)? != [0xffu8; 8] {
            if selected.len() == 4096 {
                return Err("Termination batch over limit".into());
            }
            selected.push(conn);
        }
        Ok(())
    })?;
    // A tuple may have expired or be untracked. Always attempt the cookie-
    // scoped close, and report any incomplete purge rather than claiming success.
    let mut failed = false;
    let tuples = purge_requests(peer).unwrap_or_else(|_| {
        failed = true;
        Vec::new()
    });
    let start = std::time::Instant::now();
    for tuple in tuples {
        if start.elapsed().as_secs() >= 2 {
            return Err("Conntrack purge deadline exceeded".into());
        }
        failed |= request(libc::NETLINK_NETFILTER, 0x102, &tuple, None, |_| Ok(())).is_err();
    }
    for conn in &selected {
        if start.elapsed().as_secs() >= 2 {
            return Err("Socket termination deadline exceeded".into());
        }
        failed |= request(
            libc::NETLINK_SOCK_DIAG,
            21,
            &conn.destroy_request(),
            None,
            |_| Ok(()),
        )
        .is_err();
    }
    if failed {
        Err("Flow termination incomplete".into())
    } else {
        Ok(selected.len())
    }
}

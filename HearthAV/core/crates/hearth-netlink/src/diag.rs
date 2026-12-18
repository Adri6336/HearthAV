//! Socket diagnostics, protected networks, and cookie-scoped termination for
//! confirmed outbound denials. No wildcard conntrack or SOCK_DESTROY requests.
use crate::socket::{attr, field, request};
use hearth_policy::{Action, Cidr, Direction, EndpointKind, Flow, Policy, Protocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn ip(family: u8, bytes: &[u8]) -> Result<IpAddr, String> {
    match family as i32 {
        libc::AF_INET if bytes.len() >= 4 => Ok(IpAddr::V4(Ipv4Addr::from(field::<4>(bytes, 0)?))),
        libc::AF_INET6 if bytes.len() >= 16 => {
            Ok(IpAddr::V6(Ipv6Addr::from(field::<16>(bytes, 0)?)))
        }
        _ => Err("Unexpected address family or length".into()),
    }
}

pub(crate) struct Connection {
    pub(crate) family: u8,
    pub(crate) proto: Protocol,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) remote: IpAddr,
    pub(crate) uid: u32,
    pub(crate) id: [u8; 48],
}
fn number(proto: Protocol) -> u8 {
    match proto {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
    }
}
// Linux UAPI struct inet_diag_msg (72 bytes):
//   0: idiag_family(1), idiag_state(1), idiag_timer(1), idiag_retrans(1)
//   4..52: struct inet_diag_sockid id (48 bytes; sport @4..6, dport @6..8, dst @24..40)
//  52..64: idiag_expires(4), idiag_rqueue(4), idiag_wqueue(4)
//  64..68: idiag_uid(4, native endian)
//  68..72: idiag_inode(4, native endian)
pub(crate) fn parse_connection(
    family: u8,
    proto: Protocol,
    data: &[u8],
) -> Result<Option<Connection>, String> {
    if data.len() < 72 || data.first() != Some(&family) {
        return Err("Bad INET_DIAG reply".into());
    }
    let sport = u16::from_be_bytes(field(data, 4)?);
    let dport = u16::from_be_bytes(field(data, 6)?);
    let remote = ip(family, data.get(24..40).ok_or("Missing socket peer")?)?;
    let uid = u32::from_ne_bytes(field(data, 64)?);
    if sport == 0 || dport == 0 || remote.is_unspecified() {
        return Ok(None);
    }
    Ok(Some(Connection {
        family,
        proto,
        sport,
        dport,
        remote,
        uid,
        id: field(data, 4)?,
    }))
}
fn connections(mut visit: impl FnMut(Connection) -> Result<(), String>) -> Result<(), String> {
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for proto in [Protocol::Tcp, Protocol::Udp] {
            let mut query = vec![family, number(proto), 0, 0]; // inet_diag_req_v2
            query.extend(2u32.to_ne_bytes()); // established
            query.resize(56, 0);
            request(libc::NETLINK_SOCK_DIAG, 20, &query, Some(20), |data| {
                if let Some(conn) = parse_connection(family, proto, data)? {
                    visit(conn)?;
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

pub(super) fn local_networks(rate_exempt: &mut Vec<IpAddr>) -> Result<Vec<Cidr>, String> {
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
            } else if *bits >= if family == libc::AF_INET as u8 { 8 } else { 16 }
                && *kind == 1
                && *proto == 2
            {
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

const SYSTEM_UID_LIMIT: u32 = 1000;
const MAX_PROTECTED_FLOWS: usize = 4096;

// Never auto-protect arbitrary unprivileged sockets (especially connected UDP
// sockets or outbound TCP:22). Only root/system-owned management and DNS/VPN
// daemon sockets qualify without an explicit administrator-declared endpoint.
fn system_protected(conn: &Connection, direction: Direction, port: u16) -> bool {
    match (conn.proto, direction, port) {
        (Protocol::Tcp, Direction::In, 22) => conn.uid == 0,
        (Protocol::Tcp, Direction::In, 3389) => conn.uid < SYSTEM_UID_LIMIT,
        (Protocol::Tcp, _, 53 | 853 | 1194) => conn.uid < SYSTEM_UID_LIMIT,
        (Protocol::Udp, _, 53 | 500 | 853 | 1194 | 4500 | 41641 | 51820) => {
            conn.uid < SYSTEM_UID_LIMIT
        }
        _ => false,
    }
}

pub(crate) struct Collector<'a> {
    policy: &'a Policy,
    previous: Option<&'a Policy>,
    rate_exempt: Vec<IpAddr>,
    seen_rate_exempt: std::collections::BTreeSet<IpAddr>,
    protected: Vec<Cidr>,
    seen_protected: std::collections::BTreeSet<Cidr>,
    flows: Vec<Flow>,
    seen_flows: std::collections::BTreeSet<(bool, bool, IpAddr, u16)>,
}

impl<'a> Collector<'a> {
    pub(crate) fn new(policy: &'a Policy, previous: Option<&'a Policy>) -> Result<Self, String> {
        let mut collector = Self {
            policy,
            previous,
            rate_exempt: Vec::new(),
            seen_rate_exempt: std::collections::BTreeSet::new(),
            protected: Vec::new(),
            seen_protected: std::collections::BTreeSet::new(),
            flows: Vec::new(),
            seen_flows: std::collections::BTreeSet::new(),
        };
        // WireGuard's unconnected UDP socket does not identify a peer via
        // SOCK_DIAG. Use only declared endpoints. WG_CMD_GET_DEVICE would
        // disclose the interface private key and its peers' preshared keys.
        for endpoint in policy.endpoints() {
            let flow = endpoint.flow();
            collector.push_protected(Cidr::host(flow.peer));
            collector.push_flow(flow)?;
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
        Ok(collector)
    }

    fn push_protected(&mut self, cidr: Cidr) {
        if self.seen_protected.insert(cidr) {
            self.protected.push(cidr);
        }
    }

    fn push_rate_exempt(&mut self, peer: IpAddr) {
        if self.seen_rate_exempt.insert(peer) {
            self.rate_exempt.push(peer);
        }
    }

    fn push_flow(&mut self, flow: Flow) -> Result<(), String> {
        let key = (
            flow.direction == Direction::Out,
            flow.protocol == Protocol::Udp,
            flow.peer,
            flow.port,
        );
        if self.seen_flows.insert(key) {
            self.flows.push(flow);
            if self.flows.len() > MAX_PROTECTED_FLOWS {
                return Err("Too many protected connections".into());
            }
        }
        Ok(())
    }

    pub(crate) fn visit(&mut self, conn: Connection) -> Result<(), String> {
        let peer = conn.remote.to_canonical();
        for (direction, port, reply, reply_port) in [
            (Direction::In, conn.sport, Direction::Out, conn.dport),
            (Direction::Out, conn.dport, Direction::In, conn.sport),
        ] {
            // Removing a custom endpoint from a candidate must not hide an
            // existing SSH or connected VPN session from this preflight.
            let declared = self
                .policy
                .endpoints()
                .iter()
                .chain(self.previous.into_iter().flat_map(Policy::endpoints))
                .find(|e| {
                    e.peer == peer
                        && e.port == port
                        && e.direction == direction
                        && e.flow().protocol == conn.proto
                        && e.reply_port.is_none_or(|p| p == reply_port)
                });
            if declared.is_some() || system_protected(&conn, direction, port) {
                if conn.proto == Protocol::Tcp
                    && ((direction == Direction::In && port == 22 && conn.uid == 0)
                        || declared.is_some_and(|e| e.kind == EndpointKind::Ssh))
                {
                    self.push_rate_exempt(peer);
                }
                let response = Flow {
                    direction: reply,
                    protocol: conn.proto,
                    peer,
                    port: reply_port,
                };
                if !peer.is_loopback()
                    && !self.policy.profile().log_only()
                    && self.policy.explicit(response) == Some(Action::Deny)
                {
                    return Err("A rule blocks responses for an active protected connection".into());
                }
                self.push_protected(Cidr::host(peer));
                self.push_flow(Flow {
                    direction,
                    protocol: conn.proto,
                    peer,
                    port,
                })?;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> (Vec<Cidr>, Vec<IpAddr>, Vec<Flow>) {
        (self.protected, self.rate_exempt, self.flows)
    }
}

pub fn prepare(policy: &Policy) -> Result<Policy, String> {
    let (effective, _, inputs) = prepare_with_rates(policy, None)?;
    inputs.network.check(&effective)?;
    Ok(effective)
}

// Rate exemptions are individual infrastructure and active SSH endpoints only.
// Neither connected prefixes nor configured feed carve-outs grant these rights.
pub(super) fn prepare_with_rates(
    policy: &Policy,
    previous: Option<&Policy>,
) -> Result<(Policy, Vec<IpAddr>, crate::network::Inputs), String> {
    let mut collector = Collector::new(policy, previous)?;
    connections(|conn| collector.visit(conn))?;
    let (protected, rate_exempt, flows) = collector.finish();
    let inputs = crate::network::Inputs::new(protected, rate_exempt)?;
    let (protected, rate_exempt) = inputs.projection(&inputs.network);
    let result = policy.protecting(&protected)?;
    result.preflight(&flows)?;
    Ok((result, rate_exempt, inputs))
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

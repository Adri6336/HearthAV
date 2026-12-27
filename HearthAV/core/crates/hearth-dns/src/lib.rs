// SPDX-License-Identifier: GPL-2.0-only
//! One loopback socket pair per admin-created scope. Only reconstruct an exact,
//! configured question. Only the confined worker parses a resolver response.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod wire;

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixDatagram,
    },
    sync::{
        mpsc::{self, Receiver, SyncSender, TryRecvError},
        Arc, LazyLock, Weak,
    },
    time::Duration,
};
use wire::{question, MAX_ADDRESSES, MAX_PACKET, MAX_TTL};

pub type Result<T> = io::Result<T>;
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS request")
}
fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && ![
            "local",
            "localhost",
            "internal",
            "home.arpa",
            "onion",
            "dns.google",
            "dns.google.com",
            "cloudflare-dns.com",
            "one.one.one.one",
            "cloudflare-gateway.com",
            "dns.quad9.net",
            "dns.adguard.com",
            "dns.adguard-dns.com",
            "doh.opendns.com",
            "dns.opendns.com",
            "dns.umbrella.com",
            "doh.umbrella.com",
            "dns.nextdns.io",
            "dns.mullvad.net",
            "doh.mullvad.net",
            "doh.cleanbrowsing.org",
            "freedns.controld.com",
            "dns.controld.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "doh.dns.apple.com",
            "use-application-dns.net",
            "dns.sb",
            "doh.dns.sb",
            "dns.alidns.com",
            "doh.pub",
            "dns.switch.ch",
            "dns.digitale-gesellschaft.ch",
        ]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

/// Built-in domain allowlist preset for interactive developer (`dev`) zones.
pub fn dev_default_domains() -> &'static [&'static str] {
    &[
        "crates.io",
        "*.crates.io",
        "static.rust-lang.org",
        "github.com",
        "*.github.com",
        "*.githubusercontent.com",
        "npmjs.org",
        "*.npmjs.org",
        "pypi.org",
        "*.pypi.org",
        "*.pythonhosted.org",
        "api.anthropic.com",
        "*.anthropic.com",
        "api.openai.com",
        "*.openai.com",
    ]
}

/// Built-in domain allowlist preset for strictly confined autonomous (`agent`) zones.
pub fn agent_default_domains() -> &'static [&'static str] {
    &[
        "api.anthropic.com",
        "*.anthropic.com",
        "api.openai.com",
        "*.openai.com",
    ]
}

/// Multi-label public suffixes and shared multi-tenant hosting suffixes that
/// must never be wildcarded (`*.<suffix>`), preventing overly broad DNS grants.
const BLOCKED_WILDCARD_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "co.in",
    "co.nz",
    "co.za",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "workers.dev",
    "appspot.com",
    "herokuapp.com",
    "cloudfront.net",
    "amazonaws.com",
    "azurewebsites.net",
    "storage.googleapis.com",
];

fn is_blocked_public_suffix_wildcard(apex: &str) -> bool {
    BLOCKED_WILDCARD_PUBLIC_SUFFIXES.contains(&apex)
}

/// Validate either an exact hostname (`api.example.org`) or a wildcard suffix
/// pattern (`*.crates.io`) while rejecting internal TLDs, DoH/DoT resolvers,
/// IP literals, single-label wildcards, broad multi-label public-suffix
/// wildcards (`*.co.uk`, `*.github.io`, etc.), and malformed labels.
pub fn valid_domain_rule(entry: &str) -> bool {
    if let Some(apex) = entry.strip_prefix("*.") {
        valid(apex) && !is_blocked_public_suffix_wildcard(apex)
    } else {
        valid(entry)
    }
}

/// Check whether a concrete DNS name matches an exact or `*.<apex>` allowlist
/// rule. A wildcard matches one or more valid DNS labels strictly beneath its
/// apex and always re-validates the concrete name against `valid()`.
pub fn domain_matches_rule(name: &str, rule: &str) -> bool {
    if !valid(name) || !valid_domain_rule(rule) {
        return false;
    }
    if let Some(apex) = rule.strip_prefix("*.") {
        name.strip_suffix(apex)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() >= 2)
    } else {
        name == rule
    }
}
const PUBLIC_DNS: &[&str] = &[
    // Cloudflare (standard, security, family, DNS64)
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    "2606:4700:4700::64",
    "2606:4700:4700::6400",
    // Google Public DNS
    "8.8.4.4",
    "8.8.8.8",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2001:4860:4860::64",
    "2001:4860:4860::6464",
    // Quad9 (standard, unsecured, ECS)
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.10",
    "149.112.112.10",
    "9.9.9.11",
    "149.112.112.11",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:fe::10",
    "2620:fe::fe:10",
    "2620:fe::11",
    "2620:fe::fe:11",
    // OpenDNS / Umbrella
    "208.67.222.222",
    "208.67.220.220",
    "208.67.222.123",
    "208.67.220.123",
    "2620:119:35::35",
    "2620:119:53::53",
    // NextDNS
    "45.90.28.0",
    "45.90.30.0",
    "2a07:a8c0::",
    "2a07:a8c1::",
    // Mullvad DNS
    "194.242.2.2",
    "194.242.2.3",
    "194.242.2.4",
    "194.242.2.5",
    "194.242.2.6",
    "194.242.2.9",
    "2a07:e340::2",
    "2a07:e340::3",
    "2a07:e340::4",
    "2a07:e340::5",
    "2a07:e340::6",
    "2a07:e340::9",
    // AdGuard DNS (default, family, unfiltered)
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "94.140.14.140",
    "94.140.14.141",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    // CleanBrowsing
    "185.228.168.9",
    "185.228.169.9",
    "185.228.168.10",
    "185.228.169.11",
    "185.228.168.168",
    "185.228.169.168",
    "2a0d:2a00:1::",
    "2a0d:2a00:2::",
    "2a0d:2a00:1::1",
    "2a0d:2a00:2::1",
    "2a0d:2a00:1::2",
    "2a0d:2a00:2::2",
    // ControlD
    "76.76.2.0",
    "76.76.10.0",
    "76.76.2.1",
    "76.76.10.1",
    "76.76.2.2",
    "76.76.10.2",
    "76.76.2.3",
    "76.76.10.3",
    "76.76.2.4",
    "76.76.10.4",
    "76.76.2.5",
    "76.76.10.5",
    "2606:1a40::",
    "2606:1a40:1::",
    "2606:1a40::1",
    "2606:1a40:1::1",
    "2606:1a40::2",
    "2606:1a40:1::2",
    "2606:1a40::3",
    "2606:1a40:1::3",
    "2606:1a40::4",
    "2606:1a40:1::4",
    "2606:1a40::5",
    "2606:1a40:1::5",
];
fn resolver(ip: IpAddr) -> bool {
    static RESOLVERS: LazyLock<BTreeSet<IpAddr>> = LazyLock::new(|| {
        PUBLIC_DNS
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .collect()
    });
    let canonical = ip.to_canonical();
    if RESOLVERS.contains(&canonical) {
        return true;
    }
    // NextDNS allocates personalized anycast endpoints across 45.90.{28,30}.0/24
    // and 2a07:a8c{0,1}::/48.
    match canonical {
        IpAddr::V4(v4) => matches!(v4.octets(), [45, 90, 28 | 30, _]),
        IpAddr::V6(v6) => matches!(v6.segments(), [0x2a07, 0xa8c0 | 0xa8c1, ..]),
    }
}
// Keep at least the same restrictions as the BPF map key constructor. Validate
// every address here, before issuing even the first grant of an RRset.
fn allowed_address(ip: IpAddr) -> bool {
    static RESERVED: LazyLock<Vec<hearth_policy::Cidr>> = LazyLock::new(hearth_policy::reserved);
    if ip != ip.to_canonical() || RESERVED.iter().any(|net| net.contains(ip)) || resolver(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(a) => {
            !a.is_documentation()
                && a.octets() != [168, 63, 129, 16] // Azure platform endpoint
                && !matches!(
                    a.octets(),
                    [192, 0, 0, _] | [192, 88, 99, _] | [198, 18 | 19, _, _]
                )
        }
        IpAddr::V6(a) => {
            let [first, second, ..] = a.segments();
            (0x2000..0x4000).contains(&first)
                && first != 0x2002
                && !(first == 0x2001 && (second <= 0x1ff || second == 0xdb8))
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

fn reply(
    q: &[u8],
    answers: &[(IpAddr, u32)],
    started: Duration,
    now: Duration,
    mut grant: impl FnMut(IpAddr, Duration) -> Result<()>,
) -> Result<Vec<u8>> {
    // The listener compared the complete question with an administrator's
    // template before dispatch. Never run a DNS parser in the grant path.
    let [.., 0, kind @ (1 | 28), 0, 1] = q else {
        return Err(bad());
    };
    let kind = *kind;
    // The resolver, the bounded reply queue and the daemon can all stall.
    // Charge the full elapsed boot time, including suspend, to the answer.
    let age = now.checked_sub(started).ok_or_else(bad)?.as_secs();
    if answers.len() > MAX_ADDRESSES {
        return Err(bad());
    }
    let mut out = q.get(..2).ok_or_else(bad)?.to_vec();
    out.extend([0x81, 0x80, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0]);
    out.extend(q.get(12..).ok_or_else(bad)?);
    for &(ip, ttl) in answers {
        if !(1..=MAX_TTL).contains(&ttl)
            || u64::from(ttl) <= age
            || ip.is_ipv4() != (kind == 1)
            || !allowed_address(ip)
        {
            return Err(bad());
        }
        out.extend([0xc0, 12, 0, kind, 0, 1]);
        out.extend((ttl - age as u32).to_be_bytes());
        match ip {
            IpAddr::V4(a) => {
                out.extend([0, 4]);
                out.extend(a.octets())
            }
            IpAddr::V6(a) => {
                out.extend([0, 16]);
                out.extend(a.octets())
            }
        }
    }
    if out.len() > MAX_PACKET {
        return Err(bad());
    }
    for &(ip, ttl) in answers {
        // Keep the existing connection grace period anchored to the request.
        // It never authorizes a new grant for an already expired answer.
        let deadline = started
            .checked_add(Duration::from_secs(u64::from(ttl) + 30))
            .ok_or_else(bad)?;
        grant(ip, deadline)?;
    }
    Ok(out)
}

type BootClock = fn() -> Result<Duration>;
struct AnswerSet {
    started: Duration,
    addresses: Vec<(IpAddr, u32)>,
}

/// The application supplies the private worker channel. Each lookup gets
/// only one connected UDP descriptor with kernel-enforced I/O timeouts.
pub type Resolver = Arc<dyn Fn(&[u8], UdpSocket) -> Result<Vec<u8>> + Send + Sync>;
pub const MAX_RESPONSE: usize = 1 + MAX_ADDRESSES * (4 + 16);

/// Runs inside the confined process. No wire-format answer crosses back
/// to the caller, only a bounded sequence of TTL and address bytes.
pub fn worker_query(query: &[u8], mut socket: std::fs::File) -> Result<Vec<u8>> {
    let (_, kind) = question(query)?;
    if socket.write(query)? != query.len() {
        return Err(bad());
    }
    let mut buf = [0; MAX_PACKET + 1];
    let n = socket.read(&mut buf)?;
    let mut records = vec![kind as u8];
    for (ip, ttl) in wire::upstream(query, buf.get(..n).ok_or_else(bad)?)? {
        records.extend(ttl.to_be_bytes());
        match ip {
            IpAddr::V4(a) => records.extend(a.octets()),
            IpAddr::V6(a) => records.extend(a.octets()),
        }
    }
    Ok(records)
}

fn checked_records(kind: u8, records: &[u8]) -> Result<Vec<(IpAddr, u32)>> {
    let records = records.strip_prefix(&[kind]).ok_or_else(bad)?;
    let width = match kind {
        1 => 8,
        28 => 20,
        _ => return Err(bad()),
    };
    if records.len() > width * MAX_ADDRESSES || !records.len().is_multiple_of(width) {
        return Err(bad());
    }
    let mut result = Vec::new();
    for entry in records.chunks_exact(width) {
        let (ttl, octets) = entry.split_at_checked(4).ok_or_else(bad)?;
        let ttl = u32::from_be_bytes(ttl.try_into().map_err(|_| bad())?);
        let ip = if kind == 1 {
            IpAddr::from(<[u8; 4]>::try_from(octets).map_err(|_| bad())?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(octets).map_err(|_| bad())?)
        };
        if !(1..=MAX_TTL).contains(&ttl)
            || !allowed_address(ip)
            || result.first().is_some_and(|&(_, previous)| ttl != previous)
        {
            return Err(bad());
        }
        result.push((ip, ttl));
    }
    Ok(result)
}

fn encode_question_suffix(name: &str, kind: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 6);
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0, 0, kind as u8, 0, 1]);
    out
}

#[derive(Clone)]
struct AllowList {
    exact: BTreeSet<Vec<u8>>,
    suffixes: Vec<String>,
}

impl AllowList {
    fn build(names: &[&str]) -> Result<Self> {
        let mut exact_names = Vec::new();
        let mut suffixes = Vec::new();
        for &entry in names {
            if !valid_domain_rule(entry) {
                return Err(bad());
            }
            if let Some(apex) = entry.strip_prefix("*.") {
                if !suffixes.iter().any(|existing: &String| existing == apex) {
                    suffixes.push(apex.to_owned());
                }
            } else {
                exact_names.push(entry);
            }
        }
        Ok(Self {
            exact: templates(&exact_names),
            suffixes,
        })
    }

    fn approve(&self, packet: &[u8]) -> Result<Vec<u8>> {
        if let Ok(exact) = approved(packet, &self.exact) {
            return Ok(exact.to_vec());
        }
        if self.suffixes.is_empty() {
            return Err(bad());
        }
        let (name, kind) = question(packet)?;
        if self.suffixes.iter().any(|apex| {
            name.strip_suffix(apex.as_str())
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() >= 2)
        }) {
            Ok(encode_question_suffix(&name, kind))
        } else {
            Err(bad())
        }
    }
}

fn templates(names: &[&str]) -> BTreeSet<Vec<u8>> {
    let mut allow = BTreeSet::new();
    for name in names {
        let mut labels = Vec::new();
        for label in name.split('.') {
            labels.push(label.len() as u8);
            labels.extend(label.bytes());
        }
        for kind in [1, 28] {
            let mut suffix = labels.clone();
            suffix.extend([0, 0, kind, 0, 1]);
            allow.insert(suffix);
        }
    }
    allow
}

fn approved<'a>(packet: &[u8], allow: &'a BTreeSet<Vec<u8>>) -> Result<&'a [u8]> {
    if packet.len() > MAX_PACKET
        || !matches!(packet.get(2..12), Some([0 | 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
    {
        return Err(bad());
    }
    // A label length is <= 63. ASCII case folding therefore changes only
    // label characters in any packet that can match a template.
    let suffix = packet.get(12..).ok_or_else(bad)?.to_ascii_lowercase();
    allow.get(&suffix).map(Vec::as_slice).ok_or_else(bad)
}

fn ipv6_disabled_error(err: &io::Error) -> bool {
    // Linux asm-generic errno values (x86_64, aarch64, riscv64, powerpc64):
    // EPROTONOSUPPORT = 93, EAFNOSUPPORT = 97, EADDRNOTAVAIL = 99.
    err.kind() == io::ErrorKind::AddrNotAvailable
        || matches!(err.raw_os_error(), Some(93 | 97 | 99))
}

fn parse_resolv_conf_all(contents: &str) -> Vec<SocketAddr> {
    let stub_self = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 54));
    let mut servers = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw) = parts.next() else {
            continue;
        };
        let Ok(ip) = raw.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() || ip.is_multicast() || ip == stub_self {
            continue;
        }
        let addr = SocketAddr::new(ip, 53);
        if !servers.contains(&addr) {
            servers.push(addr);
        }
        if servers.len() >= 8 {
            break;
        }
    }
    servers
}

#[cfg(test)]
fn parse_resolv_conf(contents: &str) -> Option<SocketAddr> {
    parse_resolv_conf_all(contents).into_iter().next()
}

fn upstream_nameservers() -> Vec<SocketAddr> {
    let fallback = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 53)), 53);
    let Ok(file) = std::fs::File::open("/etc/resolv.conf") else {
        return vec![fallback];
    };
    let mut text = String::new();
    if file.take(65536).read_to_string(&mut text).is_err() {
        return vec![fallback];
    }
    let servers = parse_resolv_conf_all(&text);
    if servers.is_empty() {
        vec![fallback]
    } else {
        servers
    }
}

fn connect_upstream(servers: &[SocketAddr]) -> Result<UdpSocket> {
    let mut last_err = None;
    for &upstream in servers {
        let bind_addr = match upstream {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => {
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
            }
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)
            }
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        };
        match UdpSocket::bind(bind_addr).and_then(|socket| {
            socket.connect(upstream)?;
            Ok(socket)
        }) {
            Ok(socket) => return Ok(socket),
            Err(err) if upstream.is_ipv6() && ipv6_disabled_error(&err) => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(bad))
}

fn resolve(suffix: &[u8], clock: BootClock, worker: &Resolver) -> Result<AnswerSet> {
    let [.., 0, kind @ (1 | 28), 0, 1] = suffix else {
        return Err(bad());
    };
    let servers = upstream_nameservers();
    let socket = connect_upstream(&servers)?;
    socket.set_read_timeout(Some(Duration::from_millis(400)))?;
    socket.set_write_timeout(Some(Duration::from_millis(100)))?;
    let mut id = [0; 2];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    let mut query = id.to_vec();
    query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(suffix);
    let started = clock()?;
    let records = worker(&query, socket)?;
    if clock()?.checked_sub(started).ok_or_else(bad)? > Duration::from_secs(2) {
        return Err(bad());
    }
    Ok(AnswerSet {
        started,
        addresses: checked_records(*kind, &records)?,
    })
}

const BATCH: usize = 8;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct PollStats {
    pub processed: u32,
    pub denied: u32,
    /// Transport errors can occur for either a positive or a refused reply.
    pub send_failures: u32,
}

enum Dest {
    Udp(SocketAddr),
    Tcp(TcpStream),
}
struct Response {
    packet: Vec<u8>,
    dest: Dest,
    answers: Result<AnswerSet>,
}
fn bind_sockets<V4, V6, F, G>(mut bind_v4: F, mut bind_v6: G) -> Result<(V4, Option<V6>)>
where
    F: FnMut() -> io::Result<(V4, u16)>,
    G: FnMut(u16) -> io::Result<V6>,
{
    for _ in 0..16 {
        let Ok((v4, port)) = bind_v4() else {
            continue;
        };
        match bind_v6(port) {
            Ok(v6) => return Ok((v4, Some(v6))),
            Err(err) if ipv6_disabled_error(&err) => {
                // Only fall back to IPv4-only when kernel IPv6 / [::1] itself is
                // unavailable (e.g. ipv6.disable=1). Never fall back on EADDRINUSE
                // or EACCES, which could redirect zone IPv6 DNS to an unowned port.
                return Ok((v4, None));
            }
            Err(_) => continue,
        }
    }
    Err(io::Error::other("job resolver unavailable"))
}

pub struct Stub {
    pub zone: u32,
    udp: UdpSocket,
    udp6: Option<UdpSocket>,
    notify_tx: UnixDatagram,
    notify_rx: UnixDatagram,
    queue: Receiver<Response>,
    clock: BootClock,
    _lifetime: Arc<()>,
}
impl Stub {
    /// The clock must yield Linux CLOCK_BOOTTIME, matching the kernel grant map.
    pub fn open(zone: u32, names: &[&str], clock: BootClock, worker: Resolver) -> Result<Self> {
        if zone == 0
            || names.is_empty()
            || names.len() > 64
            || !names.iter().all(|n| valid_domain_rule(n))
        {
            return Err(bad());
        }
        let allow = AllowList::build(names)?;
        // Reserve the same ephemeral port across active address families before
        // registering a zone. Never redirect a job to an unowned listener.
        let ((udp, tcp), v6) = bind_sockets(
            || {
                let udp = UdpSocket::bind("127.0.0.54:0")?;
                let addr = udp.local_addr()?;
                let tcp = TcpListener::bind(addr)?;
                Ok(((udp, tcp), addr.port()))
            },
            |port| {
                let addr6 = (std::net::Ipv6Addr::LOCALHOST, port);
                let udp6 = UdpSocket::bind(addr6)?;
                let tcp6 = TcpListener::bind(addr6)?;
                Ok((udp6, tcp6))
            },
        )?;
        let (sender, queue) = mpsc::sync_channel(BATCH);
        let (notify_tx, notify_rx) = UnixDatagram::pair()?;
        notify_tx.set_nonblocking(true)?;
        notify_rx.set_nonblocking(true)?;
        let lifetime = Arc::new(());
        let spawn_listener = |socket: &UdpSocket, listener: TcpListener| -> Result<()> {
            socket.set_read_timeout(Some(Duration::from_millis(20)))?;
            socket.set_write_timeout(Some(Duration::from_millis(1)))?;
            listener.set_nonblocking(true)?;
            let socket = socket.try_clone()?;
            let wake = notify_tx.try_clone()?;
            let active = Arc::downgrade(&lifetime);
            let tx = sender.clone();
            let names = allow.clone();
            let worker = worker.clone();
            std::thread::Builder::new()
                .name("zone-dns".into())
                .spawn(move || listen(socket, listener, names, tx, wake, active, clock, worker))?;
            Ok(())
        };
        spawn_listener(&udp, tcp)?;
        let udp6 = if let Some((udp6, tcp6)) = v6 {
            spawn_listener(&udp6, tcp6)?;
            Some(udp6)
        } else {
            None
        };
        Ok(Self {
            zone,
            udp,
            udp6,
            notify_tx,
            notify_rx,
            queue,
            clock,
            _lifetime: lifetime,
        })
    }
    pub fn port(&self) -> Result<u16> {
        Ok(self.udp.local_addr()?.port())
    }
    /// Event-driven readiness descriptor signaled whenever a DNS response is
    /// queued for grant + reply, eliminating 50 Hz idle polling in hearthd.
    pub fn wait_fd(&self) -> BorrowedFd<'_> {
        self.notify_rx.as_fd()
    }
    /// Drain up to eight queued replies. Report transport errors separately
    /// from refusals so one failed send does not discard the rest of the batch.
    /// The grant callback receives an absolute CLOCK_BOOTTIME deadline.
    pub fn poll(&self, grant: impl FnMut(IpAddr, Duration) -> Result<()>) -> Result<PollStats> {
        let mut sink = [0u8; 64];
        while self.notify_rx.recv(&mut sink).is_ok() {}
        let stats = drain(&self.queue, self.clock, grant, |dest, answer| {
            match dest {
                Dest::Udp(addr) => {
                    let socket = if addr.is_ipv6() {
                        self.udp6
                            .as_ref()
                            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?
                    } else {
                        &self.udp
                    };
                    if socket.send_to(answer, addr)? != answer.len() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                }
                Dest::Tcp(mut stream) => {
                    stream.set_nonblocking(true)?;
                    let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(answer);
                    stream.write_all(&framed)?;
                }
            }
            Ok(())
        })?;
        // If we drained a full batch, re-arm the wakeup descriptor so the event
        // loop drains any remaining queued responses immediately on the next cycle.
        if stats.processed as usize >= BATCH {
            let _ = self.notify_tx.send(&[1]);
        }
        Ok(stats)
    }
}

fn drain(
    queue: &Receiver<Response>,
    clock: BootClock,
    mut grant: impl FnMut(IpAddr, Duration) -> Result<()>,
    mut send: impl FnMut(Dest, &[u8]) -> Result<()>,
) -> Result<PollStats> {
    let mut stats = PollStats::default();
    for _ in 0..BATCH {
        let Response {
            packet,
            dest,
            answers,
        } = match queue.try_recv() {
            Ok(response) => response,
            Err(TryRecvError::Disconnected) if stats.processed == 0 => {
                return Err(io::ErrorKind::BrokenPipe.into())
            }
            Err(_) => break,
        };
        stats.processed += 1;
        let answer = match answers
            .and_then(|a| reply(&packet, &a.addresses, a.started, clock()?, &mut grant))
        {
            Ok(answer) => answer,
            Err(_) => {
                stats.denied += 1;
                let Some(id) = packet.get(..2) else { continue };
                let mut refused = id.to_vec();
                refused.extend([0x81, 0x85, 0, 0, 0, 0, 0, 0, 0, 0]);
                refused
            }
        };
        if send(dest, &answer).is_err() {
            stats.send_failures += 1;
        }
    }
    Ok(stats)
}

fn try_tcp(tcp: &TcpListener, buf: &mut [u8]) -> Option<Result<(usize, Dest)>> {
    let (mut client, _) = tcp.accept().ok()?;
    let mut len = [0; 2];
    if client
        .set_read_timeout(Some(Duration::from_millis(150)))
        .is_err()
        || client.read_exact(&mut len).is_err()
    {
        return Some(Err(bad()));
    }
    let n = usize::from(u16::from_be_bytes(len));
    let Some(body) = buf.get_mut(..n) else {
        return Some(Err(bad()));
    };
    if n > MAX_PACKET || client.read_exact(body).is_err() {
        return Some(Err(bad()));
    }
    Some(Ok((n, Dest::Tcp(client))))
}

fn try_udp_nonblocking(udp: &UdpSocket, buf: &mut [u8]) -> Option<(usize, Dest)> {
    let _ = udp.set_nonblocking(true);
    let result = udp
        .recv_from(buf)
        .ok()
        .map(|(n, addr)| (n, Dest::Udp(addr)));
    let _ = udp.set_nonblocking(false);
    result
}

#[allow(clippy::too_many_arguments)]
fn listen(
    udp: UdpSocket,
    tcp: TcpListener,
    allow: AllowList,
    tx: SyncSender<Response>,
    wake: UnixDatagram,
    active: Weak<()>,
    clock: BootClock,
    worker: Resolver,
) {
    // Alternate transport priority after every accepted TCP connection (even
    // malformed or timed-out ones) so a TCP connection flood inside a zone
    // cannot starve UDP DNS resolution.
    let mut prefer_udp = false;
    while active.strong_count() != 0 {
        let mut buf = [0; MAX_PACKET + 1];
        let request = if prefer_udp {
            prefer_udp = false;
            if let Some(udp_req) = try_udp_nonblocking(&udp, &mut buf) {
                Some(udp_req)
            } else if let Some(tcp_res) = try_tcp(&tcp, &mut buf) {
                prefer_udp = true;
                tcp_res.ok()
            } else {
                udp.recv_from(&mut buf)
                    .ok()
                    .map(|(n, addr)| (n, Dest::Udp(addr)))
            }
        } else if let Some(tcp_res) = try_tcp(&tcp, &mut buf) {
            prefer_udp = true;
            tcp_res.ok()
        } else {
            udp.recv_from(&mut buf)
                .ok()
                .map(|(n, addr)| (n, Dest::Udp(addr)))
        };
        let Some((n, dest)) = request else {
            continue;
        };
        if n < 12 {
            continue;
        }
        let Some(packet) = buf.get(..n) else { continue };
        let packet = packet.to_vec();
        let answers = allow
            .approve(&packet)
            .and_then(|suffix| resolve(&suffix, clock, &worker));
        if tx
            .send(Response {
                packet,
                dest,
                answers,
            })
            .is_err()
        {
            break;
        }
        let _ = wake.send(&[1]);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod suffix_tests {
    use super::*;

    fn query_packet(name: &str, kind: u16) -> Vec<u8> {
        let mut pkt = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0, 0, kind as u8, 0, 1]);
        pkt
    }

    #[test]
    fn wildcard_suffix_rules_validate_and_match_subdomains_only() -> Result<()> {
        for ok in [
            "*.crates.io",
            "*.github.com",
            "*.githubusercontent.com",
            "*.npmjs.org",
            "*.pypi.org",
            "*.pythonhosted.org",
            "*.anthropic.com",
            "*.openai.com",
            "*.googleapis.com",
            "*.example.co.uk",
            "myorg.github.io",
        ] {
            assert!(valid_domain_rule(ok), "expected valid rule: {ok}");
        }
        for bad_rule in [
            "*",
            "*.",
            "*.com",
            "*.local",
            "*.localhost",
            "*.internal",
            "*.onion",
            "*.dns.google",
            "*.cloudflare-dns.com",
            "*.*.crates.io",
            "foo.*.crates.io",
            "*.1.2.3.4",
            "*.CRATES.IO",
            "*.co.uk",
            "*.org.uk",
            "*.ac.uk",
            "*.gov.uk",
            "*.com.au",
            "*.net.au",
            "*.org.au",
            "*.co.jp",
            "*.ne.jp",
            "*.or.jp",
            "*.com.br",
            "*.com.cn",
            "*.co.in",
            "*.co.nz",
            "*.co.za",
            "*.github.io",
            "*.gitlab.io",
            "*.pages.dev",
            "*.vercel.app",
            "*.netlify.app",
            "*.workers.dev",
            "*.appspot.com",
            "*.herokuapp.com",
            "*.cloudfront.net",
            "*.amazonaws.com",
            "*.azurewebsites.net",
            "*.storage.googleapis.com",
        ] {
            assert!(!valid_domain_rule(bad_rule), "expected rejected rule: {bad_rule}");
        }

        assert!(domain_matches_rule("index.crates.io", "*.crates.io"));
        assert!(domain_matches_rule("static.a.crates.io", "*.crates.io"));
        assert!(!domain_matches_rule("crates.io", "*.crates.io"));
        assert!(!domain_matches_rule("evilcrates.io", "*.crates.io"));
        assert!(!domain_matches_rule("crates.io.evil.com", "*.crates.io"));
        assert!(domain_matches_rule("crates.io", "crates.io"));
        assert!(!domain_matches_rule("dns.google.com", "*.google.com"));

        let allow = AllowList::build(&["crates.io", "*.crates.io", "*.github.com", "*.google.com"])?;
        let q1 = query_packet("INDEX.Crates.IO", 1);
        assert_eq!(allow.approve(&q1)?, encode_question_suffix("index.crates.io", 1));
        let q2 = query_packet("api.v2.github.com", 28);
        assert_eq!(allow.approve(&q2)?, encode_question_suffix("api.v2.github.com", 28));
        // Bare apex only matches when explicitly listed (crates.io yes, github.com no).
        assert!(allow.approve(&query_packet("crates.io", 1)).is_ok());
        assert!(allow.approve(&query_packet("github.com", 1)).is_err());
        // Suffix boundary & DoH blocklist remain strictly enforced.
        assert!(allow.approve(&query_packet("evilcrates.io", 1)).is_err());
        assert!(allow.approve(&query_packet("dns.google.com", 1)).is_err());
        assert!(allow.approve(&query_packet("sub.dns.google.com", 1)).is_err());
        assert!(allow.approve(&query_packet("api.localhost", 1)).is_err());
        Ok(())
    }

    #[test]
    fn preset_allowlists_are_valid_and_within_stub_capacity() -> Result<()> {
        let dev = dev_default_domains();
        let agent = agent_default_domains();
        assert!(!dev.is_empty() && dev.len() <= 64);
        assert!(!agent.is_empty() && agent.len() < dev.len());
        assert!(dev.iter().all(|d| valid_domain_rule(d)));
        assert!(agent.iter().all(|d| valid_domain_rule(d)));
        let dev_list = AllowList::build(dev)?;
        assert!(dev_list.approve(&query_packet("index.crates.io", 1)).is_ok());
        assert!(dev_list.approve(&query_packet("objects.githubusercontent.com", 1)).is_ok());
        assert!(dev_list.approve(&query_packet("registry.npmjs.org", 1)).is_ok());
        assert!(dev_list.approve(&query_packet("files.pythonhosted.org", 28)).is_ok());
        assert!(dev_list.approve(&query_packet("api.anthropic.com", 1)).is_ok());
        assert!(dev_list.approve(&query_packet("evil.example.com", 1)).is_err());
        let agent_list = AllowList::build(agent)?;
        assert!(agent_list.approve(&query_packet("api.anthropic.com", 1)).is_ok());
        assert!(agent_list.approve(&query_packet("api.openai.com", 1)).is_ok());
        assert!(agent_list.approve(&query_packet("index.crates.io", 1)).is_err());
        Ok(())
    }
}

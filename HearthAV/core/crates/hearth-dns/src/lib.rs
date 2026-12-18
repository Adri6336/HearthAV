// SPDX-License-Identifier: GPL-2.0-only
//! One loopback socket pair per admin-created scope. Only reconstruct an exact,
//! configured question. Never pass an agent's original packet to a resolver.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod wire;

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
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
            "cloudflare-dns.com",
            "dns.quad9.net",
            "dns.adguard.com",
            "doh.opendns.com",
        ]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}
fn resolver(ip: IpAddr) -> bool {
    const PUBLIC_DNS: [&str; 14] = [
        "1.1.1.1",
        "1.0.0.1",
        "8.8.4.4",
        "8.8.8.8",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
    ];
    PUBLIC_DNS
        .iter()
        .any(|s| s.parse().ok() == Some(ip.to_canonical()))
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
    mut grant: impl FnMut(IpAddr, u32) -> Result<()>,
) -> Result<Vec<u8>> {
    let (_, kind) = question(q)?;
    if answers.len() > MAX_ADDRESSES {
        return Err(bad());
    }
    let mut out = q.get(..2).ok_or_else(bad)?.to_vec();
    out.extend([0x81, 0x80, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0]);
    out.extend(q.get(12..).ok_or_else(bad)?);
    for &(ip, ttl) in answers {
        if !(1..=MAX_TTL).contains(&ttl) || ip.is_ipv4() != (kind == 1) || !allowed_address(ip) {
            return Err(bad());
        }
        out.extend([0xc0, 12, 0, kind as u8, 0, 1]);
        out.extend(ttl.to_be_bytes());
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
        grant(ip, ttl + 30)?;
    }
    Ok(out)
}

fn resolve(name: &str, kind: u16) -> Result<Vec<(IpAddr, u32)>> {
    // Connected UDP only to the local OS resolver. Random ephemeral source port
    // and transaction ID. Aliases must be resolved within this one exchange.
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect("127.0.0.53:53")?;
    socket.set_read_timeout(Some(Duration::from_millis(400)))?;
    let mut id = [0; 2];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    let mut query = id.to_vec();
    query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend(label.bytes());
    }
    query.extend([0, 0, kind as u8, 0, 1]);
    socket.send(&query)?;
    let mut buf = [0; MAX_PACKET + 1];
    let n = socket.recv(&mut buf)?;
    wire::upstream(&query, buf.get(..n).ok_or_else(bad)?)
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
    answers: Result<Vec<(IpAddr, u32)>>,
}
pub struct Stub {
    pub zone: u32,
    udp: UdpSocket,
    udp6: UdpSocket,
    queue: Receiver<Response>,
    _lifetime: Arc<()>,
}
impl Stub {
    pub fn open(zone: u32, names: &[&str]) -> Result<Self> {
        if zone == 0 || names.is_empty() || names.len() > 64 || !names.iter().all(|n| valid(n)) {
            return Err(bad());
        }
        let allow = names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        // Reserve the same ephemeral port for all four sockets before
        // registering a zone. Never redirect a job to an unowned listener.
        let (udp, tcp, udp6, tcp6) = (0..16)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.54:0").ok()?;
                let addr = udp.local_addr().ok()?;
                let addr6 = (std::net::Ipv6Addr::LOCALHOST, addr.port());
                Some((
                    udp,
                    TcpListener::bind(addr).ok()?,
                    UdpSocket::bind(addr6).ok()?,
                    TcpListener::bind(addr6).ok()?,
                ))
            })
            .ok_or_else(|| io::Error::other("dual-stack job resolver unavailable"))?;
        let (sender, queue) = mpsc::sync_channel(BATCH);
        let lifetime = Arc::new(());
        for (socket, listener) in [(&udp, tcp), (&udp6, tcp6)] {
            socket.set_read_timeout(Some(Duration::from_millis(20)))?;
            socket.set_write_timeout(Some(Duration::from_millis(1)))?;
            listener.set_nonblocking(true)?;
            let socket = socket.try_clone()?;
            let active = Arc::downgrade(&lifetime);
            let tx = sender.clone();
            let names = allow.clone();
            std::thread::Builder::new()
                .name("zone-dns".into())
                .spawn(move || listen(socket, listener, names, tx, active))?;
        }
        Ok(Self {
            zone,
            udp,
            udp6,
            queue,
            _lifetime: lifetime,
        })
    }
    pub fn port(&self) -> Result<u16> {
        Ok(self.udp.local_addr()?.port())
    }
    /// Drain up to eight queued replies. Report transport errors separately
    /// from refusals so one failed send does not discard the rest of the batch.
    pub fn poll(&self, grant: impl FnMut(IpAddr, u32) -> Result<()>) -> Result<PollStats> {
        drain(&self.queue, grant, |dest, answer| {
            match dest {
                Dest::Udp(addr) => {
                    let socket = if addr.is_ipv6() {
                        &self.udp6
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
        })
    }
}

fn drain(
    queue: &Receiver<Response>,
    mut grant: impl FnMut(IpAddr, u32) -> Result<()>,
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
        let answer = match answers.and_then(|a| reply(&packet, &a, &mut grant)) {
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

fn listen(
    udp: UdpSocket,
    tcp: TcpListener,
    allow: BTreeSet<String>,
    tx: SyncSender<Response>,
    active: Weak<()>,
) {
    while active.strong_count() != 0 {
        let mut buf = [0; MAX_PACKET + 1];
        let (n, dest) = if let Ok((mut client, _)) = tcp.accept() {
            let mut len = [0; 2];
            if client
                .set_read_timeout(Some(Duration::from_millis(150)))
                .is_err()
                || client.read_exact(&mut len).is_err()
            {
                continue;
            }
            let n = usize::from(u16::from_be_bytes(len));
            let Some(body) = buf.get_mut(..n) else {
                continue;
            };
            if n > MAX_PACKET || client.read_exact(body).is_err() {
                continue;
            }
            (n, Dest::Tcp(client))
        } else if let Ok((n, addr)) = udp.recv_from(&mut buf) {
            (n, Dest::Udp(addr))
        } else {
            continue;
        };
        if n < 12 {
            continue;
        }
        let Some(packet) = buf.get(..n) else { continue };
        let packet = packet.to_vec();
        let answers = question(&packet).and_then(|(name, k)| {
            if allow.contains(&name) {
                resolve(&name, k)
            } else {
                Err(bad())
            }
        });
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
    }
}

#[cfg(test)]
mod tests;

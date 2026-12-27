// SPDX-License-Identifier: GPL-2.0-only
//! A single bounded wait covers both BPF lanes and every local listener.
use super::{Host, Listener};
use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd},
    time::Duration,
};

const FAST: Duration = Duration::from_millis(20);

pub(super) fn timeout(background: Duration, fast: bool) -> Duration {
    // Firewall rollback, tamper detection, DNS worker replies, half-sent
    // requests and a final loss check after a burst keep their original bound.
    if fast {
        background.min(FAST)
    } else {
        background
    }
}

#[derive(Default)]
pub(super) struct Ready {
    pub(super) control: bool,
    pub(super) feed: bool,
    firewall: bool,
    desktops: Vec<libc::pollfd>,
}

fn watch(fd: BorrowedFd<'_>) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

fn wait(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let millis = timeout.as_nanos().div_ceil(1_000_000).min(15_000) as i32;
    // SAFETY: all descriptors are borrowed from live objects for this call.
    // The kernel only updates revents in this contiguous pollfd array.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
        for f in fds.iter_mut() {
            f.revents = 0;
        }
    }
    if fds.iter().any(|f| f.revents & libc::POLLNVAL != 0) {
        return Err(io::Error::other("lost service descriptor"));
    }
    Ok(())
}

impl Ready {
    pub(super) fn poll(
        &mut self,
        host: &Host,
        control: &Listener,
        feed: &Listener,
        timeout: Duration,
    ) -> io::Result<()> {
        // Reuse the allocation. Rebuild the descriptor list each time, since
        // request() can replace a listening socket with a bounded pending peer.
        // An untrusted status or feed peer must not be able to keep a quiet
        // machine awake by filling the accept queue. After a client wakeup,
        // service further requests at the original 20 ms cadence until quiet.
        // Kernel events, root commands and busy 32-frame checks never wait.
        // Netfilter multicast can also be busy on a container host.
        // Local listeners share a 20 ms ceiling after any local wake.
        let repeated = self.feed || self.firewall || self.desktops.iter().any(|f| f.revents != 0);
        let fds = &mut self.desktops;
        fds.clear();
        for client in host.clients.values() {
            fds.push(watch(client.apps.wait_fd()));
            fds.push(watch(client.listener.wait_fd()));
            fds.push(watch(client.extended.wait_fd()));
            fds.push(watch(client.v3.wait_fd()));
            fds.push(watch(client.wall_cues.wait_fd()));
        }
        let clients = fds.len();
        fds.push(watch(feed.wait_fd()));
        let timeout = if let Some(fw) = &host.firewall {
            fds.push(watch(fw.wait_fd()));
            fw.wait_limit(timeout, FAST)
        } else {
            timeout
        };
        let admin = fds.len();
        fds.push(watch(control.wait_fd()));
        if let Some(p) = &host.plane {
            fds.extend(p.wait_fds().map(watch));
            fds.extend(p.wall_fd().map(watch));
            fds.extend(p.wall_xdp_fd().map(watch));
        }
        if let Some(fd) = host.gate.wait_fd() {
            fds.push(watch(fd));
        }
        for zone in host.zones.values() {
            if let Some(fd) = zone.wait_fd() {
                fds.push(watch(fd));
            }
        }
        if repeated && !timeout.is_zero() {
            let (local, critical) = fds.split_at_mut(admin);
            wait(critical, timeout.min(FAST))?;
            wait(local, Duration::ZERO)?;
        } else {
            wait(fds, timeout)?;
        }
        self.control = control.pending() || fds.get(admin).is_some_and(|f| f.revents != 0);
        self.firewall =
            host.firewall.is_some() && fds.get(clients + 1).is_some_and(|f| f.revents != 0);
        self.feed = feed.pending() || fds.get(clients).is_some_and(|f| f.revents != 0);
        fds.truncate(clients);
        Ok(())
    }

    pub(super) fn clients(&self) -> impl Iterator<Item = (bool, bool, bool, bool, bool)> + '_ {
        self.desktops
            .as_chunks::<5>()
            .0
            .iter()
            .map(|[apps, legacy, extended, v3, wall_cues]| {
                (
                    apps.revents != 0,
                    legacy.revents != 0,
                    extended.revents != 0,
                    v3.revents != 0,
                    wall_cues.revents != 0,
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsFd, unix::net::UnixDatagram};

    #[test]
    fn timer_bounds_survive_idle_and_busy_modes() {
        let idle = Duration::from_millis(250);
        let urgent = Duration::from_millis(3);
        assert_eq!(timeout(idle, false), idle);
        assert_eq!(timeout(idle, true), Duration::from_millis(20));
        for fast in [true, false] {
            assert_eq!(timeout(urgent, fast), urgent);
            assert!(timeout(Duration::ZERO, fast).is_zero());
        }
    }

    #[test]
    fn readiness_is_level_triggered_and_isolated_by_client() -> io::Result<()> {
        let (one, first) = UnixDatagram::pair()?;
        let (two, second) = UnixDatagram::pair()?;
        let (three, third) = UnixDatagram::pair()?;
        let (four, fourth) = UnixDatagram::pair()?;
        let (five, fifth) = UnixDatagram::pair()?;
        let mut ready = Ready {
            desktops: vec![
                watch(one.as_fd()),
                watch(first.as_fd()),
                watch(two.as_fd()),
                watch(second.as_fd()),
                watch(five.as_fd()),
                watch(four.as_fd()),
                watch(three.as_fd()),
                watch(third.as_fd()),
                watch(fourth.as_fd()),
                watch(fifth.as_fd()),
            ],
            ..Default::default()
        };
        first.send(b"a")?;
        three.send(b"b")?;
        second.send(b"v3")?;
        for _ in 0..2 {
            wait(&mut ready.desktops, Duration::ZERO)?;
            assert_eq!(
                ready.clients().collect::<Vec<_>>(),
                [
                    (true, false, true, false, false),
                    (false, false, true, false, false),
                ]
            );
        }
        one.recv(&mut [0; 1])?;
        third.recv(&mut [0; 1])?;
        two.recv(&mut [0; 2])?;
        one.send(b"c")?;
        two.send(b"d")?;
        fifth.send(b"cue")?;
        wait(&mut ready.desktops, Duration::ZERO)?;
        assert_eq!(
            ready.clients().collect::<Vec<_>>(),
            [
                (false, true, false, true, true),
                (false, false, false, false, false),
            ]
        );
        first.recv(&mut [0; 1])?;
        second.recv(&mut [0; 1])?;
        five.recv(&mut [0; 3])?;
        wait(&mut ready.desktops, Duration::ZERO)?;
        assert!(ready
            .clients()
            .all(|r| r == (false, false, false, false, false)));
        Ok(())
    }
}

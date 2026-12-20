// SPDX-License-Identifier: GPL-2.0-only
//! Local profile continuity, for aggregate diagnostics only. A change can
//! reflect different server configuration, proxies, or a software update.
//! None of these counters enter the evidence, response or desktop hints.
use crate::{
    identity::{Actor, Subject},
    recent,
    slots::Slots,
    Stats,
};
use hearth_abi::{WallSample, SECOND};
use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
};

const WINDOW: u64 = 600 * SECOND;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum Kind {
    Tls,
    Ssh,
}

#[derive(PartialEq, Eq, Hash)]
struct Peer {
    subject: Subject,
    remote: IpAddr,
    port: u16,
    ingress: bool,
    kind: Kind,
}

#[derive(Default)]
struct Mark {
    ts: u64,
    cookie: u64,
    digest: u64,
}

#[derive(Default)]
pub(super) struct Profiles {
    salt: RandomState,
    marks: Slots<Peer, Mark, 1024>,
}

impl Profiles {
    pub fn record(
        &mut self,
        a: Actor,
        sample: &WallSample,
        kind: Kind,
        profile: &[u8],
        stats: &mut Stats,
    ) {
        if !a.attributed {
            return;
        }
        let key = Peer {
            subject: Subject::for_sample(a, sample),
            remote: sample.remote,
            port: sample.port,
            ingress: sample.ingress,
            kind,
        };
        let Some(last) = self
            .marks
            .entry(key, &mut stats.state_evictions, Mark::default)
        else {
            return;
        };
        if sample.ts <= last.ts || sample.cookie == last.cookie {
            return;
        }
        // Salt digests per generation. Never persist stable client or
        // server fingerprints, let alone the names and bytes behind them.
        let digest = self.salt.hash_one(profile);
        if recent(sample.ts, last.ts, WINDOW) && last.digest != digest {
            let count = match kind {
                Kind::Tls => &mut stats.tls_profile_changes,
                Kind::Ssh => &mut stats.ssh_profile_changes,
            };
            *count = count.saturating_add(1);
        }
        *last = Mark {
            ts: sample.ts,
            cookie: sample.cookie,
            digest,
        };
    }

    pub fn expire(&mut self, now: u64) {
        self.marks
            .retain(|mark| now.saturating_sub(mark.ts) <= WINDOW);
    }

    pub fn clear(&mut self) {
        self.marks.clear();
        self.salt = RandomState::new();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.marks.bytes()
    }
}

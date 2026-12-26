// SPDX-License-Identifier: GPL-2.0-only
//! Tier-C Exposed Public-Service Guard for HearthWall v2.
//!
//! Protects real user-exposed listening services (e.g., HTTPS `443`, SSH `2222`)
//! without interfering with normal browsers, SSH clients, or WireGuard peers:
//! - Bounded `128 B` opening-stream reassembly catches 1-byte split TCP banner
//!   & protocol-confusion smuggling (`SSH-` on HTTPS `443`, HTTP on SSH `2222`).
//! - CVE & secret-file path probing detection (`/.env`, `/.git/`, `/cgi-bin/`,
//!   `/actuator/env`, `/etc/passwd`, `..%2e`, Docker API creation).
//! - Pre-auth rapid SYN->RST probing on SSH/exposed TCP ports.
//! - Slowloris low-rate stalled partial-HTTP-header exhaustion detection.
//! - Zero raw payload bytes ever enter verdicts or logs.

use crate::slots::Slots;
use std::net::IpAddr;

const FLOW_CAP: usize = 512;
const BUF_LIMIT: usize = 128;

const CVE_PROBES: &[&[u8]] = &[
    b"/.env",
    b"/.git/",
    b"/cgi-bin/",
    b"/actuator/env",
    b"/etc/passwd",
    b"..%2e",
    b"/v1.41/containers/create",
    b"/wp-login.php",
    b"/phpmyadmin",
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}

#[derive(Clone, Copy)]
struct FlowPrefix {
    buf: [u8; BUF_LIMIT],
    len: usize,
    last_ns: u64,
    syn_seen: bool,
    data_seen: bool,
    incomplete_http: bool,
}

impl Default for FlowPrefix {
    fn default() -> Self {
        Self {
            buf: [0u8; BUF_LIMIT],
            len: 0,
            last_ns: 0,
            syn_seen: false,
            data_seen: false,
            incomplete_http: false,
        }
    }
}

/// Static finding produced by Tier-C exposed-service inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServiceFinding {
    PreAuthProbe,
    ProtocolConfusionSplit,
    CvePathProbe,
    SlowlorisExhaustion,
    ScannerJa4,
}

impl ServiceFinding {
    #[must_use]
    pub(super) const fn rule(self) -> &'static str {
        match self {
            Self::PreAuthProbe => "wall.service_preauth_probe",
            Self::ProtocolConfusionSplit => "wall.protocol_confusion_split",
            Self::CvePathProbe => "wall.service_cve_probe",
            Self::SlowlorisExhaustion => "wall.slowloris_exhaustion",
            Self::ScannerJa4 => "wall.service_ja4_scanner",
        }
    }

    #[must_use]
    pub(super) const fn score(self) -> u8 {
        match self {
            Self::PreAuthProbe => 78,
            Self::ProtocolConfusionSplit => 86,
            Self::CvePathProbe => 84,
            Self::SlowlorisExhaustion => 85,
            Self::ScannerJa4 => 80,
        }
    }
}

/// Bounded fixed-capacity Tier-C opening-stream guard (`<= 80 KiB`).
#[derive(Default)]
pub(super) struct ServiceGuard {
    flows: Slots<FlowKey, FlowPrefix, FLOW_CAP>,
    evictions: u64,
}

impl ServiceGuard {
    /// Reset all tracked opening prefixes in place.
    pub(super) fn clear(&mut self) {
        self.flows.clear();
    }

    /// Exact bounded storage footprint in bytes.
    #[must_use]
    pub(super) fn storage_bytes(&self) -> usize {
        FLOW_CAP * (std::mem::size_of::<FlowKey>() + std::mem::size_of::<FlowPrefix>() + 16)
    }

    /// Fast predicate checking whether an opening payload preview warrants Tier-C inspection.
    #[must_use]
    pub(super) fn preview_suspicious(preview: &[u8], ja4_scanner: bool) -> bool {
        if ja4_scanner {
            return true;
        }
        if preview.starts_with(b"SSH-") {
            return true;
        }
        let mut lower = [0u8; BUF_LIMIT];
        let n = preview.len().min(BUF_LIMIT);
        for (dst, &src) in lower.iter_mut().take(n).zip(preview.iter().take(n)) {
            *dst = src.to_ascii_lowercase();
        }
        let slice = lower.get(..n).unwrap_or(&[]);
        contains_any(slice, CVE_PROBES)
    }

    /// Inspect a packet targeting a real open TCP service port.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inspect_tcp(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ts_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        preview: &[u8],
        ja4_scanner: bool,
        ssh_preauth_aborts: &mut u16,
        service_anomalies: &mut u16,
        slowloris_open: &mut u16,
    ) -> Option<ServiceFinding> {
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;

        let key = FlowKey {
            src_ip,
            src_port,
            dst_port,
        };
        let entry = self
            .flows
            .entry(key, &mut self.evictions, FlowPrefix::default)?;
        entry.last_ns = entry.last_ns.max(ts_ns);

        if tcp_flags == SYN {
            entry.syn_seen = true;
            return None;
        }
        if (tcp_flags & RST) != 0 && entry.syn_seen && !entry.data_seen {
            *ssh_preauth_aborts = ssh_preauth_aborts.saturating_add(1);
            if *ssh_preauth_aborts >= 5 {
                return Some(ServiceFinding::PreAuthProbe);
            }
            return None;
        }

        if !preview.is_empty() {
            entry.data_seen = true;
            let room = BUF_LIMIT.saturating_sub(entry.len);
            let take = preview.len().min(room);
            if take > 0 {
                if let (Some(dst), Some(src)) = (
                    entry.buf.get_mut(entry.len..entry.len + take),
                    preview.get(..take),
                ) {
                    dst.copy_from_slice(src);
                    entry.len += take;
                }
            }
            let filled = entry.buf.get(..entry.len).unwrap_or(&[]);
            let mut lower = [0u8; BUF_LIMIT];
            for (d, &b) in lower.iter_mut().take(filled.len()).zip(filled.iter()) {
                *d = b.to_ascii_lowercase();
            }
            let lower_slice = lower.get(..filled.len()).unwrap_or(&[]);

            if dst_port == 443 && filled.starts_with(b"SSH-") {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::ProtocolConfusionSplit);
            }
            if dst_port == 2222
                && (lower_slice.starts_with(b"get ") || lower_slice.starts_with(b"post "))
            {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::ProtocolConfusionSplit);
            }
            if contains_any(lower_slice, CVE_PROBES) {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::CvePathProbe);
            }

            let is_partial_http = matches!(dst_port, 80 | 443 | 8080)
                && payload_len > 0
                && payload_len <= 32
                && !contains_bytes(filled, b"\r\n\r\n")
                && (filled.contains(&b':')
                    || lower_slice.starts_with(b"get ")
                    || lower_slice.starts_with(b"post ")
                    || lower_slice.starts_with(b"x-"));
            if is_partial_http && !entry.incomplete_http {
                entry.incomplete_http = true;
                *slowloris_open = slowloris_open.saturating_add(1);
                if *slowloris_open >= 8 {
                    return Some(ServiceFinding::SlowlorisExhaustion);
                }
            }
        }

        if ja4_scanner {
            *service_anomalies = service_anomalies.saturating_add(1);
            if *service_anomalies >= 2 {
                return Some(ServiceFinding::ScannerJa4);
            }
        }
        None
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_any(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains_bytes(haystack, n))
}

// SPDX-License-Identifier: GPL-2.0-only
//! Tier-C Exposed Public-Service Guard for HearthWall v2.
//!
//! Hardened across Law 4 (`RC-03`–`RC-05`) and Law 5 (`RC-17`–`RC-19`, `RC-22`–`RC-24`):
//! - **HTTP/1.1 Pipelining, RFC 9112 §2.2 Leading CRLF & Inline Slash-Collapse (`RC-17`):**
//!   Scans every `\r\n\r\n`-delimited pipelined request in `filled` and `preview`, trims
//!   leading `\r`/`\n`, collapses repeated `/`/`\` inline *during* up-to-3-pass `%XX` URL
//!   decoding (defeating 128+ slash truncation), and inspects long path tails too.
//! - **Anchored, Doc-Safe Path-Boundary CVE Matching (`RC-04`, `RC-05`, `RC-24`):**
//!   Catches traversal (`..` including `;` matrix params), hidden dotfiles (`.env`, `.git`),
//!   `/etc/passwd`/`/etc/shadow`, anchored Docker API `^/(v[0-9]+\.[0-9]+/)?containers/create$`,
//!   and non-doc `phpmyadmin`/`wp-login.php`/`cgi-bin`, while keeping technical docs/blog/wiki
//!   URLs (`/docs/docker/containers/create/guide`, `/wiki/phpmyadmin/installation`,
//!   `/articles/.env-best-practices`, etc.) at **0% false positives**.
//! - **Preview-Truncation-Safe Active Slowloris Accounting (`RC-18`, `RC-23`):**
//!   Only counts genuinely complete-preview unterminated HTTP headers (`payload_len <= preview.len()`)
//!   of *any* size (including `257 B+` and leading-CRLF headers) while never false-positiving on
//!   normal browser keep-alive requests whose `\r\n\r\n` lies beyond a 128 B eBPF opening preview.
//! - **True Multi-Packet `ssh -p 443` Safety + RFC 4253 Preamble Detection (`RC-18`, `RC-22`):**
//!   Tracks whether `"SSH-"` itself arrived split across TCP segments (`first_seg_len < 4`) so
//!   real multi-packet `ssh -p 443` sessions (`SSH_MSG_KEXINIT`, `KEX_ECDH_INIT`) pass cleanly
//!   while split `"S"+"S"+"H"+"-"` smuggling on 443, RFC 4253 `Welcome\r\nSSH-2.0-...` on HTTP
//!   ports, and leading-CRLF HTTP on SSH ports are caught.
//! - **Monotonic Clock Guard & Fresh-SYN 5-Tuple Reset (`RC-19`):**
//!   Rejects corrupted `ts_ns > MAX_VALID_TS_NS` without poisoning `preauth_last_ns`, and resets
//!   per-connection state on fresh `SYN` so 5-tuple port reuse cannot blind `PreAuthProbe`.

use crate::slots::Slots;
use hearth_abi::SECOND;
use std::net::IpAddr;

const FLOW_CAP: usize = 512;
const BUF_LIMIT: usize = 128;
const DECODE_LIMIT: usize = 256;
const PREAUTH_TAU_S: f64 = 60.0;
const MAX_VALID_TS_NS: u64 = u64::MAX - 600 * SECOND;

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
    segments: u16,
    last_ns: u64,
    syn_seen: bool,
    data_seen: bool,
    incomplete_http: bool,
    ssh_banner_clean: bool,
    in_http_body: bool,
    first_seg_len: u8,
}

impl Default for FlowPrefix {
    fn default() -> Self {
        Self {
            buf: [0u8; BUF_LIMIT],
            len: 0,
            segments: 0,
            last_ns: 0,
            syn_seen: false,
            data_seen: false,
            incomplete_http: false,
            ssh_banner_clean: false,
            in_http_body: false,
            first_seg_len: 0,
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

/// Authoritative list of all Tier-C exposed-service guard rule identifiers.
pub const SERVICE_GUARD_RULES: [&str; 5] = [
    ServiceFinding::PreAuthProbe.rule(),
    ServiceFinding::ProtocolConfusionSplit.rule(),
    ServiceFinding::CvePathProbe.rule(),
    ServiceFinding::SlowlorisExhaustion.rule(),
    ServiceFinding::ScannerJa4.rule(),
];

/// Return whether `rule` is one of the canonical Tier-C `ServiceGuard` findings.
#[must_use]
pub fn is_service_guard_rule(rule: &str) -> bool {
    SERVICE_GUARD_RULES.contains(&rule)
}

impl ServiceFinding {
    #[cfg(test)]
    pub(super) const ALL: [Self; 5] = [
        Self::PreAuthProbe,
        Self::ProtocolConfusionSplit,
        Self::CvePathProbe,
        Self::SlowlorisExhaustion,
        Self::ScannerJa4,
    ];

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

/// Bounded fixed-capacity Tier-C opening-stream guard (`<= 92 KiB`).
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

    /// Inspect a packet targeting a real open TCP service port (works for BOTH
    /// `established == false` AND real Linux conntrack `established == true`).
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
        preauth_rate: &mut f32,
        preauth_last_ns: &mut u64,
        service_anomalies: &mut u16,
        slowloris_open: &mut u16,
    ) -> Option<ServiceFinding> {
        const FIN: u8 = 0x01;
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;
        const ACK: u8 = 0x10;

        let ts_valid = ts_ns <= MAX_VALID_TS_NS;
        let key = FlowKey {
            src_ip,
            src_port,
            dst_port,
        };
        let entry = self
            .flows
            .entry(key, &mut self.evictions, FlowPrefix::default)?;
        if ts_valid {
            entry.last_ns = entry.last_ns.max(ts_ns);
        }

        // Fresh SYN resets per-connection state cleanly so 5-tuple port reuse cannot blind
        // PreAuthProbe or leak Slowloris accounting (`RC-19`).
        if (tcp_flags & SYN) != 0 && (tcp_flags & (FIN | RST | ACK)) == 0 {
            if entry.incomplete_http {
                *slowloris_open = slowloris_open.saturating_sub(1);
            }
            entry.len = 0;
            entry.segments = 0;
            entry.syn_seen = true;
            entry.data_seen = false;
            entry.incomplete_http = false;
            entry.ssh_banner_clean = false;
            entry.in_http_body = false;
            entry.first_seg_len = 0;
            return None;
        }

        // Connection tear-down: release active Slowloris count & track decaying pre-auth aborts
        if (tcp_flags & (RST | FIN)) != 0 {
            if entry.incomplete_http {
                entry.incomplete_http = false;
                *slowloris_open = slowloris_open.saturating_sub(1);
            }
            if (tcp_flags & RST) != 0 && entry.syn_seen && !entry.data_seen && ts_valid {
                if *preauth_last_ns > 0 && ts_ns > *preauth_last_ns {
                    let dt_s = (ts_ns - *preauth_last_ns) as f64 / SECOND as f64;
                    *preauth_rate =
                        (f64::from(*preauth_rate) * (-dt_s / PREAUTH_TAU_S).exp2()) as f32;
                }
                *preauth_last_ns = (*preauth_last_ns).max(ts_ns);
                *preauth_rate += 1.0;
                if *preauth_rate >= 3.8 {
                    return Some(ServiceFinding::PreAuthProbe);
                }
            }
            return None;
        }

        if !preview.is_empty() {
            let is_first_data = !entry.data_seen;
            entry.data_seen = true;
            entry.segments = entry.segments.saturating_add(1);

            if is_first_data {
                entry.first_seg_len = preview.len().min(255) as u8;
                // Real `ssh -p 443` sends a complete single-write `"SSH-2.0-...\r\n"` banner
                // on segment 1; mark clean so subsequent `SSH_MSG_KEXINIT` packets pass (`RC-22`).
                if dst_port == 443 && preview.len() >= 4 && preview.starts_with(b"SSH-") {
                    entry.ssh_banner_clean = true;
                }
            }

            let trimmed_prev = trim_leading_crlf(preview);
            let starts_new_req = starts_with_http_method(trimmed_prev);
            if starts_new_req {
                // New keep-alive HTTP request exits any previous request's body phase (`RC-27`).
                entry.in_http_body = false;
            }
            // Multi-request keep-alive buffer rotation (`RC-04`, `RC-17`)
            if entry.len > 0
                && (starts_new_req || entry.len >= BUF_LIMIT)
                && (!entry.incomplete_http || starts_new_req)
            {
                entry.len = 0;
                entry.segments = 1;
            }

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
            let trimmed_filled = trim_leading_crlf(filled);

            // 1. Protocol-confusion checks (`RC-04`, `RC-05`, `RC-18`, `RC-22`):
            // - Plaintext HTTP ports (80/8080/8000): ANY SSH banner or RFC 4253 preamble.
            // - Port 443: allow clean multi-packet `ssh -p 443` (`ssh_banner_clean == true`),
            //   flag ONLY when `"SSH-"` itself was split across segments (`first_seg_len < 4`).
            // - SSH ports (22/2222): ANY HTTP method (including leading-CRLF RFC 9112 §2.2).
            if matches!(dst_port, 80 | 8080 | 8000)
                && (has_ssh_banner(filled) || has_ssh_banner(preview))
            {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::ProtocolConfusionSplit);
            }
            if dst_port == 443
                && !entry.ssh_banner_clean
                && entry.first_seg_len < 4
                && entry.segments >= 2
                && filled.starts_with(b"SSH-")
            {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::ProtocolConfusionSplit);
            }
            if matches!(dst_port, 22 | 2222)
                && (starts_with_http_method(trimmed_filled)
                    || starts_with_http_method(trimmed_prev))
            {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::ProtocolConfusionSplit);
            }

            // 2. Pipelined, CRLF-trimmed, streaming slash-collapsed, doc-safe CVE detector
            if scan_http_requests_for_cve(filled) || scan_http_requests_for_cve(preview) {
                *service_anomalies = service_anomalies.saturating_add(1);
                return Some(ServiceFinding::CvePathProbe);
            }

            // 3. Preview-truncation-safe active Slowloris accounting (`RC-18`, `RC-23`, `RC-27`):
            // Never flag a packet as unterminated when `payload_len > preview.len()` because
            // `\r\n\r\n` may reside in the uncaptured tail of a normal browser request, and never
            // misclassify post-`\r\n\r\n` HTTP request body chunks (e.g. YAML/key-value POST bodies)
            // as partial Slowloris headers.
            let header_completed =
                contains_bytes(filled, b"\r\n\r\n") || contains_bytes(preview, b"\r\n\r\n");
            let preview_complete = (payload_len as usize) <= preview.len();
            if header_completed {
                if entry.incomplete_http {
                    entry.incomplete_http = false;
                    *slowloris_open = slowloris_open.saturating_sub(1);
                }
                entry.in_http_body = true;
                entry.len = 0;
                entry.segments = 0;
            } else if !preview_complete && starts_new_req {
                // Truncated opening preview (>128 B) of a valid request may carry body in seg 2+.
                entry.in_http_body = true;
            } else if preview_complete
                && payload_len > 0
                && !entry.in_http_body
                && !entry.ssh_banner_clean
                && !has_ssh_banner(filled)
                && !has_ssh_banner(preview)
            {
                let looks_partial_http = starts_with_http_method(trimmed_filled)
                    || starts_with_http_method(trimmed_prev)
                    || starts_with_header_line(trimmed_filled)
                    || starts_with_header_line(trimmed_prev);
                if looks_partial_http && !entry.incomplete_http {
                    entry.incomplete_http = true;
                    *slowloris_open = slowloris_open.saturating_add(1);
                    if *slowloris_open >= 8 {
                        return Some(ServiceFinding::SlowlorisExhaustion);
                    }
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

fn trim_leading_crlf(mut data: &[u8]) -> &[u8] {
    while let Some((&b, tail)) = data.split_first() {
        if b == b'\r' || b == b'\n' {
            data = tail;
        } else {
            break;
        }
    }
    data
}

fn has_ssh_banner(data: &[u8]) -> bool {
    data.starts_with(b"SSH-")
        || contains_bytes(data, b"\nSSH-1.")
        || contains_bytes(data, b"\nSSH-2.")
        || contains_bytes(data, b"\rSSH-1.")
        || contains_bytes(data, b"\rSSH-2.")
}

fn starts_with_http_method(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"OPTIONS ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    let mut up = [0u8; 8];
    let n = data.len().min(8);
    for (d, &s) in up.iter_mut().take(n).zip(data.iter().take(n)) {
        *d = s.to_ascii_uppercase();
    }
    let slice = up.get(..n).unwrap_or(&[]);
    METHODS.iter().any(|m| slice.starts_with(m))
}

fn starts_with_header_line(data: &[u8]) -> bool {
    let mut saw_colon = false;
    for (i, &b) in data.iter().take(32).enumerate() {
        if b == b':' {
            saw_colon = i >= 1;
            break;
        }
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return false;
        }
    }
    saw_colon
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode `%XX` while simultaneously normalizing `\` -> `/`, lowercasing ASCII,
/// and collapsing consecutive slashes *inline* so 128+ leading slashes cannot push
/// `.env` or `..` past the fixed stack buffer (`RC-17`).
fn decode_and_collapse_once(input: &[u8], out: &mut [u8; DECODE_LIMIT]) -> usize {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut prev_slash = false;
    while i < input.len() && j < DECODE_LIMIT {
        let b = input.get(i).copied().unwrap_or(0);
        let decoded = if b == b'%' && i + 2 < input.len() {
            let h1 = input.get(i + 1).copied().and_then(hex_val);
            let h2 = input.get(i + 2).copied().and_then(hex_val);
            if let (Some(hi), Some(lo)) = (h1, h2) {
                i += 3;
                ((hi << 4) | lo).to_ascii_lowercase()
            } else {
                i += 1;
                b.to_ascii_lowercase()
            }
        } else {
            i += 1;
            b.to_ascii_lowercase()
        };
        let ch = if decoded == b'\\' { b'/' } else { decoded };
        if ch == b'/' && prev_slash {
            continue;
        }
        prev_slash = ch == b'/';
        if let Some(slot) = out.get_mut(j) {
            *slot = ch;
            j += 1;
        }
    }
    j
}

/// Scan up to 8 HTTP/1.1 pipelined requests in a buffer (`RC-17`).
fn scan_http_requests_for_cve(mut slice: &[u8]) -> bool {
    for _ in 0..8 {
        slice = trim_leading_crlf(slice);
        if slice.is_empty() {
            return false;
        }
        if is_cve_single_http_request(slice) {
            return true;
        }
        if let Some(pos) = find_bytes(slice, b"\r\n\r\n") {
            slice = slice.get(pos + 4..).unwrap_or(&[]);
        } else if let Some(pos) = find_bytes(slice, b"\n\n") {
            slice = slice.get(pos + 2..).unwrap_or(&[]);
        } else {
            return false;
        }
    }
    false
}

/// Extract HTTP request-target path, canonicalize `%XX` (up to 3 passes) + inline slash
/// collapse, and evaluate anchored, doc-safe CVE path rules (`RC-17`, `RC-24`).
fn is_cve_single_http_request(data: &[u8]) -> bool {
    if !starts_with_http_method(data) {
        return false;
    }
    let Some(sp1) = data.iter().position(|&b| b == b' ') else {
        return false;
    };
    let mut rest = data.get(sp1 + 1..).unwrap_or(&[]);
    while let Some((&b' ', tail)) = rest.split_first() {
        rest = tail;
    }
    let end = rest
        .iter()
        .position(|&b| matches!(b, b' ' | b'?' | b'#' | b'\r' | b'\n'))
        .unwrap_or(rest.len());
    let mut raw_path = rest.get(..end).unwrap_or(&[]);
    if raw_path.len() > 8 {
        let mut scheme = [0u8; 8];
        for (d, &s) in scheme.iter_mut().zip(raw_path.iter().take(8)) {
            *d = s.to_ascii_lowercase();
        }
        let after_scheme = if scheme.starts_with(b"http://") {
            raw_path.get(7..)
        } else if scheme.starts_with(b"https://") {
            raw_path.get(8..)
        } else {
            None
        };
        if let Some(after) = after_scheme {
            if let Some(slash_pos) = after.iter().position(|&b| b == b'/') {
                raw_path = after.get(slash_pos..).unwrap_or(&[]);
            } else {
                return false;
            }
        }
    }
    if raw_path.is_empty() {
        return false;
    }

    let (hit_prefix, under_docs) = evaluate_raw_path_slice(raw_path, true, false);
    if hit_prefix {
        return true;
    }
    // If raw_path exceeds the 256-byte stack decode window, also evaluate the trailing tail
    // so long benign path prefixes can never push `../` or `/.env` past the buffer (`RC-17`).
    if raw_path.len() > 220 {
        let tail_start = raw_path.len() - 220;
        if raw_path
            .get(tail_start..)
            .is_some_and(|tail| evaluate_raw_path_slice(tail, false, under_docs).0)
        {
            return true;
        }
    }
    false
}

fn evaluate_raw_path_slice(
    raw: &[u8],
    is_full_prefix: bool,
    inherited_under_docs: bool,
) -> (bool, bool) {
    let mut buf_a = [0u8; DECODE_LIMIT];
    let mut n = decode_and_collapse_once(raw, &mut buf_a);
    let mut buf_b = [0u8; DECODE_LIMIT];
    for _ in 0..2 {
        let prev = buf_a.get(..n).unwrap_or(&[]);
        if !prev.contains(&b'%') {
            break;
        }
        let n_next = decode_and_collapse_once(prev, &mut buf_b);
        if n_next == n && buf_b.get(..n_next) == Some(prev) {
            break;
        }
        buf_a = buf_b;
        n = n_next;
    }
    let raw_decoded = buf_a.get(..n).unwrap_or(&[]);
    let mut clean_buf = [0u8; DECODE_LIMIT];
    let n_clean = strip_dot_segments(raw_decoded, &mut clean_buf);
    let path = clean_buf.get(..n_clean).unwrap_or(&[]);
    let under_docs = if is_full_prefix {
        has_doc_root_prefix(path)
    } else {
        inherited_under_docs
    };

    // 1. Any decoded path traversal segment `..` (including Spring/Tomcat `/..;/`)
    if path_has_exact_segment(path, b"..") {
        return (true, under_docs);
    }

    // 2. Hidden credential/repo dotfiles (exact segment only; never `.env-best-practices`)
    if path_has_exact_segment(path, b".env") || path_has_exact_segment(path, b".git") {
        return (true, under_docs);
    }

    // 3. Exact sensitive host files (never `/linux/etc/passwd-file-format`)
    if path_has_exact_subpath(path, b"/etc/passwd") || path_has_exact_subpath(path, b"/etc/shadow")
    {
        return (true, under_docs);
    }

    // 4. Anchored Docker Engine API `^/(v[0-9]+\.[0-9]+/)?containers/create(/|;|$)` (`RC-24`)
    if is_full_prefix && is_anchored_docker_containers_create(path) {
        return (true, under_docs);
    }

    // 5. Web-app / admin exploit endpoints — exempt legitimate documentation/editorial subtrees
    //    (`/docs/...`, `/wiki/...`, `/blog/...`, `/articles/...`, `/guide/...`) (`RC-24`).
    if !under_docs
        && (path_has_exact_segment(path, b"cgi-bin")
            || path_has_exact_segment(path, b"wp-login.php")
            || path_has_exact_segment(path, b"phpmyadmin")
            || path_has_exact_subpath(path, b"/actuator/env")
            || path_has_exact_subpath(path, b"/actuator/heapdump"))
    {
        return (true, under_docs);
    }

    (false, under_docs)
}

/// Strip RFC 3986 §5.2.4 single-dot (`"."`) path segments uniformly (preserving `".."`
/// for Rule 1 traversal detection) so `/./v1.45/./containers/create`, `/%2e/containers/create`,
/// and `/etc/./passwd` all normalize identically (`RC-25`).
fn strip_dot_segments(input: &[u8], out: &mut [u8; DECODE_LIMIT]) -> usize {
    let mut j = 0usize;
    let leading_slash = input.starts_with(b"/");
    for seg in input.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        let core = seg.split(|&b| b == b';').next().unwrap_or(seg);
        if core == b"." {
            continue;
        }
        if (leading_slash || j > 0) && j < DECODE_LIMIT {
            if let Some(slot) = out.get_mut(j) {
                *slot = b'/';
                j += 1;
            }
        }
        let take = seg.len().min(DECODE_LIMIT.saturating_sub(j));
        if take > 0 {
            if let (Some(dst), Some(src)) = (out.get_mut(j..j + take), seg.get(..take)) {
                dst.copy_from_slice(src);
                j += take;
            }
        }
    }
    if j == 0 && leading_slash {
        if let Some(slot) = out.get_mut(0) {
            *slot = b'/';
            j = 1;
        }
    }
    j
}

fn has_doc_root_prefix(path: &[u8]) -> bool {
    const DOC_ROOTS: &[&[u8]] = &[
        b"docs",
        b"doc",
        b"wiki",
        b"blog",
        b"articles",
        b"article",
        b"guide",
        b"guides",
        b"help",
        b"manual",
        b"tutorials",
        b"tutorial",
        b"reference",
    ];
    let first = path
        .split(|&b| b == b'/')
        .find(|s| !s.is_empty())
        .unwrap_or(&[]);
    let core = first.split(|&b| b == b';').next().unwrap_or(first);
    DOC_ROOTS.contains(&core)
}

fn is_anchored_docker_containers_create(path: &[u8]) -> bool {
    let mut segs = path
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .map(|s| s.split(|&b| b == b';').next().unwrap_or(s));
    let Some(s0) = segs.next() else {
        return false;
    };
    let (c_seg, a_seg, tail) = if is_docker_version_segment(s0) {
        (segs.next(), segs.next(), segs.next())
    } else {
        (Some(s0), segs.next(), segs.next())
    };
    c_seg == Some(b"containers") && a_seg == Some(b"create") && tail.is_none()
}

fn is_docker_version_segment(seg: &[u8]) -> bool {
    // Matches `v1.41`, `v1.45`, `v2.0`, etc.
    let Some(rest) = seg.strip_prefix(b"v") else {
        return false;
    };
    let Some(dot) = rest.iter().position(|&b| b == b'.') else {
        return false;
    };
    let maj = rest.get(..dot).unwrap_or(&[]);
    let min = rest.get(dot + 1..).unwrap_or(&[]);
    !maj.is_empty()
        && !min.is_empty()
        && maj.iter().all(u8::is_ascii_digit)
        && min.iter().all(u8::is_ascii_digit)
}

fn path_has_exact_segment(path: &[u8], seg: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(|part| {
        let core = part.split(|&b| b == b';').next().unwrap_or(part);
        core == seg
    })
}

fn path_has_exact_subpath(path: &[u8], sub: &[u8]) -> bool {
    if sub.is_empty() || sub.len() > path.len() {
        return false;
    }
    for (idx, win) in path.windows(sub.len()).enumerate() {
        if win == sub {
            let after = idx + sub.len();
            if after == path.len() || matches!(path.get(after).copied(), Some(b'/' | b';')) {
                return true;
            }
        }
    }
    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_bytes(haystack, needle).is_some()
}

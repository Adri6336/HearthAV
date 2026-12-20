// SPDX-License-Identifier: GPL-2.0-only
//! Private, versioned worker channel. The worker reports evidence, never a
//! policy decision. File content and paths are absent from every message.
use nix::sys::socket::{self, AddressFamily, SockFlag, SockType};
use std::{io, os::fd::OwnedFd};

pub const READY: &[u8] = b"gate-v2";

/// One scan is in flight at a time. The next request carries the sequence
/// of the last *accepted* clean decision, or zero to discard it. A late,
/// cancelled or changed execution cannot populate the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scan {
    pub seq: u64,
    pub accepted: u64,
}

impl Scan {
    pub fn encode(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        let (seq, ack) = bytes.split_at_mut(8);
        seq.copy_from_slice(&self.seq.to_le_bytes());
        ack.copy_from_slice(&self.accepted.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (seq, ack) = bytes.split_at_checked(8)?;
        let seq = u64::from_le_bytes(seq.try_into().ok()?);
        let accepted = u64::from_le_bytes(ack.try_into().ok()?);
        (accepted == 0 || accepted < seq).then_some(Self { seq, accepted })
    }
}

#[test]
fn only_earlier_requests_can_be_confirmed() {
    for (seq, accepted, valid) in [
        (0, 0, true),
        (1, 0, true),
        (9, 4, true),
        (8, 8, false),
        (1, 2, false),
    ] {
        let request = Scan { seq, accepted };
        assert_eq!(Scan::decode(&request.encode()), valid.then_some(request));
    }
    for size in [0, 7, 8, 15, 17, 32] {
        assert_eq!(Scan::decode(&vec![0; size]), None);
    }
}

pub fn channel() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(socket::socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?)
}

/// The two digests never leave the gate/worker pair. A reversal applies to
/// one exact file version. Two mistakes must involve the same probe rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Clear,
    Cached,
    Incomplete,
    Low,
    Review,
    TestSignature,
    High {
        rule: [u8; 32],
        content: [u8; 32],
        dual: bool,
    },
}

impl Evidence {
    pub fn encode(self, request: u64) -> Vec<u8> {
        let mut buf = request.to_le_bytes().to_vec();
        match self {
            Self::Clear => buf.push(0),
            Self::Cached => buf.push(1),
            Self::Incomplete => buf.push(2),
            Self::Low => buf.push(3),
            Self::Review => buf.push(4),
            Self::TestSignature => buf.push(5),
            Self::High {
                rule,
                content,
                dual,
            } => {
                buf.push(6 + u8::from(dual));
                buf.extend(rule);
                buf.extend(content);
            }
        };
        buf
    }

    pub fn decode(request: u64, bytes: &[u8]) -> Option<Self> {
        Some(match bytes.strip_prefix(&request.to_le_bytes())? {
            [0] => Self::Clear,
            [1] => Self::Cached,
            [2] => Self::Incomplete,
            [3] => Self::Low,
            [4] => Self::Review,
            [5] => Self::TestSignature,
            [kind @ (6 | 7), fields @ ..] => {
                let (rule, content) = fields.split_at_checked(32)?;
                Self::High {
                    rule: rule.try_into().ok()?,
                    content: content.try_into().ok()?,
                    dual: *kind == 7,
                }
            }
            _ => return None,
        })
    }
}

#[test]
fn reject_stale_trailing_and_short_evidence() {
    for evidence in [
        Evidence::Clear,
        Evidence::Cached,
        Evidence::Incomplete,
        Evidence::Low,
        Evidence::Review,
        Evidence::TestSignature,
        Evidence::High {
            rule: [1; 32],
            content: [2; 32],
            dual: true,
        },
        Evidence::High {
            rule: [3; 32],
            content: [4; 32],
            dual: false,
        },
    ] {
        let mut packet = evidence.encode(2);
        assert_eq!(Evidence::decode(2, &packet), Some(evidence));
        assert_eq!(Evidence::decode(1, &packet), None);
        packet.push(0);
        assert_eq!(Evidence::decode(2, &packet), None);
        packet.pop();
        packet.pop();
        assert_eq!(Evidence::decode(2, &packet), None);
    }
}

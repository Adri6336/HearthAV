// SPDX-License-Identifier: GPL-2.0-only
//! Private, versioned worker channel. The worker reports evidence, never a
//! policy decision. File content and paths are absent from every message.
use nix::sys::socket::{self, AddressFamily, SockFlag, SockType};
use std::{io, os::fd::OwnedFd};

pub const READY: &[u8] = b"gate-v1";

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

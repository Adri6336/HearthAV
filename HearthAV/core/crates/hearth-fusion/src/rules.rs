// SPDX-License-Identifier: GPL-2.0-only
//! Fixed predicates and event-time automata. No user expressions, regexes
//! or policy code run in the detector.
use crate::graph::{recent, Lineage, Process, CREDENTIAL_WINDOW};
use hearth_abi::{Class, Event, Kind, Reason, DOWNLOAD, INTERPRETER, SECOND};

const MEMORY_WINDOW: u64 = 10 * SECOND;
const COPY_WINDOW: u64 = 10 * SECOND;

/// Initial engineering weights. These are not measured likelihood ratios.
macro_rules! catalog {
    ($($key:ident => $id:literal, $llr:literal, $tactic:literal;)+) => {
        #[derive(Clone,Copy,Debug,Eq,PartialEq)]
        pub enum Rule {$($key),+}
        impl Rule {
            pub const fn id(self)->&'static str {match self {$(Self::$key=>$id),+}}
            pub const fn weight(self)->f32 {match self {$(Self::$key=>$llr),+}}
            pub const fn tactic(self)->u32 {match self {$(Self::$key=>1<<$tactic),+}}
        }
        pub const RULES:&[Rule]=&[$(Rule::$key),+];
        pub const RULE_COUNT:usize=RULES.len();
    }
}
catalog! {
    CredentialEgress => "sensor.credential_egress", 2.5, 1;
    CredentialDns => "sensor.credential_local_dns", 0.8, 1;
    DocumentBurst => "sensor.document_burst", 1.8, 2;
    Persistence => "sensor.persistence_write", 2.2, 3;
    Memory => "sensor.memory_execution", 2.7, 4;
    Interference => "sensor.process_interference", 2.2, 5;
    Kernel => "sensor.kernel_activity", 1.5, 6;
    FileDenied => "protect.denied", 0.0, 7;
    SelfDefense => "protect.self_defense", 8.0, 8;
    Quarantine => "protect.quarantine", 0.0, 7;
    Threat => "fw.feed", 2.4, 1;
    Zone => "agent.denied", 0.8, 1;
    Uncategorized => "fw.uncategorized", 0.0, 7;
    Shadow => "fw.shadow", 0.0, 7;
    RogueBpf => "protect.rogue_bpf", 2.5, 6;
    ScriptSecret => "script_secret", 0.3, 1;
    Startup => "startup_change", 0.2, 3;
    TlsMismatch => "tls_mismatch", 0.2, 1;
    NetworkBurst => "network_burst", 0.2, 1;
}

pub fn reason_rule(reason: Reason) -> Option<Rule> {
    Some(match reason {
        Reason::None => return None,
        Reason::File => Rule::FileDenied,
        Reason::SelfDefense => Rule::SelfDefense,
        Reason::Quarantine => Rule::Quarantine,
        Reason::Feed => Rule::Threat,
        Reason::Zone => Rule::Zone,
        Reason::Uncategorized | Reason::PacketDenied => Rule::Uncategorized,
        Reason::Shadow | Reason::PacketShadow => Rule::Shadow,
        Reason::RogueBpf => Rule::RogueBpf,
    })
}

pub fn tier_zero(e: &Event) -> bool {
    if e.reason == Reason::SelfDefense {
        return true;
    }
    if e.reason != Reason::Zone || e.zone_id == 0 {
        return false;
    }
    // Distinguish metadata targeting from ordinary default-deny events.
    use std::net::IpAddr;
    match e.destination().map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => v4.octets() == [169, 254, 169, 254],
        Some(IpAddr::V6(v6)) => v6.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254],
        _ => false,
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.as_bytes().iter().all(u8::is_ascii_digit)
}
fn versioned(name: &str, base: &str) -> bool {
    let Some(version) = name.strip_prefix(base) else {
        return false;
    };
    if version.is_empty() {
        return true;
    }
    let (major, minor) = version
        .split_once('.')
        .map_or((version, None), |(a, b)| (a, Some(b)));
    if major.len() != 1 || !digits(major) {
        return false;
    }
    if base == "pip" {
        return matches!(major, "2" | "3") && minor.is_none_or(digits);
    }
    minor.is_none_or(|s| {
        let suffix = s.strip_suffix('t').unwrap_or(s);
        suffix.len() <= 2 && digits(suffix)
    })
}
fn script(s: &str) -> bool {
    matches!(
        s,
        "node" | "nodejs" | "bash" | "sh" | "dash" | "zsh" | "fish" | "ksh"
    ) || ["python", "perl", "ruby"]
        .iter()
        .any(|base| versioned(s, base))
}
fn build(s: &str) -> bool {
    matches!(
        s,
        "pipx"
            | "npm"
            | "npx"
            | "pnpm"
            | "yarn"
            | "cargo"
            | "poetry"
            | "uv"
            | "git"
            | "make"
            | "gmake"
            | "cmake"
            | "ninja"
            | "rustc"
            | "go"
            | "cc"
            | "c++"
    ) || versioned(s, "pip")
        || s.strip_prefix("git-").is_some_and(|tool| !tool.is_empty())
        || ["gcc", "g++", "clang", "clang++"].iter().any(|base| {
            s == *base
                || s.strip_prefix(base)
                    .and_then(|v| v.strip_prefix('-'))
                    .is_some_and(digits)
        })
}
fn source(s: &str) -> bool {
    matches!(
        s,
        "curl"
            | "wget"
            | "wget2"
            | "aria2c"
            | "firefox"
            | "firefox-esr"
            | "chrome"
            | "chromium"
            | "brave"
            | "thunderbird"
            | "telegram-deskto"
            | "discord"
            | "slack"
    )
}

pub fn role(s: &str) -> u16 {
    if source(s) {
        1
    } else if script(s) {
        2
    } else if build(s) {
        3
    } else if matches!(s, "dpkg" | "apt" | "rpm" | "pacman" | "flatpak") {
        4
    } else if matches!(s, "code" | "idea" | "vim" | "nvim" | "emacs") {
        5
    } else if matches!(s, "steam" | "gamescope") {
        6
    } else {
        0
    }
}

pub fn provenance(e: &Event, p: &mut Process, l: &mut Lineage, known: bool) -> bool {
    // The ABI guarantees bounded ASCII. Keep the common lowercase case
    // borrowed. Mixed case still follows exactly the same role matching.
    let name = e.name();
    let folded;
    let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        folded = name.to_ascii_lowercase();
        folded.as_str()
    } else {
        name
    };
    let now = e.ts;
    let a = &mut p.activity;
    if e.kind == Kind::Exec || !p.identified {
        p.actor_role = if e.zone_id != 0 { 7 } else { role(name) };
        p.identified = true;
        if e.kind == Kind::Exec {
            a.interpreter = 0
        }
        if e.class == Class::Interpreter || script(name) || e.taint_flags & INTERPRETER != 0 {
            a.interpreter = now
        }
    }
    if l.origin == 0
        && (e.zone_id != 0 || (e.kind == Kind::Exec && (e.class == Class::UserExec || build(name))))
    {
        l.origin = now;
    }
    let tainted = known || e.class == Class::Download;
    if e.taint_flags & DOWNLOAD != 0
        || (tainted
            && (e.kind == Kind::Exec
                || (e.kind == Kind::Open && recent(now, a.interpreter, u64::MAX))))
    {
        a.download = now;
        if l.origin == 0 {
            l.origin = now
        }
    }
    if tainted && e.kind == Kind::Open {
        a.input = a.input.max(now)
    }
    tainted || source(name) || recent(now, l.origin, u64::MAX) || recent(now, a.input, COPY_WINDOW)
}

fn runtime(e: &Event, p: &mut Process, l: &mut Lineage) -> Option<Rule> {
    use Kind::*;
    let now = e.ts;
    let a = &mut p.activity;
    if matches!(
        e.kind,
        Memfd | Ptrace | VmWritev | IoUring | Userns | Module
    ) {
        let stamp = &mut a.signals[e.kind as usize];
        *stamp = now.max(*stamp);
    }
    let seen = |kind: Kind| recent(now, a.signals[kind as usize], MEMORY_WINDOW);
    let origin = recent(now, l.origin, u64::MAX);
    let download = recent(now, a.download, u64::MAX);
    let rule = match e.kind {
        Exec | Execveat if e.class == Class::MemfdExec || seen(Memfd) => Rule::Memory,
        AnonExec | Mprotect | Rwx if download || seen(Memfd) || seen(VmWritev) => Rule::Memory,
        Ptrace | VmWritev
            if origin || [Ptrace, VmWritev].iter().any(|&k| k != e.kind && seen(k)) =>
        {
            Rule::Interference
        }
        IoUring | Userns | Module
            if download
                || (e.kind == Module && origin)
                || [IoUring, Userns, Module]
                    .iter()
                    .any(|&k| k != e.kind && seen(k)) =>
        {
            Rule::Kernel
        }
        _ => return None,
    };
    a.runtime_risk = a.runtime_risk.max(now);
    if l.origin == 0 {
        l.origin = now
    }
    Some(rule)
}

pub fn correlate(e: &Event, p: &mut Process, l: &mut Lineage) -> Option<Rule> {
    use Class::*;
    use Kind::*;
    let now = e.ts;
    let a = &p.activity;
    match (e.kind, e.class) {
        (Open, Credential) => {
            if l.origin == 0 && recent(now, a.input, CREDENTIAL_WINDOW) {
                l.origin = now
            }
            if recent(now, l.origin, u64::MAX) || recent(now, a.interpreter, u64::MAX) {
                l.expose(now)
            }
            None
        }
        (Connect | Sendmsg, LocalDns) if l.exposed(now) => Some(Rule::CredentialDns),
        (Connect | Sendmsg, Tcp | Udp | Dns) if l.exposed(now) => Some(Rule::CredentialEgress),
        (Write | Unlink | Rename | Truncate, Document) if l.burst(e) => Some(Rule::DocumentBurst),
        (Write | Unlink | Rename | Truncate, Persistence | SensitivePersistence)
            if e.class == SensitivePersistence
                || recent(now, a.download, u64::MAX)
                || recent(now, a.runtime_risk, MEMORY_WINDOW)
                || l.exposed(now) =>
        {
            Some(Rule::Persistence)
        }
        _ => runtime(e, p, l),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn task_name_matching_is_anchored() {
        for s in ["pip", "pip3.12", "git-fetch", "gcc-14", "g++", "yarn"] {
            assert!(build(s))
        }
        for s in ["bash", "node", "python3.13t", "perl5", "ruby3.1"] {
            assert!(script(s))
        }
        for s in [
            "python-helper",
            "node-dev",
            "pip1",
            "bashrc",
            "pip3.",
            "gcc-wrapper",
            "git-",
        ] {
            assert!(!build(s));
            assert!(!script(s));
        }
    }
}

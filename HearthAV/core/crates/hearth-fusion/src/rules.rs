// SPDX-License-Identifier: GPL-2.0-only
//! Fixed predicates and event-time automata. No user expressions, regexes
//! or policy code run in the detector.
use crate::graph::{
    recent, BurstKind, Lineage, Process, CREDENTIAL_WINDOW, INTERPRETER_CREDENTIAL_WINDOW,
    TAINTED_CREDENTIAL_WINDOW,
};
use hearth_abi::{Class, Event, Kind, Reason, AGENT, DOWNLOAD, INTERPRETER, MEMFD, SECOND};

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
    Persistence => "sensor.persistence_write", 2.5, 3;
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
    AiSpeedChain => "ai_speed_chain", 0.6, 9;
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
    // Distinguish cloud metadata targeting from ordinary default-deny events
    // (AWS/GCP/OpenStack, Azure WireServer/IMDS, Alibaba Cloud IMDS).
    use std::net::IpAddr;
    match e.destination().map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => matches!(
            v4.octets(),
            [169, 254, 169, 254] | [168, 63, 129, 16] | [100, 100, 100, 200]
        ),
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
        "node"
            | "nodejs"
            | "bash"
            | "sh"
            | "dash"
            | "zsh"
            | "fish"
            | "ksh"
            | "php"
            | "lua"
            | "awk"
            | "gawk"
            | "mawk"
            | "busybox"
            | "java"
            | "deno"
            | "bun"
            | "pwsh"
    ) || ["python", "perl", "ruby", "php", "lua"]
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
            | "mvn"
            | "gradle"
            | "bazel"
            | "meson"
            | "scons"
            | "composer"
            | "bundle"
            | "gem"
            | "dotnet"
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
            | "nc"
            | "ncat"
            | "socat"
            | "openssl"
            | "ssh"
            | "scp"
            | "rsync"
            | "sftp"
            | "rclone"
            | "aws"
            | "gcloud"
            | "az"
            | "kubectl"
            | "gh"
    )
}
fn lotl_staging(s: &str) -> bool {
    matches!(s, "nc" | "ncat" | "socat" | "rclone" | "base64" | "xxd")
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
    let kernel_interp = e.class == Class::Interpreter || e.taint_flags & INTERPRETER != 0;
    if e.kind == Kind::Exec || !p.identified {
        let base_role = role(name);
        p.actor_role = if e.zone_id != 0 {
            7
        } else if kernel_interp && base_role != 3 {
            // Kernel-verified interpreter taint defeats prctl(PR_SET_NAME) comm spoofing.
            2
        } else {
            base_role
        };
        p.identified = true;
        if e.kind == Kind::Exec {
            a.interpreter = 0;
            a.tiered_cred = false;
        }
        if kernel_interp || script(name) {
            a.interpreter = now;
        }
        if script(name) || e.class == Class::UserExec || lotl_staging(name) {
            a.tiered_cred = true;
        }
    } else if e.taint_flags & INTERPRETER != 0 {
        // Non-Exec comm spoofing can never clear or evade kernel SCRIPT_HOST taint.
        if a.interpreter == 0 {
            a.interpreter = now;
        }
        a.tiered_cred = true;
        if e.zone_id == 0 && p.actor_role != 2 && p.actor_role != 3 {
            p.actor_role = 2;
        }
    }
    if l.origin == 0
        && (e.zone_id != 0
            || (e.kind == Kind::Exec
                && (e.class == Class::UserExec || build(name) || lotl_staging(name))))
    {
        l.origin = now;
    }
    let tainted = known || e.class == Class::Download;
    // Do not permanently taint a long-lived interpreter (e.g. a scanner reading
    // ~/Downloads) on a read-only Open; require execution or kernel DOWNLOAD taint.
    if e.taint_flags & DOWNLOAD != 0
        || (tainted && matches!(e.kind, Kind::Exec | Kind::Execveat))
    {
        a.download = now;
        if l.origin == 0 {
            l.origin = now
        }
    }
    if tainted && e.kind == Kind::Open {
        a.input = a.input.max(now)
    }
    tainted
        || source(name)
        || lotl_staging(name)
        || recent(now, l.origin, u64::MAX)
        || recent(now, a.input, COPY_WINDOW)
}

fn runtime(e: &Event, p: &mut Process, l: &mut Lineage) -> Option<Rule> {
    use Kind::*;
    let now = e.ts;
    let a = &mut p.activity;
    if matches!(
        e.kind,
        Memfd | Ptrace | VmWritev | IoUring | Userns | Module
    ) {
        if let Some(stamp) = a.signals.get_mut(e.kind as usize) {
            *stamp = now.max(*stamp);
        }
    }
    let seen = |kind: Kind| {
        recent(
            now,
            a.signals.get(kind as usize).copied().unwrap_or(0),
            MEMORY_WINDOW,
        )
    };
    let origin = recent(now, l.origin, u64::MAX);
    let download = recent(now, a.download, u64::MAX);
    let memfd_exec = e.taint_flags & MEMFD != 0 || recent(now, a.memfd_exec, MEMORY_WINDOW);
    let rule = match e.kind {
        Exec | Execveat if e.class == Class::MemfdExec => {
            a.memfd_exec = a.memfd_exec.max(now);
            Rule::Memory
        }
        AnonExec | Mprotect | Rwx if download || memfd_exec || seen(VmWritev) => Rule::Memory,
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
                let window = if recent(now, a.download, u64::MAX)
                    || recent(now, a.runtime_risk, u64::MAX)
                    || e.zone_id != 0
                    || p.ephemeral
                    || (e.taint_flags & (AGENT | DOWNLOAD | MEMFD | INTERPRETER) != 0)
                {
                    TAINTED_CREDENTIAL_WINDOW
                } else if a.tiered_cred {
                    INTERPRETER_CREDENTIAL_WINDOW
                } else {
                    CREDENTIAL_WINDOW
                };
                l.expose(now, window);
            }
            None
        }
        (Connect | Sendmsg, LocalDns) if l.exposed(now) => Some(Rule::CredentialDns),
        (Connect | Sendmsg, Tcp | Udp | Dns) if l.exposed(now) => Some(Rule::CredentialEgress),
        (Write | Unlink | Rename | Truncate, Document) if l.burst(e) != BurstKind::None => {
            Some(Rule::DocumentBurst)
        }
        (Write | Unlink | Rename | Truncate, Persistence | SensitivePersistence)
            if e.class == SensitivePersistence
                || recent(now, a.download, u64::MAX)
                || (recent(now, a.interpreter, u64::MAX) && recent(now, a.input, COPY_WINDOW))
                || recent(now, a.runtime_risk, MEMORY_WINDOW)
                || l.exposed(now) =>
        {
            Some(Rule::Persistence)
        }
        _ => runtime(e, p, l),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[test]
    fn task_name_matching_is_anchored() {
        for s in ["pip", "pip3.12", "git-fetch", "gcc-14", "g++", "yarn"] {
            assert!(build(s))
        }
        for s in [
            "bash",
            "node",
            "python3.13t",
            "perl5",
            "ruby3.1",
            "php",
            "php8.3",
            "lua",
            "lua5.4",
            "awk",
            "busybox",
            "java",
            "deno",
            "bun",
            "pwsh",
        ] {
            assert!(script(s), "expected script({s}) == true")
        }
        for s in [
            "nc", "ncat", "socat", "openssl", "ssh", "scp", "rsync", "sftp", "rclone", "aws",
            "gcloud", "az", "kubectl", "gh",
        ] {
            assert!(source(s), "expected source({s}) == true")
        }
        for s in ["base64", "xxd", "nc", "ncat", "socat", "rclone"] {
            assert!(lotl_staging(s), "expected lotl_staging({s}) == true")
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

    #[test]
    fn tier_zero_detects_aws_azure_and_alibaba_imds_from_zones() {
        for octets in [
            [169, 254, 169, 254],
            [168, 63, 129, 16],
            [100, 100, 100, 200],
        ] {
            let mut frame = [0u8; hearth_abi::V2_SIZE];
            frame[0] = 1;
            frame[8] = 1;
            frame[48] = 5;
            frame[60] = Kind::Connect as u8;
            frame[64] = Class::Tcp as u8;
            frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
            frame[92] = 1; // zone_id
            frame[104..108].copy_from_slice(&octets);
            frame[122] = 2; // AF_INET
            frame[124] = Reason::Zone as u8;
            let e = Event::decode(&frame).unwrap();
            assert!(tier_zero(&e), "expected tier_zero for {:?}", octets);
        }
    }
}

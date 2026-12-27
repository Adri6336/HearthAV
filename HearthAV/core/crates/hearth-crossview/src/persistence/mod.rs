//! Unified Architecture-Agnostic Linux Persistence Graph & `hearth-recovery` Policy Auditor (`H10`).
//!
//! Supports BOTH:
//! - Real offline rootfs directory traversal ([`scan_persistence_rootfs`]) using safe
//!   `#![forbid(unsafe_code)]` component-pinned `O_NOFOLLOW | O_CLOEXEC` reads, AND
//! - Zero-mount in-memory virtual filesystem scanning ([`scan_persistence_memory`]) for
//!   `hearthboot-guardian` raw-disk ext4 scans.
//!
//! Covers all Cycle 5 persistence vectors & bypasses (`P10-01..07`, `BYP5-03`, `BYP5-04`)
//! and exports referenced binary/library paths (`PersistenceReport::referenced_binaries`)
//! for `SEAM-03` downstream binary triage.

use crate::queue::PrioritizedFindingQueue;
use crate::sanitize::{
    canonicalize_path, is_esp_random_seed_path, sanitize_bytes_path, sanitize_str,
};
use crate::triangulate::PkgSource;
use crate::types::{
    BootShadowAudit, CrossViewError, HearthRecoveryAuditReport, HearthRecoveryState,
    PersistenceNode, PersistenceReport, PkgEntry, PkgView, SeverityTier,
    MAX_PERSISTENCE_GRAPH_NODES, PERSISTENCE_REPORT_SCHEMA,
};
use hearth_provenance::{md5_hex, DpkgOracle};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;


mod auditors;
mod offline_fs;

use auditors::*;
use offline_fs::*;

const DEFAULT_READ_LIMIT: usize = 512 * 1024;
const MAX_PKG_HASH_BYTES: usize = 16 * 1024 * 1024;

// =============================================================================
// Compiled Regex Rules (Zero Unwrap/Expect)
// =============================================================================

struct CompiledRules {
    suspicious_cmds: Vec<(&'static str, Regex)>,
    env_export_prefix: Option<Regex>,
    sudoers_env_keep: Option<Regex>,
    sudoers_nopasswd_all: Option<Regex>,
    pam_line: Option<Regex>,
    pam_exec_target: Option<Regex>,
    nss_brackets: Option<Regex>,
    systemd_directive: Option<Regex>,
    udev_run: Option<Regex>,
    udev_inline_sh: Option<Regex>,
    cron_env_var: Option<Regex>,
    apt_hook: Option<Regex>,
    py_suspicious: Option<Regex>,
    hr_cond_path: Option<Regex>,
}

fn rules() -> &'static CompiledRules {
    static RULES: OnceLock<CompiledRules> = OnceLock::new();
    RULES.get_or_init(|| {
        let cmd_specs: [(&str, &str); 10] = [
            (
                "download_pipe_exec",
                r"(?i)\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:ba|da|z)?sh\b",
            ),
            (
                "dev_tcp_revshell",
                r"(?i)/dev/(?:tcp|udp)/[0-9a-zA-Z.:-]+/[0-9]+",
            ),
            (
                "nc_revshell",
                r"(?i)\b(?:nc|ncat|netcat)\b[^\n]*(?:-e\s+/bin/|/bin/(?:ba)?sh|\|\s*/bin/(?:ba)?sh)",
            ),
            (
                "python_socket_exec",
                r"(?i)\bpython[23]?\b[^\n]*-c[^\n]*(?:socket|pty\.spawn|subprocess|base64|exec\()",
            ),
            (
                "base64_pipe_exec",
                r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba|da|z)?sh\b",
            ),
            (
                "temp_dir_exec",
                r#"(?:^|[\s="';&|])(?:/tmp/|/dev/shm/|/var/tmp/)[^\s"';&|]+"#,
            ),
            (
                "hidden_dotfile_exec",
                r#"(?:^|[\s="';&|])/(?:etc|usr|var|opt|lib|run)/[^\s"';&|]*/\.[A-Za-z0-9_.-]+"#,
            ),
            (
                "bpftool_prog_load",
                r"(?i)\bbpftool\b[^\n]*\bprog\s+load(?:all)?\b",
            ),
            (
                "raw_insmod_exec",
                r"(?i)\binsmod\b\s+(?:/tmp/|/dev/shm/|/var/tmp/|/etc/|/root/|/home/|[^\s]*\.ko)",
            ),
            ("ld_preload_inject", r"(?i)\b(?:LD_PRELOAD|LD_AUDIT)\s*="),
        ];

        let mut suspicious_cmds = Vec::with_capacity(cmd_specs.len());
        for (label, pat) in cmd_specs {
            if let Ok(re) = Regex::new(pat) {
                suspicious_cmds.push((label, re));
            }
        }

        CompiledRules {
            suspicious_cmds,
            env_export_prefix: Regex::new(r"^export\s+").ok(),
            sudoers_env_keep: Regex::new(r"env_keep.*(?:LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT)").ok(),
            sudoers_nopasswd_all: Regex::new(r"\bNOPASSWD\s*:\s*ALL\b").ok(),
            pam_line: Regex::new(
                r"^(auth|account|password|session)\s+(?:\[[^\]]+\]|\S+)\s+(\S+)(.*)$",
            )
            .ok(),
            pam_exec_target: Regex::new(r"(/\S+)").ok(),
            nss_brackets: Regex::new(r"\[[^\]]*\]").ok(),
            systemd_directive: Regex::new(
                r"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecStopPost|ExecReload|ExecCondition|Environment|EnvironmentFile)\s*=\s*(.+)$",
            )
            .ok(),
            udev_run: Regex::new(r#"\b(RUN|PROGRAM)\s*(\+=|=)\s*"([^"]+)""#).ok(),
            udev_inline_sh: Regex::new(r"/bin/(?:ba|da)?sh\s+-c\b").ok(),
            cron_env_var: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").ok(),
            apt_hook: Regex::new(
                r#"(?i)(DPkg::(?:Pre|Post)-Invoke|APT::Update::(?:Pre|Post)-Invoke(?:-Success)?)\s*\{\s*"([^"]+)""#,
            )
            .ok(),
            py_suspicious: Regex::new(
                r#"(?:\b(?:subprocess|os\.system|os\.popen|socket\.|urllib|http\.client|pty\.spawn|__import__|ctypes|base64|urlsafe_b64decode|b64decode|b16decode|b32decode|b85decode|fromhex|codecs\.decode|binascii|marshal\.loads|zlib\.decompress|builtins|__builtins__|getattr)\b|\b(?:exec|eval|compile)\s*\(|['"]ex['"]\s*\+\s*['"]ec['"])"#,
            )
            .ok(),
            hr_cond_path: Regex::new(
                r"(?m)^\s*ConditionPathExists\s*=\s*/etc/hearthd/firewall\s*$",
            )
            .ok(),
        }
    })
}

const STANDARD_NSS_MODULES: &[&str] = &[
    "files",
    "systemd",
    "dns",
    "mdns",
    "mdns4",
    "mdns6",
    "mdns_minimal",
    "mdns4_minimal",
    "mdns6_minimal",
    "resolve",
    "myhostname",
    "mymachines",
    "compat",
    "nis",
    "nisplus",
    "sss",
    "ldap",
    "winbind",
    "db",
    "hesiod",
    "usrfiles",
    "altfiles",
    "libvirt",
    "libvirt_guest",
    "docker",
    "extrausers",
    "wins",
    "gshadow",
    "initgroups",
    "cache",
];

const STANDARD_APT_HOOK_ALLOWLIST: &[&str] = &[
    "appstreamcli",
    "fwupd",
    "etckeeper",
    "needrestart",
    "debconf",
    "dpkg-preconfigure",
    "update-notifier",
    "snap",
    "command-not-found",
    "cnf-update-db",
    "mount -o remount",
    "checkrestart",
    "rkhunter",
    "aide",
    "debsums",
    "flatpak",
    "ubuntu-advantage",
    "apt-listchanges",
    "apt-listbugs",
    "dbus-send",
    "systemd-run",
    "/usr/lib/cnf-update-db",
    "/usr/share/debconf",
    "/usr/bin/appstreamcli",
];

const STANDARD_SYSTEMD_GENERATORS: &[&str] = &[
    "systemd-cryptsetup-generator",
    "systemd-debug-generator",
    "systemd-fstab-generator",
    "systemd-getty-generator",
    "systemd-gpt-auto-generator",
    "systemd-hibernate-resume-generator",
    "systemd-integritysetup-generator",
    "systemd-rc-local-generator",
    "systemd-run-generator",
    "systemd-ssh-generator",
    "systemd-system-update-generator",
    "systemd-sysv-generator",
    "systemd-tpm2-generator",
    "systemd-veritysetup-generator",
    "zram-generator",
    "lvm2-activation-generator",
    "netplan",
    "ostree-system-generator",
    "selinux-autorelabel-generator.sh",
];

const BENIGN_PTH_NAMES: &[&str] = &[
    "_virtualenv.pth",
    "distutils-precedence.pth",
    "easy-install.pth",
    "site-packages.pth",
    "matplotlib-nspkg.pth",
];

const BENIGN_KERNEL_MODS: &[&str] = &[
    "lp",
    "ppdev",
    "parport_pc",
    "loop",
    "br_netfilter",
    "overlay",
    "nf_conntrack",
    "ip_tables",
    "iptable_nat",
    "fuse",
    "tun",
    "vhost_net",
    "kvm",
    "kvm_intel",
    "kvm_amd",
    "msr",
    "cpuid",
    "i2c-dev",
    "uinput",
    "vfio",
    "vfio_pci",
    "v4l2loopback",
    "snd-seq",
    "wireguard",
    "dummy",
    "bonding",
    "8021q",
    "zfs",
    "nvidia",
    "nvidia_uvm",
];

const UNTRUSTED_EXEC_PREFIXES: &[&str] = &[
    "/usr/local/",
    "/opt/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/home/",
    "/root/",
];

const UNTRUSTED_LINK_PREFIXES: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/home/",
    "/root/",
    "/opt/",
];

// =============================================================================
// Offline Filesystem Abstraction (Safe Directory Walker + Zero-Mount Memory Map)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsEntryKind {
    Reg,
    Dir,
    Lnk,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct FsEntryMeta {
    kind: FsEntryKind,
    mode: u32,
}

#[derive(Debug, Clone)]
struct DirItem {
    path: String,
    kind: FsEntryKind,
    symlink_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymlinkAnomaly {
    Loop,
    Escape,
}

fn posix_dirname(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(idx) => trimmed.get(..idx).unwrap_or("/").to_string(),
    }
}

fn posix_basename(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

fn posix_normpath(path: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", stack.join("/")))
    }
}

fn check_symlink_escape(
    canon_path: &str,
    target: &str,
    queue: &mut PrioritizedFindingQueue,
) -> bool {
    if target.starts_with('/') {
        if target.contains("/../")
            || target.starts_with("/proc/self")
            || target.starts_with("/etc/shadow")
        {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::String(canon_path.to_string()));
            ev.insert(
                "symlink_target".to_string(),
                Value::String(target.to_string()),
            );
            queue.add(
                "OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                SeverityTier::HighRisk,
                "trust_boundary",
                canon_path,
                format!("Suspicious symlink target '{target}' at {canon_path}"),
                ev,
                &[],
                None,
            );
            return true;
        }
        return false;
    }

    let parent = posix_dirname(canon_path);
    let mut depth: isize = parent
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .count()
        .try_into()
        .unwrap_or(0);
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth = depth.saturating_sub(1);
            if depth < 0 {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::String(canon_path.to_string()));
                ev.insert(
                    "symlink_target".to_string(),
                    Value::String(target.to_string()),
                );
                queue.add(
                    "OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                    SeverityTier::HighRisk,
                    "trust_boundary",
                    canon_path,
                    format!(
                        "Relative symlink '{target}' escapes offline rootfs boundary at {canon_path}"
                    ),
                    ev,
                    &[],
                    None,
                );
                return true;
            }
        } else {
            depth = depth.saturating_add(1);
        }
    }
    false
}

trait OfflineFs {
    fn usrmerge(&self) -> bool;
    fn security_dirs(&self) -> &[String];
    fn stat_meta(&self, canon_path: &str) -> Option<FsEntryMeta>;
    fn read_symlink_raw(&self, canon_path: &str) -> Option<String>;
    fn read_file(
        &self,
        canon_path: &str,
        max_bytes: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Option<Vec<u8>>;
    fn iter_dir(
        &self,
        rel_dir: &str,
        recursive: bool,
        max_depth: usize,
        max_entries: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Vec<DirItem>;
    fn list_dir_names(&self, dir: &str) -> Vec<String>;

    fn resolve_symlink_pinned(
        &self,
        canon_path: &str,
        max_hops: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> (Option<String>, Option<SymlinkAnomaly>) {
        let mut cur = canonicalize_path(canon_path, false);
        let mut visited: BTreeSet<String> = BTreeSet::new();

        for _ in 0..=max_hops {
            if !visited.insert(cur.clone()) {
                let mut ev = Map::new();
                ev.insert(
                    "start_path".to_string(),
                    Value::String(canon_path.to_string()),
                );
                ev.insert("cycle_node".to_string(), Value::String(cur.clone()));
                ev.insert("hops".to_string(), Value::from(visited.len()));
                queue.add(
                    "OFFLINE_SYMLINK_LOOP_DETECTED",
                    SeverityTier::HighRisk,
                    "trust_boundary",
                    canon_path,
                    format!(
                        "Symlink cycle/loop detected starting at {canon_path} (cycle node {cur})"
                    ),
                    ev,
                    &[],
                    None,
                );
                return (None, Some(SymlinkAnomaly::Loop));
            }

            let Some(meta) = self.stat_meta(&cur) else {
                return (None, None);
            };
            if meta.kind != FsEntryKind::Lnk {
                return (Some(cur), None);
            }
            let Some(tgt) = self.read_symlink_raw(&cur) else {
                return (None, None);
            };
            if check_symlink_escape(&cur, &tgt, queue) {
                return (None, Some(SymlinkAnomaly::Escape));
            }
            let joined = if tgt.starts_with('/') {
                tgt
            } else {
                let parent = posix_dirname(&cur);
                if parent == "/" {
                    format!("/{tgt}")
                } else {
                    format!("{parent}/{tgt}")
                }
            };
            let Some(next) = posix_normpath(&joined) else {
                return (None, Some(SymlinkAnomaly::Escape));
            };
            cur = next;
        }

        let mut ev = Map::new();
        ev.insert(
            "start_path".to_string(),
            Value::String(canon_path.to_string()),
        );
        ev.insert("max_hops".to_string(), Value::from(max_hops));
        queue.add(
            "OFFLINE_SYMLINK_LOOP_DETECTED",
            SeverityTier::HighRisk,
            "trust_boundary",
            canon_path,
            format!("Symlink chain exceeded max_hops={max_hops} at {canon_path}"),
            ev,
            &[],
            None,
        );
        (None, Some(SymlinkAnomaly::Loop))
    }

    fn pam_module_exists_in_trusted_dirs(&self, mod_name: &str) -> Option<String> {
        if mod_name.starts_with('/') {
            let norm = canonicalize_path(mod_name, false);
            for sdir in self.security_dirs() {
                let pref = format!("{sdir}/");
                if norm.starts_with(&pref) && self.stat_meta(&norm).is_some() {
                    return Some(norm);
                }
            }
            return None;
        }
        for sdir in self.security_dirs() {
            let cand = format!("{sdir}/{mod_name}");
            if self.stat_meta(&cand).is_some() {
                return Some(cand);
            }
        }
        None
    }
}


// =============================================================================
// Helpers: Pattern Matching, Glob, V_pkg Lookup & Lightweight dpkg Loader
// =============================================================================

fn match_suspicious_commands(text: &str) -> Vec<(&'static str, String)> {
    let r = rules();
    let mut hits = Vec::new();
    for line in text.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        for (label, pat) in &r.suspicious_cmds {
            if pat.is_match(stripped) {
                let snippet: String = stripped.chars().take(240).collect();
                hits.push((*label, snippet));
            }
        }
    }
    hits
}

/// Simple safe POSIX fnmatch glob matcher supporting `*` and `?` (zero indexing/panics).
fn fnmatch_glob(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if let (Some(&pc), Some(&tc)) = (p.get(pi), t.get(ti)) {
            if pc == '?' || pc == tc {
                ti = ti.saturating_add(1);
                pi = pi.saturating_add(1);
                continue;
            }
            if pc == '*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi = pi.saturating_add(1);
                continue;
            }
        }
        if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ti = star_ti.saturating_add(1);
            ti = star_ti;
        } else {
            return false;
        }
    }

    while p.get(pi) == Some(&'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

fn is_pkg_owned(path: &str, v_pkg: Option<PkgSource<'_>>, usrmerge: bool) -> Option<bool> {
    let src = v_pkg?;
    match src {
        PkgSource::Oracle(oracle) => {
            let rel = path.trim_start_matches('/');
            Some(oracle.lookup(rel).is_some())
        }
        PkgSource::Map(map) | PkgSource::Anchored { view: map, .. } => {
            if map.is_empty() {
                return None;
            }
            if map.contains_key(path) {
                return Some(true);
            }
            if usrmerge {
                const PAIRS: [(&str, &str); 4] = [
                    ("/bin/", "/usr/bin/"),
                    ("/sbin/", "/usr/sbin/"),
                    ("/lib/", "/usr/lib/"),
                    ("/lib64/", "/usr/lib64/"),
                ];
                for (short, full) in PAIRS {
                    if let Some(rest) = path.strip_prefix(short) {
                        if map.contains_key(&format!("{full}{rest}")) {
                            return Some(true);
                        }
                    } else if let Some(rest) = path.strip_prefix(full) {
                        if map.contains_key(&format!("{short}{rest}")) {
                            return Some(true);
                        }
                    }
                }
            }
            Some(false)
        }
    }
}

/// Lightweight Tier 0 `dpkg` provenance loader reading `/var/lib/dpkg/info/*.list` and `*.md5sums`.
#[must_use]
pub fn load_dpkg_pkg_view(rootfs_dir: &Path) -> PkgView {
    let mut pkg_view = PkgView::new();
    let root_abs = if rootfs_dir.is_absolute() {
        rootfs_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|c| c.join(rootfs_dir))
            .unwrap_or_else(|_| rootfs_dir.to_path_buf())
    };
    let info_dir = root_abs.join("var/lib/dpkg/info");
    if !info_dir.is_dir() {
        return pkg_view;
    }

    let usrmerge = ["bin", "sbin", "lib"].iter().any(|d| {
        fs::symlink_metadata(root_abs.join(d))
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    });

    let Ok(rd) = fs::read_dir(&info_dir) else {
        return pkg_view;
    };

    let mut list_files: Vec<(String, PathBuf)> = Vec::new();
    let mut md5_files: Vec<(String, PathBuf)> = Vec::new();

    for entry in rd.filter_map(Result::ok) {
        let p = entry.path();
        if !fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".list") {
            let pkg = stem.split(':').next().unwrap_or(stem).to_string();
            list_files.push((pkg, p));
        } else if let Some(stem) = name.strip_suffix(".md5sums") {
            let pkg = stem.split(':').next().unwrap_or(stem).to_string();
            md5_files.push((pkg, p));
        }
    }
    list_files.sort_by(|a, b| a.0.cmp(&b.0));
    md5_files.sort_by(|a, b| a.0.cmp(&b.0));

    for (pkg, fp) in list_files {
        if let Ok(raw) = fs::read(&fp) {
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('/') {
                    let cp = canonicalize_path(trimmed, usrmerge);
                    pkg_view.entry(cp).or_insert_with(|| PkgEntry {
                        pkg: pkg.clone(),
                        md5: None,
                        sha256: None,
                        size: None,
                    });
                }
            }
        }
    }

    for (pkg, fp) in md5_files {
        if let Ok(raw) = fs::read(&fp) {
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                let trimmed = line.trim();
                let mut sp = trimmed.splitn(2, char::is_whitespace);
                let (Some(md5_tok), Some(rel_raw)) = (sp.next(), sp.next()) else {
                    continue;
                };
                if md5_tok.len() == 32 && md5_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let rel = rel_raw.trim().trim_start_matches('/');
                    if !rel.is_empty() {
                        let cp = canonicalize_path(&format!("/{rel}"), usrmerge);
                        pkg_view.insert(
                            cp,
                            PkgEntry {
                                pkg: pkg.clone(),
                                md5: Some(md5_tok.to_ascii_lowercase()),
                                sha256: None,
                                size: None,
                            },
                        );
                    }
                }
            }
        }
    }

    pkg_view
}

fn push_node(
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    vector: &str,
    source: &str,
    details: Map<String, Value>,
) {
    *total_seen = total_seen.saturating_add(1);
    if nodes.len() < MAX_PERSISTENCE_GRAPH_NODES {
        nodes.push(PersistenceNode {
            vector: vector.to_string(),
            source: sanitize_str(source),
            details,
        });
    }
}

fn record_ref_binary(refs: &mut BTreeSet<String>, raw_tok: &str) {
    let cleaned = raw_tok
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim_start_matches(['-', '+', '!', '@', ':']);
    if cleaned.starts_with('/') && cleaned.len() > 1 {
        refs.insert(canonicalize_path(cleaned, false));
    }
}


// =============================================================================
// `hearth-recovery` Failsafe Policy Auditor (`P10-06`, `H-01`, `H-02`)
// =============================================================================

fn audit_hearth_recovery_on_fs(
    fs: Option<&dyn OfflineFs>,
    service_path_override: Option<&Path>,
    main_rs_path_override: Option<&Path>,
    service_text_in: Option<&str>,
    main_rs_text_in: Option<&str>,
    queue: &mut PrioritizedFindingQueue,
) -> HearthRecoveryState {
    let mut state = HearthRecoveryState::default();
    let mut service_text: Option<String> = service_text_in.map(str::to_string);
    let mut service_label: Option<String> =
        service_path_override.map(|p| p.to_string_lossy().into_owned());
    let mut main_rs_text: Option<String> = main_rs_text_in.map(str::to_string);
    let main_rs_label: Option<String> =
        main_rs_path_override.map(|p| p.to_string_lossy().into_owned());

    if let Some(ofs) = fs {
        if let Some(hst) = ofs.stat_meta("/etc/hearthd") {
            if (hst.mode & 0o022) != 0 {
                let perm = hst.mode & 0o7777;
                let mut ev = Map::new();
                ev.insert("mode".to_string(), Value::String(format!("0{perm:o}")));
                queue.add(
                    "HEARTH_RECOVERY_UNSAFE_DIR_PERMS",
                    SeverityTier::HighRisk,
                    "hearth_recovery",
                    "/etc/hearthd",
                    format!("/etc/hearthd has group/world-writable mode 0{perm:o}"),
                    ev,
                    &[],
                    None,
                );
            }
        }

        let managed_st = ofs.stat_meta("/etc/hearthd/managed");
        let firewall_st = ofs.stat_meta("/etc/hearthd/firewall");
        state.managed_marker_present = managed_st.is_some();
        state.firewall_file_present = firewall_st.is_some();

        if let Some(fst) = firewall_st {
            if fst.kind == FsEntryKind::Lnk {
                let mut ev = Map::new();
                ev.insert("mode".to_string(), Value::String(format!("0{:o}", fst.mode)));
                queue.add(
                    "HEARTH_RECOVERY_FIREWALL_SYMLINK",
                    SeverityTier::CriticalCompromise,
                    "hearth_recovery",
                    "/etc/hearthd/firewall",
                    "/etc/hearthd/firewall is a symlink (TOCTOU / policy bypass risk)",
                    ev,
                    &[],
                    None,
                );
            } else if (fst.mode & 0o022) != 0 {
                let perm = fst.mode & 0o7777;
                let mut ev = Map::new();
                ev.insert("mode".to_string(), Value::String(format!("0{perm:o}")));
                queue.add(
                    "HEARTH_RECOVERY_UNSAFE_FILE_PERMS",
                    SeverityTier::HighRisk,
                    "hearth_recovery",
                    "/etc/hearthd/firewall",
                    format!("/etc/hearthd/firewall has unsafe writable mode 0{perm:o}"),
                    ev,
                    &[],
                    None,
                );
            }
        }

        for sysd_dir in [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ] {
            for it in ofs.iter_dir(sysd_dir, true, 3, 10_000, queue) {
                let base = posix_basename(&it.path);
                if (base == "hearth-recovery.service" || base == "hearthd.service")
                    && (it.path.contains(".wants/") || it.path.contains(".requires/"))
                {
                    state.managed_systemd_links.push(it.path);
                }
            }
        }

        if service_text.is_none() && service_path_override.is_none() {
            for cand in [
                "/etc/systemd/system/hearth-recovery.service",
                "/usr/lib/systemd/system/hearth-recovery.service",
                "/lib/systemd/system/hearth-recovery.service",
            ] {
                if let Some(raw) = ofs.read_file(cand, DEFAULT_READ_LIMIT, queue) {
                    service_text = Some(String::from_utf8_lossy(&raw).into_owned());
                    service_label = Some(cand.to_string());
                    break;
                }
            }
        }
    }

    if service_text.is_none() {
        if let Some(sp) = service_path_override {
            if let Ok(raw) = fs::read(sp) {
                service_text = Some(String::from_utf8_lossy(&raw).into_owned());
            }
        }
    }
    if main_rs_text.is_none() {
        if let Some(mp) = main_rs_path_override {
            if let Ok(raw) = fs::read(mp) {
                main_rs_text = Some(String::from_utf8_lossy(&raw).into_owned());
            }
        }
    }

    // Check H-01: ConditionPathExists=/etc/hearthd/firewall
    if let Some(ref stxt) = service_text {
        let has_cond = rules()
            .hr_cond_path
            .as_ref()
            .is_some_and(|re| re.is_match(stxt));
        state.service_has_condition_path_exists_firewall = has_cond;
        if has_cond {
            let mut ev = Map::new();
            ev.insert("defect_id".to_string(), Value::String("H-01".to_string()));
            ev.insert(
                "managed_marker_present".to_string(),
                Value::Bool(state.managed_marker_present),
            );
            ev.insert(
                "firewall_file_present".to_string(),
                Value::Bool(state.firewall_file_present),
            );
            queue.add(
                "HEARTH_RECOVERY_CONDITION_BYPASS",
                SeverityTier::CriticalCompromise,
                "hearth_recovery",
                service_label
                    .as_deref()
                    .unwrap_or("/usr/lib/systemd/system/hearth-recovery.service"),
                "H-01 defect: hearth-recovery.service gates startup on ConditionPathExists=/etc/hearthd/firewall; deleting /etc/hearthd/firewall offline skips the unit entirely and bypasses managed-mode failsafe",
                ev,
                &["H-01", "RECOVERY_CONDITION_PATH_BYPASS_H01"],
                None,
            );
        }
    }

    // Active offline bypass state: managed mode enrolled while /etc/hearthd/firewall is missing
    let managed_active = state.managed_marker_present || !state.managed_systemd_links.is_empty();
    if managed_active && !state.firewall_file_present {
        let mut ev = Map::new();
        ev.insert("defect_id".to_string(), Value::String("H-01".to_string()));
        ev.insert(
            "managed_marker_present".to_string(),
            Value::Bool(state.managed_marker_present),
        );
        ev.insert(
            "managed_systemd_links".to_string(),
            Value::Array(
                state
                    .managed_systemd_links
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        ev.insert(
            "service_vulnerable".to_string(),
            Value::Bool(state.service_has_condition_path_exists_firewall),
        );
        queue.add(
            "HEARTH_RECOVERY_MANAGED_FIREWALL_DELETED",
            SeverityTier::CriticalCompromise,
            "hearth_recovery",
            "/etc/hearthd/firewall",
            "Managed HearthAV host has /etc/hearthd/managed (or enrollment links) present while /etc/hearthd/firewall is MISSING",
            ev,
            &["H-01", "RECOVERY_MANAGED_FIREWALL_DELETED"],
            None,
        );
    }

    // Check H-02: main.rs symlink_metadata -> read_to_string TOCTOU
    if let Some(ref mtxt) = main_rs_text {
        let has_sym = mtxt.contains("symlink_metadata(\"/etc/hearthd/firewall\")");
        let has_read = mtxt.contains("read_to_string(\"/etc/hearthd/firewall\")");
        let has_pinned = mtxt.contains("O_NOFOLLOW") && mtxt.contains("take(");
        if has_sym && has_read && !has_pinned {
            state.main_rs_has_firewall_toctou = true;
            let mut ev = Map::new();
            ev.insert("defect_id".to_string(), Value::String("H-02".to_string()));
            queue.add(
                "HEARTH_RECOVERY_FIREWALL_TOCTOU",
                SeverityTier::HighRisk,
                "hearth_recovery",
                main_rs_label
                    .as_deref()
                    .unwrap_or("HearthAV/core/bins/hearth-recovery/src/main.rs"),
                "H-02 defect: hearth-recovery checks symlink_metadata('/etc/hearthd/firewall') then reopens by path string via read_to_string() without O_NOFOLLOW FD pinning",
                ev,
                &["H-02"],
                None,
            );
        }
    }

    state
}

/// Standalone `hearth-recovery` policy auditor (`H-01` / `H-02` / offline `/etc/hearthd`).
pub fn audit_hearth_recovery_policy(
    rootfs_dir: Option<&Path>,
    service_path: Option<&Path>,
    main_rs_path: Option<&Path>,
    service_text: Option<&str>,
    main_rs_text: Option<&str>,
) -> Result<HearthRecoveryAuditReport, CrossViewError> {
    let mut queue = PrioritizedFindingQueue::default();
    let dir_fs = match rootfs_dir {
        Some(p) => Some(SafeDirFs::open(p)?),
        None => None,
    };
    let state = audit_hearth_recovery_on_fs(
        dir_fs.as_ref().map(|f| f as &dyn OfflineFs),
        service_path,
        main_rs_path,
        service_text,
        main_rs_text,
        &mut queue,
    );
    let findings = queue.all_findings(false);
    Ok(HearthRecoveryAuditReport {
        policy_compliant: findings.is_empty(),
        state,
        finding_count: findings.len(),
        findings,
    })
}

// =============================================================================
// Public Persistence Scanner Entrypoints
// =============================================================================

/// Optional configuration for [`scan_persistence_rootfs`].
#[derive(Default)]
pub struct PersistenceScanOptions<'a> {
    pub separate_boot_dir: Option<&'a Path>,
    pub v_pkg: Option<PkgSource<'a>>,
    pub hearth_recovery_service_path: Option<&'a Path>,
    pub hearth_recovery_main_rs_path: Option<&'a Path>,
    pub external_queue: Option<&'a mut PrioritizedFindingQueue>,
}

#[allow(clippy::too_many_arguments)]
fn run_all_audits(
    fs: &dyn OfflineFs,
    rootfs_input: &str,
    separate_boot_dir: Option<&Path>,
    boot_overlay_present: bool,
    v_pkg: Option<PkgSource<'_>>,
    service_path: Option<&Path>,
    main_rs_path: Option<&Path>,
    service_text: Option<&str>,
    main_rs_text: Option<&str>,
    queue: &mut PrioritizedFindingQueue,
) -> PersistenceReport {
    let mut graph_nodes: Vec<PersistenceNode> = Vec::new();
    let mut total_graph_seen = 0usize;
    let mut referenced_binaries: BTreeSet<String> = BTreeSet::new();

    let boot_shadow_audit =
        audit_decoy_boot_shadowing(fs, queue, separate_boot_dir, boot_overlay_present);
    audit_ld_so_preload(
        fs,
        queue,
        v_pkg,
        &mut graph_nodes,
        &mut total_graph_seen,
        &mut referenced_binaries,
    );
    audit_environment(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_sudoers(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_pam(
        fs,
        queue,
        v_pkg,
        &mut graph_nodes,
        &mut total_graph_seen,
        &mut referenced_binaries,
    );
    audit_nsswitch(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_sshd_config(
        fs,
        queue,
        &mut graph_nodes,
        &mut total_graph_seen,
        &mut referenced_binaries,
    );
    audit_systemd(
        fs,
        queue,
        v_pkg,
        &mut graph_nodes,
        &mut total_graph_seen,
        &mut referenced_binaries,
    );
    audit_udev_rules(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_modules_load(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_cron(fs, queue, v_pkg, &mut graph_nodes, &mut total_graph_seen);
    audit_apt_hooks(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_motd_nm_binfmt_dropins(
        fs,
        queue,
        v_pkg,
        &mut graph_nodes,
        &mut total_graph_seen,
        &mut referenced_binaries,
    );
    audit_python_persistence(fs, queue, &mut graph_nodes, &mut total_graph_seen);
    audit_pkg_integrity(fs, queue, v_pkg, &mut graph_nodes, &mut total_graph_seen);

    let hearth_recovery_state = audit_hearth_recovery_on_fs(
        Some(fs),
        service_path,
        main_rs_path,
        service_text,
        main_rs_text,
        queue,
    );

    let findings = queue.all_findings(false);
    let gaps = queue.all_gaps();
    let verdict = queue.verdict();
    let graph_truncated = total_graph_seen > MAX_PERSISTENCE_GRAPH_NODES;

    PersistenceReport {
        schema: PERSISTENCE_REPORT_SCHEMA.to_string(),
        verdict,
        exit_code: verdict.exit_code(),
        rootfs_input: sanitize_str(rootfs_input),
        usrmerge: fs.usrmerge(),
        discovered_security_dirs: fs.security_dirs().to_vec(),
        boot_shadow_audit,
        hearth_recovery_state,
        indicators: queue.indicators(),
        queue_stats: queue.summary_stats(),
        persistence_graph_count: graph_nodes.len(),
        persistence_graph_total_seen: total_graph_seen,
        persistence_graph_truncated: graph_truncated,
        persistence_graph: graph_nodes,
        referenced_binaries: referenced_binaries.into_iter().collect(),
        finding_count: findings.len(),
        gap_count: gaps.len(),
        findings,
        gaps,
    }
}

/// Scan an offline Linux rootfs directory tree for persistence vectors, decoy `/boot`
/// shadowing, symlink escapes/loops, and `hearth-recovery` policy defects.
pub fn scan_persistence_rootfs(
    rootfs_dir: &Path,
    options: PersistenceScanOptions<'_>,
) -> Result<PersistenceReport, CrossViewError> {
    let dir_fs = SafeDirFs::open(rootfs_dir)?;
    let rootfs_label = rootfs_dir.to_string_lossy().into_owned();

    // Auto-load lightweight dpkg provenance if caller did not provide v_pkg
    let auto_pkg = if options.v_pkg.is_none() {
        let loaded = load_dpkg_pkg_view(rootfs_dir);
        if loaded.is_empty() {
            None
        } else {
            Some(loaded)
        }
    } else {
        None
    };
    let effective_pkg = options
        .v_pkg
        .or_else(|| auto_pkg.as_ref().map(PkgSource::Map));

    let mut owned_queue = PrioritizedFindingQueue::default();
    let queue = options.external_queue.unwrap_or(&mut owned_queue);

    Ok(run_all_audits(
        &dir_fs,
        &rootfs_label,
        options.separate_boot_dir,
        false,
        effective_pkg,
        options.hearth_recovery_service_path,
        options.hearth_recovery_main_rs_path,
        None,
        None,
        queue,
    ))
}

/// Zero-mount in-memory persistence scanner operating directly over an extracted virtual file
/// map and symlink map (crucial for `hearthboot-guardian` raw-disk ext4 scanning!).
#[must_use]
pub fn scan_persistence_memory(
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    dpkg_oracle: Option<&DpkgOracle>,
    boot_overlay_present: bool,
) -> PersistenceReport {
    scan_persistence_memory_with_options(
        files,
        symlinks,
        None,
        dpkg_oracle.map(PkgSource::Oracle),
        boot_overlay_present,
        None,
        None,
        None,
    )
}

/// Extended zero-mount in-memory persistence scanner allowing custom file modes, external
/// [`PrioritizedFindingQueue`], `PkgSource`, and optional `hearth-recovery` source text audit.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn scan_persistence_memory_with_options(
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    file_modes: Option<&BTreeMap<String, u32>>,
    v_pkg: Option<PkgSource<'_>>,
    boot_overlay_present: bool,
    hearth_recovery_service_text: Option<&str>,
    hearth_recovery_main_rs_text: Option<&str>,
    external_queue: Option<&mut PrioritizedFindingQueue>,
) -> PersistenceReport {
    let mem_fs = MemoryFs::new(files, symlinks, file_modes);
    let mut owned_queue = PrioritizedFindingQueue::default();
    let queue = external_queue.unwrap_or(&mut owned_queue);

    run_all_audits(
        &mem_fs,
        "<memory>",
        None,
        boot_overlay_present,
        v_pkg,
        None,
        None,
        hearth_recovery_service_text,
        hearth_recovery_main_rs_text,
        queue,
    )
}

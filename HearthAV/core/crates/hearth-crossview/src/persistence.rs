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

// -----------------------------------------------------------------------------
// SafeDirFs: #![forbid(unsafe_code)] Pinned Offline Directory Walker
// -----------------------------------------------------------------------------

struct SafeDirFs {
    root_abs: PathBuf,
    usrmerge: bool,
    security_dirs: Vec<String>,
}

impl SafeDirFs {
    fn open(root_dir: &Path) -> Result<Self, CrossViewError> {
        let root_abs = if root_dir.is_absolute() {
            root_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(root_dir)
        };
        let meta = fs::symlink_metadata(&root_abs)?;
        if !meta.is_dir() {
            return Err(CrossViewError::PathError {
                path: root_abs,
                reason: "offline rootfs path is not a directory".to_string(),
            });
        }

        let usrmerge = ["bin", "sbin", "lib"].iter().any(|d| {
            let p = root_abs.join(d);
            if let Ok(st) = fs::symlink_metadata(&p) {
                if st.file_type().is_symlink() {
                    if let Ok(tgt) = fs::read_link(&p) {
                        let ts = tgt.to_string_lossy();
                        let trimmed = ts.trim_start_matches('/');
                        return trimmed == format!("usr/{d}")
                            || trimmed.ends_with(&format!("/usr/{d}"));
                    }
                }
            }
            false
        });

        let mut fs_obj = Self {
            root_abs,
            usrmerge,
            security_dirs: Vec::new(),
        };
        fs_obj.security_dirs = fs_obj.discover_security_dirs();
        Ok(fs_obj)
    }

    /// Resolve a target path under `self.root_abs` strictly verifying that NO intermediate
    /// directory component is a symlink (zero escapes out of rootfs).
    fn resolve_pinned_no_intermediate_symlink(
        &self,
        canon_path: &str,
        queue: Option<&mut PrioritizedFindingQueue>,
    ) -> Option<PathBuf> {
        let parts: Vec<&str> = canon_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.contains(&"..") {
            return None;
        }
        let mut cur = self.root_abs.clone();
        let mut cur_canon = String::new();
        let mut q = queue;
        let last_idx = parts.len().saturating_sub(1);
        for (idx, part) in parts.iter().enumerate() {
            cur_canon.push('/');
            cur_canon.push_str(part);
            cur.push(part);
            let st = fs::symlink_metadata(&cur).ok()?;
            if idx < last_idx {
                if st.file_type().is_symlink() {
                    if let Some(q_ref) = q.as_deref_mut() {
                        let tgt = fs::read_link(&cur)
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        check_symlink_escape(&cur_canon, &tgt, q_ref);
                    }
                    return None;
                }
                if !st.file_type().is_dir() {
                    return None;
                }
            }
        }
        Some(cur)
    }

    fn discover_security_dirs(&self) -> Vec<String> {
        let mut candidates = vec![
            "/usr/lib/security".to_string(),
            "/usr/lib64/security".to_string(),
            "/lib/security".to_string(),
            "/lib64/security".to_string(),
        ];
        for lib_root in ["/usr/lib", "/lib"] {
            for name in self.list_dir_names(lib_root) {
                if name.contains("-linux-") {
                    candidates.push(format!("{lib_root}/{name}/security"));
                }
            }
        }
        let mut verified = Vec::new();
        let mut seen = BTreeSet::new();
        for c in candidates {
            if seen.contains(&c) {
                continue;
            }
            if let Some(meta) = self.stat_meta(&c) {
                if meta.kind == FsEntryKind::Dir {
                    seen.insert(c.clone());
                    verified.push(c);
                }
            }
        }
        verified
    }
}

impl OfflineFs for SafeDirFs {
    fn usrmerge(&self) -> bool {
        self.usrmerge
    }

    fn security_dirs(&self) -> &[String] {
        &self.security_dirs
    }

    fn stat_meta(&self, canon_path: &str) -> Option<FsEntryMeta> {
        let host_p = self.resolve_pinned_no_intermediate_symlink(canon_path, None)?;
        let st = fs::symlink_metadata(host_p).ok()?;
        let kind = if st.file_type().is_symlink() {
            FsEntryKind::Lnk
        } else if st.file_type().is_dir() {
            FsEntryKind::Dir
        } else if st.file_type().is_file() {
            FsEntryKind::Reg
        } else {
            FsEntryKind::Other
        };
        Some(FsEntryMeta {
            kind,
            mode: st.mode(),
        })
    }

    fn read_symlink_raw(&self, canon_path: &str) -> Option<String> {
        let host_p = self.resolve_pinned_no_intermediate_symlink(canon_path, None)?;
        let st = fs::symlink_metadata(&host_p).ok()?;
        if !st.file_type().is_symlink() {
            return None;
        }
        fs::read_link(host_p)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn read_file(
        &self,
        canon_path: &str,
        max_bytes: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Option<Vec<u8>> {
        let canon = canonicalize_path(canon_path, false);
        let host_p = self.resolve_pinned_no_intermediate_symlink(&canon, Some(queue))?;
        let st = fs::symlink_metadata(&host_p).ok()?;
        if st.file_type().is_symlink() {
            let tgt = fs::read_link(&host_p)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            check_symlink_escape(&canon, &tgt, queue);
            return None;
        }
        if !st.file_type().is_file() {
            return None;
        }

        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&host_p)
        {
            Ok(f) => f,
            Err(exc) => {
                let mut ev = Map::new();
                ev.insert("error".to_string(), Value::String(exc.to_string()));
                queue.add_gap(
                    "PERSIST_FILE_UNREADABLE",
                    &canon,
                    format!("Unable to read persistence file {canon}: {exc}"),
                    ev,
                    None,
                );
                return None;
            }
        };

        let Ok(fst) = file.metadata() else {
            return None;
        };
        if !fst.is_file() {
            return None;
        }

        let mut buf = Vec::new();
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if file.take(limit).read_to_end(&mut buf).is_err() {
            return None;
        }
        Some(buf)
    }

    fn iter_dir(
        &self,
        rel_dir: &str,
        recursive: bool,
        max_depth: usize,
        max_entries: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Vec<DirItem> {
        let base_canon = canonicalize_path(rel_dir, false);
        let Some(base_host) = self.resolve_pinned_no_intermediate_symlink(&base_canon, Some(queue))
        else {
            return Vec::new();
        };
        let Ok(base_st) = fs::symlink_metadata(&base_host) else {
            return Vec::new();
        };
        if !base_st.is_dir() {
            return Vec::new();
        }

        let mut results: Vec<DirItem> = Vec::new();
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(base_host, base_canon, 0)];
        let mut seen = 0usize;

        while let Some((cur_host, cur_canon, depth)) = stack.pop() {
            if depth > max_depth {
                queue.add_gap(
                    "PERSIST_DIR_DEPTH_EXCEEDED",
                    &cur_canon,
                    format!("Directory depth exceeded {max_depth}"),
                    Map::new(),
                    None,
                );
                continue;
            }

            let Ok(rd) = fs::read_dir(&cur_host) else {
                continue;
            };
            let mut entries: Vec<(Vec<u8>, PathBuf)> = rd
                .filter_map(Result::ok)
                .map(|e| (e.file_name().as_bytes().to_vec(), e.path()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for (raw_name, child_host) in entries {
                if seen >= max_entries {
                    queue.add_gap(
                        "PERSIST_DIR_ENTRY_CAP",
                        &cur_canon,
                        format!("Directory entry cap {max_entries} reached"),
                        Map::new(),
                        None,
                    );
                    break;
                }
                seen = seen.saturating_add(1);

                let hygiene = sanitize_bytes_path(&raw_name);
                let child_canon = if cur_canon == "/" {
                    format!("/{}", hygiene.text)
                } else {
                    format!("{cur_canon}/{}", hygiene.text)
                };

                if is_esp_random_seed_path(&child_canon) {
                    continue;
                }

                if hygiene.bidi_detected {
                    let mut ev = Map::new();
                    ev.insert("raw_hex".to_string(), Value::String(hygiene.raw_hex));
                    ev.insert("sanitized".to_string(), Value::String(child_canon.clone()));
                    ev.insert(
                        "bidi_codepoints".to_string(),
                        Value::Array(
                            hygiene
                                .bidi_codepoints
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                    queue.add(
                        "FILENAME_BIDI_OVERRIDE_DETECTED",
                        SeverityTier::HighRisk,
                        "filename_hygiene",
                        &child_canon,
                        format!("Unicode Bidi override character detected in filename under {cur_canon}"),
                        ev,
                        &[],
                        None,
                    );
                }

                let Ok(st) = fs::symlink_metadata(&child_host) else {
                    continue;
                };

                if st.file_type().is_symlink() {
                    let tgt = fs::read_link(&child_host)
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !check_symlink_escape(&child_canon, &tgt, queue) {
                        self.resolve_symlink_pinned(&child_canon, 8, queue);
                    }
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Lnk,
                        symlink_target: Some(tgt),
                    });
                } else if st.file_type().is_dir() {
                    results.push(DirItem {
                        path: child_canon.clone(),
                        kind: FsEntryKind::Dir,
                        symlink_target: None,
                    });
                    if recursive && depth < max_depth {
                        stack.push((child_host, child_canon, depth.saturating_add(1)));
                    }
                } else if st.file_type().is_file() {
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Reg,
                        symlink_target: None,
                    });
                } else {
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Other,
                        symlink_target: None,
                    });
                }
            }
        }

        results.sort_by(|a, b| a.path.cmp(&b.path));
        results
    }

    fn list_dir_names(&self, dir: &str) -> Vec<String> {
        let canon = canonicalize_path(dir, false);
        let Some(host_p) = self.resolve_pinned_no_intermediate_symlink(&canon, None) else {
            return Vec::new();
        };
        let Ok(rd) = fs::read_dir(host_p) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

// -----------------------------------------------------------------------------
// MemoryFs: Zero-Mount In-Memory Virtual Filesystem (for hearthboot-guardian)
// -----------------------------------------------------------------------------

struct MemoryFs<'a> {
    files: BTreeMap<String, &'a [u8]>,
    symlinks: BTreeMap<String, String>,
    raw_names_by_canon: BTreeMap<String, String>,
    dirs: BTreeSet<String>,
    modes: BTreeMap<String, u32>,
    usrmerge: bool,
    security_dirs: Vec<String>,
}

impl<'a> MemoryFs<'a> {
    fn new(
        files_in: &'a BTreeMap<String, Vec<u8>>,
        symlinks_in: &BTreeMap<String, String>,
        modes_in: Option<&BTreeMap<String, u32>>,
    ) -> Self {
        let mut files = BTreeMap::new();
        let mut symlinks = BTreeMap::new();
        let mut raw_names_by_canon = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        dirs.insert("/".to_string());

        let add_parents = |p: &str, dir_set: &mut BTreeSet<String>| {
            let mut cur = posix_dirname(p);
            loop {
                dir_set.insert(cur.clone());
                if cur == "/" {
                    break;
                }
                cur = posix_dirname(&cur);
            }
        };

        for (raw_p, data) in files_in {
            let clean = canonicalize_path(raw_p, false);
            raw_names_by_canon.insert(clean.clone(), raw_p.clone());
            add_parents(&clean, &mut dirs);
            files.insert(clean, data.as_slice());
        }

        for (raw_p, tgt) in symlinks_in {
            let clean = canonicalize_path(raw_p, false);
            raw_names_by_canon.insert(clean.clone(), raw_p.clone());
            add_parents(&clean, &mut dirs);
            symlinks.insert(clean, tgt.clone());
        }

        let mut modes = BTreeMap::new();
        if let Some(m_in) = modes_in {
            for (k, &v) in m_in {
                modes.insert(canonicalize_path(k, false), v);
            }
        }

        let usrmerge = ["/bin", "/sbin", "/lib"].iter().any(|d| {
            symlinks.get(*d).is_some_and(|tgt| {
                let t = tgt.trim_start_matches('/');
                let name = d.trim_start_matches('/');
                t == format!("usr/{name}") || t.ends_with(&format!("/usr/{name}"))
            })
        });

        let mut mem = Self {
            files,
            symlinks,
            raw_names_by_canon,
            dirs,
            modes,
            usrmerge,
            security_dirs: Vec::new(),
        };
        mem.security_dirs = mem.discover_security_dirs();
        mem
    }

    fn discover_security_dirs(&self) -> Vec<String> {
        let mut candidates = vec![
            "/usr/lib/security".to_string(),
            "/usr/lib64/security".to_string(),
            "/lib/security".to_string(),
            "/lib64/security".to_string(),
        ];
        for lib_root in ["/usr/lib", "/lib"] {
            for name in self.list_dir_names(lib_root) {
                if name.contains("-linux-") {
                    candidates.push(format!("{lib_root}/{name}/security"));
                }
            }
        }
        let mut verified = Vec::new();
        let mut seen = BTreeSet::new();
        for c in candidates {
            if !seen.contains(&c) && self.dirs.contains(&c) {
                seen.insert(c.clone());
                verified.push(c);
            }
        }
        verified
    }
}

impl OfflineFs for MemoryFs<'_> {
    fn usrmerge(&self) -> bool {
        self.usrmerge
    }

    fn security_dirs(&self) -> &[String] {
        &self.security_dirs
    }

    fn stat_meta(&self, canon_path: &str) -> Option<FsEntryMeta> {
        let p = canonicalize_path(canon_path, false);
        if self.symlinks.contains_key(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o120_777);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Lnk,
                mode,
            });
        }
        if self.files.contains_key(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o100_644);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Reg,
                mode,
            });
        }
        if self.dirs.contains(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o040_755);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Dir,
                mode,
            });
        }
        None
    }

    fn read_symlink_raw(&self, canon_path: &str) -> Option<String> {
        let p = canonicalize_path(canon_path, false);
        self.symlinks.get(&p).cloned()
    }

    fn read_file(
        &self,
        canon_path: &str,
        max_bytes: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Option<Vec<u8>> {
        let p = canonicalize_path(canon_path, false);
        if let Some(tgt) = self.symlinks.get(&p) {
            check_symlink_escape(&p, tgt, queue);
            return None;
        }
        let data = self.files.get(&p)?;
        let take = data.len().min(max_bytes);
        Some(data.get(..take).unwrap_or_default().to_vec())
    }

    fn iter_dir(
        &self,
        rel_dir: &str,
        recursive: bool,
        max_depth: usize,
        max_entries: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Vec<DirItem> {
        let base = canonicalize_path(rel_dir, false);
        if !self.dirs.contains(&base) {
            return Vec::new();
        }
        let prefix = if base == "/" {
            "/".to_string()
        } else {
            format!("{base}/")
        };

        let mut results: Vec<DirItem> = Vec::new();
        let mut seen = 0usize;

        let depth_of = |p: &str| -> Option<usize> {
            let rest = p.strip_prefix(&prefix)?;
            if rest.is_empty() {
                return None;
            }
            let slash_cnt = rest.bytes().filter(|&b| b == b'/').count();
            if !recursive && slash_cnt > 0 {
                return None;
            }
            if slash_cnt > max_depth {
                return None;
            }
            Some(slash_cnt)
        };

        let check_hygiene = |p: &str, q: &mut PrioritizedFindingQueue| -> String {
            let raw_orig = self
                .raw_names_by_canon
                .get(p)
                .map_or(p, String::as_str);
            let h = sanitize_bytes_path(raw_orig.as_bytes());
            if h.bidi_detected {
                let mut ev = Map::new();
                ev.insert("raw_hex".to_string(), Value::String(h.raw_hex));
                ev.insert("sanitized".to_string(), Value::String(h.text.clone()));
                q.add(
                    "FILENAME_BIDI_OVERRIDE_DETECTED",
                    SeverityTier::HighRisk,
                    "filename_hygiene",
                    &h.text,
                    format!("Unicode Bidi override character detected in filename under {base}"),
                    ev,
                    &[],
                    None,
                );
            }
            h.text
        };

        for d in &self.dirs {
            if seen >= max_entries {
                break;
            }
            if depth_of(d).is_some() && !is_esp_random_seed_path(d) {
                seen = seen.saturating_add(1);
                results.push(DirItem {
                    path: d.clone(),
                    kind: FsEntryKind::Dir,
                    symlink_target: None,
                });
            }
        }

        for p in self.files.keys() {
            if seen >= max_entries {
                break;
            }
            if depth_of(p).is_some() && !is_esp_random_seed_path(p) {
                seen = seen.saturating_add(1);
                let safe_p = check_hygiene(p, queue);
                results.push(DirItem {
                    path: safe_p,
                    kind: FsEntryKind::Reg,
                    symlink_target: None,
                });
            }
        }

        for (p, tgt) in &self.symlinks {
            if seen >= max_entries {
                break;
            }
            if depth_of(p).is_some() && !is_esp_random_seed_path(p) {
                seen = seen.saturating_add(1);
                let safe_p = check_hygiene(p, queue);
                if !check_symlink_escape(&safe_p, tgt, queue) {
                    self.resolve_symlink_pinned(p, 8, queue);
                }
                results.push(DirItem {
                    path: safe_p,
                    kind: FsEntryKind::Lnk,
                    symlink_target: Some(tgt.clone()),
                });
            }
        }

        results.sort_by(|a, b| a.path.cmp(&b.path));
        results
    }

    fn list_dir_names(&self, dir: &str) -> Vec<String> {
        let base = canonicalize_path(dir, false);
        let prefix = if base == "/" {
            "/".to_string()
        } else {
            format!("{base}/")
        };
        let mut names = BTreeSet::new();
        for p in self
            .dirs
            .iter()
            .chain(self.files.keys())
            .chain(self.symlinks.keys())
        {
            if let Some(rest) = p.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').next() {
                    if !first.is_empty() {
                        names.insert(first.to_string());
                    }
                }
            }
        }
        names.into_iter().collect()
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
        PkgSource::Map(map) => {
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
// Individual Persistence Vector Auditors (Generic over OfflineFs!)
// =============================================================================

fn audit_decoy_boot_shadowing(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    separate_boot_dir: Option<&Path>,
    boot_overlay_present: bool,
) -> BootShadowAudit {
    let mut fstab_has_separate_boot = false;
    let mut fstab_boot_spec: Option<String> = None;
    let mut fstab_has_efi = false;

    if let Some(raw) = fs.read_file("/etc/fstab", DEFAULT_READ_LIMIT, queue) {
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = s.split_whitespace().collect();
            if let (Some(&spec), Some(&mp)) = (cols.first(), cols.get(1)) {
                if mp == "/boot" {
                    fstab_has_separate_boot = true;
                    fstab_boot_spec = Some(spec.to_string());
                } else if mp == "/boot/efi" {
                    fstab_has_efi = true;
                }
            }
        }
    }

    let underlying_boot_files: Vec<String> = fs
        .iter_dir("/boot", true, 4, 10_000, queue)
        .into_iter()
        .filter(|it| {
            matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                && !is_esp_random_seed_path(&it.path)
                && !it.path.starts_with("/boot/efi/")
        })
        .map(|it| it.path)
        .collect();

    let mut separate_boot_files: Vec<String> = Vec::new();
    if let Some(sep_dir) = separate_boot_dir {
        if let Ok(boot_fs) = SafeDirFs::open(sep_dir) {
            separate_boot_files = boot_fs
                .iter_dir("/", true, 4, 10_000, queue)
                .into_iter()
                .filter(|it| {
                    matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                        && !is_esp_random_seed_path(&it.path)
                })
                .map(|it| format!("/boot{}", it.path))
                .collect();
        }
    }

    let shadowed = (fstab_has_separate_boot
        || separate_boot_dir.is_some()
        || boot_overlay_present)
        && !underlying_boot_files.is_empty();

    if shadowed {
        let mut ev = Map::new();
        ev.insert(
            "fstab_has_separate_boot".to_string(),
            Value::Bool(fstab_has_separate_boot),
        );
        ev.insert(
            "fstab_boot_spec".to_string(),
            fstab_boot_spec.map_or(Value::Null, Value::String),
        );
        ev.insert(
            "underlying_rootfs_boot_files".to_string(),
            Value::Array(
                underlying_boot_files
                    .iter()
                    .take(32)
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        ev.insert(
            "separate_boot_files_count".to_string(),
            Value::from(separate_boot_files.len()),
        );
        queue.add(
            "OFFLINE_DECOY_BOOT_SHADOWING",
            SeverityTier::CriticalCompromise,
            "boot_chain",
            "/boot",
            format!(
                "Decoy /boot mountpoint shadowing detected: rootfs /boot contains {} hidden file(s) underneath separate /boot mount",
                underlying_boot_files.len()
            ),
            ev,
            &["D1-09A", "O-03"],
            None,
        );
    }

    let underlying_efi_files: Vec<String> = fs
        .iter_dir("/boot/efi", true, 4, 10_000, queue)
        .into_iter()
        .filter(|it| {
            matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                && !is_esp_random_seed_path(&it.path)
        })
        .map(|it| it.path)
        .collect();

    if fstab_has_efi && !underlying_efi_files.is_empty() {
        let mut ev = Map::new();
        ev.insert(
            "underlying_efi_files".to_string(),
            Value::Array(
                underlying_efi_files
                    .iter()
                    .take(32)
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        queue.add(
            "OFFLINE_DECOY_ESP_SHADOWING",
            SeverityTier::HighRisk,
            "boot_chain",
            "/boot/efi",
            format!(
                "Hidden files ({}) found on rootfs under /boot/efi mountpoint",
                underlying_efi_files.len()
            ),
            ev,
            &["O-03"],
            None,
        );
    }

    BootShadowAudit {
        fstab_has_separate_boot,
        underlying_boot_files_count: underlying_boot_files.len(),
        separate_boot_files_count: separate_boot_files.len(),
        decoy_boot_shadowing_detected: shadowed,
    }
}

fn audit_ld_so_preload(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let Some(raw) = fs.read_file("/etc/ld.so.preload", DEFAULT_READ_LIMIT, queue) else {
        return;
    };
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let lib_path = line.trim();
        if lib_path.is_empty() || lib_path.starts_with('#') {
            continue;
        }
        let owned = is_pkg_owned(lib_path, v_pkg, fs.usrmerge());
        record_ref_binary(refs, lib_path);
        let mut details = Map::new();
        details.insert("target".to_string(), Value::String(lib_path.to_string()));
        details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
        push_node(nodes, total_seen, "ld_so_preload", "/etc/ld.so.preload", details);

        let mut ev = Map::new();
        ev.insert("library".to_string(), Value::String(lib_path.to_string()));
        ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
        queue.add(
            "PERSIST_LD_SO_PRELOAD",
            SeverityTier::CriticalCompromise,
            "persistence",
            "/etc/ld.so.preload",
            format!("Active /etc/ld.so.preload entry injects shared library '{lib_path}' into every dynamic binary"),
            ev,
            &["PERSISTENCE_LD_SO_PRELOAD"],
            None,
        );
    }
}

fn audit_environment(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    const DANGEROUS_VARS: [&str; 7] = [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "BASH_ENV",
        "PROMPT_COMMAND",
        "ENV",
    ];
    let mut targets = vec!["/etc/environment".to_string()];
    for it in fs.iter_dir("/etc/environment.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            targets.push(it.path);
        }
    }
    let exp_re = rules().env_export_prefix.as_ref();
    for tpath in targets {
        let Some(raw) = fs.read_file(&tpath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let s_clean = exp_re.map_or(s, |re| {
                if let Some(m) = re.find(s) {
                    s.get(m.end()..).unwrap_or(s)
                } else {
                    s
                }
            });
            if let Some((k_raw, v_raw)) = s_clean.split_once('=') {
                let k = k_raw.trim();
                if DANGEROUS_VARS.contains(&k) {
                    let sev = if k == "LD_PRELOAD" || k == "LD_AUDIT" {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    };
                    let mut details = Map::new();
                    details.insert("var".to_string(), Value::String(k.to_string()));
                    details.insert("value".to_string(), Value::String(v_raw.trim().to_string()));
                    push_node(nodes, total_seen, "environment", &tpath, details);

                    let mut ev = Map::new();
                    ev.insert("variable".to_string(), Value::String(k.to_string()));
                    let snippet: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_ENVIRONMENT_INJECTION",
                        sev,
                        "persistence",
                        &tpath,
                        format!("Dangerous environment variable injection '{k}' in {tpath}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_sudoers(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets = vec!["/etc/sudoers".to_string()];
    for it in fs.iter_dir("/etc/sudoers.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg && posix_basename(&it.path) != "README" {
            targets.push(it.path);
        }
    }
    let r = rules();
    for spath in targets {
        let Some(raw) = fs.read_file(&spath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() {
                continue;
            }
            if s.starts_with("#includedir ")
                || s.starts_with("@includedir ")
                || s.starts_with("#include ")
                || s.starts_with("@include ")
            {
                let inc_target = s
                    .split_once(char::is_whitespace)
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or("");
                if !inc_target.starts_with("/etc/sudoers.d") {
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(s.to_string()));
                    push_node(nodes, total_seen, "sudoers", &spath, details);
                    let mut ev = Map::new();
                    let snippet: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_SUDOERS_UNTRUSTED_INCLUDE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &spath,
                        format!("Sudoers includes untrusted external path '{inc_target}'"),
                        ev,
                        &[],
                        None,
                    );
                }
                continue;
            }
            if s.starts_with('#') {
                continue;
            }
            if r.sudoers_env_keep.as_ref().is_some_and(|re| re.is_match(s)) {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(s.to_string()));
                push_node(nodes, total_seen, "sudoers", &spath, details);
                let mut ev = Map::new();
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_SUDOERS_ENV_KEEP_HIJACK",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("Sudoers preserves dangerous loader env var in {spath}"),
                    ev,
                    &[],
                    None,
                );
            } else if r
                .sudoers_nopasswd_all
                .as_ref()
                .is_some_and(|re| re.is_match(s))
            {
                let principal = s.split_whitespace().next().unwrap_or("unknown");
                let mut details = Map::new();
                details.insert("principal".to_string(), Value::String(principal.to_string()));
                details.insert("rule".to_string(), Value::String(s.to_string()));
                push_node(nodes, total_seen, "sudoers", &spath, details);

                let mut ev = Map::new();
                ev.insert("principal".to_string(), Value::String(principal.to_string()));
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_SUDOERS_NOPASSWD_ALL",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("Passwordless full root sudo rule (NOPASSWD: ALL) for '{principal}' in {spath}"),
                    ev,
                    &["PERSISTENCE_SUDOERS_NOPASSWD"],
                    None,
                );
            } else {
                for (label, snippet) in match_suspicious_commands(s) {
                    let mut details = Map::new();
                    details.insert("rule".to_string(), Value::String(snippet.clone()));
                    push_node(nodes, total_seen, "sudoers", &spath, details);
                    let mut ev = Map::new();
                    ev.insert("pattern".to_string(), Value::String(label.to_string()));
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_SUDOERS_SUSPICIOUS_RULE",
                        SeverityTier::HighRisk,
                        "persistence",
                        &spath,
                        format!("Suspicious sudoers command rule ({label}) in {spath}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_pam(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let r = rules();
    let Some(pam_re) = r.pam_line.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/pam.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with("@include") {
                continue;
            }
            let s_norm = s.trim_start_matches('-');
            let Some(caps) = pam_re.captures(s_norm) else {
                continue;
            };
            let mod_token = caps.get(2).map_or("", |m| m.as_str());
            let args_str = caps.get(3).map_or("", |m| m.as_str()).trim();
            if !mod_token.ends_with(".so") {
                continue;
            }

            let resolved = fs.pam_module_exists_in_trusted_dirs(mod_token);
            if let Some(ref res_path) = resolved {
                record_ref_binary(refs, res_path);
            } else if mod_token.starts_with('/') {
                record_ref_binary(refs, mod_token);
            }

            let mut details = Map::new();
            details.insert("module".to_string(), Value::String(mod_token.to_string()));
            details.insert(
                "resolved".to_string(),
                resolved.clone().map_or(Value::Null, Value::String),
            );
            push_node(nodes, total_seen, "pam", &it.path, details);

            let trusted_dirs_json = Value::Array(
                fs.security_dirs()
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            );

            if mod_token.starts_with('/') && resolved.is_none() {
                let mut ev = Map::new();
                ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                ev.insert("trusted_dirs".to_string(), trusted_dirs_json);
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_PAM_UNTRUSTED_MODULE",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &it.path,
                    format!(
                        "PAM config {} loads module outside trusted multi-arch security dirs: {mod_token}",
                        it.path
                    ),
                    ev,
                    &[],
                    None,
                );
            } else if resolved.is_none() && !fs.security_dirs().is_empty() {
                if !s.starts_with('-') {
                    let mut ev = Map::new();
                    ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                    ev.insert("trusted_dirs".to_string(), trusted_dirs_json);
                    queue.add(
                        "PERSIST_PAM_MISSING_MODULE",
                        SeverityTier::MediumSuspicious,
                        "persistence",
                        &it.path,
                        format!(
                            "PAM module '{mod_token}' referenced in {} not found in security dirs",
                            it.path
                        ),
                        ev,
                        &[],
                        None,
                    );
                }
            } else if let Some(res_path) = resolved {
                let owned = is_pkg_owned(&res_path, v_pkg, fs.usrmerge());
                if owned == Some(false) {
                    let mut ev = Map::new();
                    ev.insert("pam_config".to_string(), Value::String(it.path.clone()));
                    ev.insert("module_path".to_string(), Value::String(res_path.clone()));
                    queue.add(
                        "PERSIST_PAM_UNOWNED_MODULE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &res_path,
                        format!(
                            "PAM module {res_path} referenced by {} is NOT owned by any OS package",
                            it.path
                        ),
                        ev,
                        &["PERSISTENCE_PAM_UNOWNED_MODULE"],
                        None,
                    );
                }
            }

            if posix_basename(mod_token) == "pam_exec.so" {
                let hits = match_suspicious_commands(args_str);
                let exec_target = r
                    .pam_exec_target
                    .as_ref()
                    .and_then(|re| re.captures(args_str))
                    .and_then(|c| c.get(1))
                    .map_or("", |m| m.as_str());
                if !exec_target.is_empty() {
                    record_ref_binary(refs, exec_target);
                }
                let untrusted_target = !exec_target.is_empty()
                    && !exec_target.starts_with("/usr/sbin/")
                    && !exec_target.starts_with("/usr/lib/")
                    && !exec_target.starts_with("/usr/libexec/");
                if !hits.is_empty() || untrusted_target {
                    let mut ev = Map::new();
                    ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                    let a_snip: String = args_str.chars().take(240).collect();
                    ev.insert("args".to_string(), Value::String(a_snip));
                    ev.insert("target".to_string(), Value::String(exec_target.to_string()));
                    let s_snip: String = args_str.chars().take(160).collect();
                    queue.add(
                        "PERSIST_PAM_EXEC_HOOK",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!("Suspicious pam_exec.so command hook in {}: {s_snip}", it.path),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_nsswitch(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(raw) = fs.read_file("/etc/nsswitch.conf", DEFAULT_READ_LIMIT, queue) else {
        return;
    };
    let br_re = rules().nss_brackets.as_ref();
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let Some((db_raw, rest)) = s.split_once(':') else {
            continue;
        };
        let db = db_raw.trim();
        let cleaned = br_re.map_or_else(
            || rest.to_string(),
            |re| re.replace_all(rest, " ").into_owned(),
        );
        for module in cleaned.split_whitespace() {
            if !STANDARD_NSS_MODULES.contains(&module) {
                let mut details = Map::new();
                details.insert("db".to_string(), Value::String(db.to_string()));
                details.insert("module".to_string(), Value::String(module.to_string()));
                push_node(nodes, total_seen, "nsswitch", "/etc/nsswitch.conf", details);

                let mut ev = Map::new();
                ev.insert("database".to_string(), Value::String(db.to_string()));
                ev.insert("module".to_string(), Value::String(module.to_string()));
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_NSSWITCH_ROGUE_MODULE",
                    SeverityTier::HighRisk,
                    "persistence",
                    "/etc/nsswitch.conf",
                    format!("Non-standard NSS module '{module}' configured for database '{db}'"),
                    ev,
                    &["PERSISTENCE_NSSWITCH_ROGUE_MODULE"],
                    None,
                );
            }
        }
    }
}

fn audit_sshd_config(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let mut queue_paths: VecDeque<(String, usize)> = VecDeque::new();
    queue_paths.push_back(("/etc/ssh/sshd_config".to_string(), 0));
    for it in fs.iter_dir("/etc/ssh/sshd_config.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            queue_paths.push_back((it.path, 0));
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some((spath, depth)) = queue_paths.pop_front() {
        if visited.contains(&spath) || depth > 4 {
            continue;
        }
        visited.insert(spath.clone());

        let Some(raw) = fs.read_file(&spath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let Some((k_raw, v_raw)) = s.split_once(char::is_whitespace) else {
                continue;
            };
            let key = k_raw.to_ascii_lowercase();
            let val = v_raw.trim();

            if key == "include" {
                for pattern in val.split_whitespace() {
                    let pat_joined = if pattern.starts_with('/') {
                        pattern.to_string()
                    } else {
                        format!("/etc/ssh/{pattern}")
                    };
                    let pat_norm = canonicalize_path(&pat_joined, false);
                    let base_pat = posix_basename(&pat_norm);
                    let is_standard_dropin = pat_norm.starts_with("/etc/ssh/sshd_config.d/")
                        && !base_pat.starts_with('.');
                    let is_hidden_or_untrusted =
                        pat_norm.contains("/.") || base_pat.starts_with('.') || !is_standard_dropin;

                    let parent_dir = posix_dirname(&pat_norm);
                    let mut matched_files: Vec<String> = Vec::new();
                    if base_pat.contains('*') || base_pat.contains('?') {
                        for cand in fs.iter_dir(&parent_dir, false, 8, 10_000, queue) {
                            if cand.kind == FsEntryKind::Reg
                                && fnmatch_glob(posix_basename(&cand.path), base_pat)
                            {
                                matched_files.push(cand.path);
                            }
                        }
                    } else if fs.stat_meta(&pat_norm).is_some() {
                        matched_files.push(pat_norm.clone());
                    }

                    if is_hidden_or_untrusted && !matched_files.is_empty() {
                        for mf in &matched_files {
                            let mut details = Map::new();
                            details.insert("included".to_string(), Value::String(mf.clone()));
                            push_node(nodes, total_seen, "sshd_include", &spath, details);

                            let mut ev = Map::new();
                            ev.insert("source".to_string(), Value::String(spath.clone()));
                            ev.insert("pattern".to_string(), Value::String(pattern.to_string()));
                            ev.insert("included_path".to_string(), Value::String(mf.clone()));
                            queue.add(
                                "PERSIST_SSHD_HIDDEN_INCLUDE",
                                SeverityTier::HighRisk,
                                "persistence",
                                mf,
                                format!("SSHD config {spath} uses non-standard/hidden Include directive targeting {mf}"),
                                ev,
                                &["PERSISTENCE_SSH_HIDDEN_INCLUDE"],
                                None,
                            );
                        }
                    }
                    for mf in matched_files {
                        if !visited.contains(&mf) {
                            queue_paths.push_back((mf, depth.saturating_add(1)));
                        }
                    }
                }
            } else if key == "authorizedkeyscommand" && !val.eq_ignore_ascii_case("none") {
                if let Some(bin) = val.split_whitespace().next() {
                    record_ref_binary(refs, bin);
                }
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                let snip: String = val.chars().take(240).collect();
                ev.insert("value".to_string(), Value::String(snip));
                queue.add(
                    "PERSIST_SSHD_AUTHORIZED_KEYS_CMD",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("SSHD AuthorizedKeysCommand backdoor/hook configured in {spath}: {val}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "forcecommand" && !val.eq_ignore_ascii_case("none") {
                if let Some(bin) = val.split_whitespace().next() {
                    record_ref_binary(refs, bin);
                }
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                let snip: String = val.chars().take(240).collect();
                ev.insert("value".to_string(), Value::String(snip));
                queue.add(
                    "PERSIST_SSHD_FORCE_COMMAND",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("SSHD ForceCommand configured in {spath}: {val}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "permitrootlogin" && val.eq_ignore_ascii_case("yes") {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                ev.insert("value".to_string(), Value::String(val.to_string()));
                queue.add(
                    "PERSIST_SSHD_PERMIT_ROOT_LOGIN",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("SSHD PermitRootLogin yes enabled in {spath}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "permitemptypasswords" && val.eq_ignore_ascii_case("yes") {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                ev.insert("value".to_string(), Value::String(val.to_string()));
                queue.add(
                    "PERSIST_SSHD_EMPTY_PASSWORDS",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("SSHD PermitEmptyPasswords yes enabled in {spath}"),
                    ev,
                    &[],
                    None,
                );
            }
        }
    }
}

fn audit_systemd(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let sysd_re = rules().systemd_directive.as_ref();

    // 1. Units & drop-ins in /etc/systemd/system
    for it in fs.iter_dir("/etc/systemd/system", true, 4, 10_000, queue) {
        let upath = it.path;
        let read_target = match it.kind {
            FsEntryKind::Lnk => {
                if upath.contains(".d/") {
                    if let Some(ref tgt) = it.symlink_target {
                        let untrusted = UNTRUSTED_EXEC_PREFIXES
                            .iter()
                            .any(|p| tgt.starts_with(p))
                            || tgt.contains("/.");
                        if untrusted {
                            let mut details = Map::new();
                            details.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                            push_node(nodes, total_seen, "systemd_dropin", &upath, details);
                            let mut ev = Map::new();
                            ev.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                            queue.add(
                                "PERSIST_SYSTEMD_DROPIN",
                                SeverityTier::CriticalCompromise,
                                "persistence",
                                &upath,
                                format!("Systemd drop-in {upath} is a symlink redirecting to untrusted path '{tgt}'"),
                                ev,
                                &["PERSISTENCE_SYSTEMD_DROPIN"],
                                None,
                            );
                        }
                    }
                    let (resolved, _) = fs.resolve_symlink_pinned(&upath, 8, queue);
                    let Some(rt) = resolved else {
                        continue;
                    };
                    rt
                } else {
                    continue;
                }
            }
            FsEntryKind::Reg => upath.clone(),
            _ => continue,
        };

        let Some(raw) = fs.read_file(&read_target, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let is_dropin = upath.contains(".d/") && upath.ends_with(".conf");
        let dropin_owned = if is_dropin {
            is_pkg_owned(&upath, v_pkg, fs.usrmerge())
        } else {
            None
        };

        let Some(re) = sysd_re else {
            continue;
        };
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(caps) = re.captures(s) else {
                continue;
            };
            let dkey = caps.get(1).map_or("", |m| m.as_str());
            let dval = caps.get(2).map_or("", |m| m.as_str()).trim();

            let is_exec_key = matches!(
                dkey,
                "ExecStart"
                    | "ExecStartPre"
                    | "ExecStartPost"
                    | "ExecStop"
                    | "ExecStopPost"
                    | "ExecReload"
                    | "ExecCondition"
            );

            // SEAM-03: always record referenced executable paths from Exec* directives
            if is_exec_key {
                if let Some(first_tok) = dval.split_whitespace().next() {
                    record_ref_binary(refs, first_tok);
                }
            }

            let hits = match_suspicious_commands(dval);
            for (label, snippet) in &hits {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(dkey.to_string()));
                details.insert("pattern".to_string(), Value::String((*label).to_string()));
                details.insert("value".to_string(), Value::String(snippet.clone()));
                push_node(nodes, total_seen, "systemd", &upath, details);

                if *label == "bpftool_prog_load" {
                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("value".to_string(), Value::String(snippet.clone()));
                    queue.add(
                        "PERSISTENCE_BPF_LOADER_UNIT",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &upath,
                        format!("Systemd unit loads persistent eBPF program via bpftool in {upath}"),
                        ev,
                        &["PERSIST_SYSTEMD_BPF_LOADER"],
                        None,
                    );
                } else {
                    let sev = if matches!(
                        *label,
                        "ld_preload_inject"
                            | "download_pipe_exec"
                            | "dev_tcp_revshell"
                            | "nc_revshell"
                            | "raw_insmod_exec"
                    ) {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    };
                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("pattern".to_string(), Value::String((*label).to_string()));
                    ev.insert("value".to_string(), Value::String(snippet.clone()));
                    let aliases: &[&str] = if is_dropin {
                        &["PERSISTENCE_SYSTEMD_DROPIN"]
                    } else {
                        &[]
                    };
                    queue.add(
                        "PERSIST_SYSTEMD_SUSPICIOUS_EXEC",
                        sev,
                        "persistence",
                        &upath,
                        format!("Suspicious systemd {dkey} ({label}) in {upath}"),
                        ev,
                        aliases,
                        None,
                    );
                }
            }

            if hits.is_empty() && is_dropin && is_exec_key {
                let raw_tok = dval.split_whitespace().next().unwrap_or("");
                let exec_tok = raw_tok.trim_start_matches(['-', '+', '!', '@', ':']);
                let untrusted = UNTRUSTED_EXEC_PREFIXES
                    .iter()
                    .any(|p| exec_tok.starts_with(p))
                    || exec_tok.contains("/.")
                    || (dropin_owned == Some(false) && exec_tok.starts_with('/'));
                if untrusted {
                    let snip: String = dval.chars().take(240).collect();
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(dkey.to_string()));
                    details.insert("value".to_string(), Value::String(snip.clone()));
                    push_node(nodes, total_seen, "systemd_dropin", &upath, details);

                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("exec".to_string(), Value::String(exec_tok.to_string()));
                    ev.insert(
                        "pkg_owned".to_string(),
                        dropin_owned.map_or(Value::Null, Value::Bool),
                    );
                    ev.insert("value".to_string(), Value::String(snip));
                    queue.add(
                        "PERSIST_SYSTEMD_DROPIN",
                        SeverityTier::HighRisk,
                        "persistence",
                        &upath,
                        format!("Systemd drop-in override {upath} injects unowned/non-distro {dkey}={exec_tok}"),
                        ev,
                        &["PERSISTENCE_SYSTEMD_DROPIN"],
                        None,
                    );
                }
            }
        }
    }

    // 2. Systemd generators: /etc/systemd/system-generators/* (normally empty)
    for it in fs.iter_dir("/etc/systemd/system-generators", false, 8, 10_000, queue) {
        if matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk) {
            record_ref_binary(refs, &it.path);
            push_node(nodes, total_seen, "systemd_generator", &it.path, Map::new());
            let mut ev = Map::new();
            ev.insert("generator".to_string(), Value::String(it.path.clone()));
            ev.insert(
                "type".to_string(),
                Value::String(if it.kind == FsEntryKind::Lnk {
                    "lnk".to_string()
                } else {
                    "reg".to_string()
                }),
            );
            queue.add(
                "PERSIST_SYSTEMD_GENERATOR",
                SeverityTier::HighRisk,
                "persistence",
                &it.path,
                format!(
                    "Custom early-boot systemd generator installed in /etc/systemd/system-generators: {}",
                    it.path
                ),
                ev,
                &["PERSISTENCE_SYSTEMD_GENERATOR"],
                None,
            );
        }
    }

    for it in fs.iter_dir("/usr/lib/systemd/system-generators", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let base = posix_basename(&it.path);
        let owned = is_pkg_owned(&it.path, v_pkg, fs.usrmerge());
        if !STANDARD_SYSTEMD_GENERATORS.contains(&base) && owned != Some(true) {
            let hits = fs
                .read_file(&it.path, 128 * 1024, queue)
                .map(|raw| match_suspicious_commands(&String::from_utf8_lossy(&raw)))
                .unwrap_or_default();
            if !hits.is_empty() || owned == Some(false) {
                record_ref_binary(refs, &it.path);
                let mut details = Map::new();
                details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                push_node(nodes, total_seen, "systemd_generator", &it.path, details);
                let mut ev = Map::new();
                ev.insert("generator".to_string(), Value::String(base.to_string()));
                ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                queue.add(
                    "PERSIST_SYSTEMD_GENERATOR",
                    SeverityTier::HighRisk,
                    "persistence",
                    &it.path,
                    format!("Unexpected/unowned systemd generator in {}", it.path),
                    ev,
                    &["PERSISTENCE_SYSTEMD_GENERATOR"],
                    None,
                );
            }
        }
    }
}

fn audit_udev_rules(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let r = rules();
    let Some(udev_re) = r.udev_run.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/udev/rules.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            for caps in udev_re.captures_iter(s) {
                let key = caps.get(1).map_or("", |m| m.as_str());
                let cmd = caps.get(3).map_or("", |m| m.as_str());
                let hits = match_suspicious_commands(cmd);
                let is_inline_shell = r
                    .udev_inline_sh
                    .as_ref()
                    .is_some_and(|re| re.is_match(cmd));
                if !hits.is_empty() || is_inline_shell {
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(key.to_string()));
                    details.insert("command".to_string(), Value::String(cmd.to_string()));
                    push_node(nodes, total_seen, "udev", &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(key.to_string()));
                    let c_snip: String = cmd.chars().take(240).collect();
                    ev.insert("command".to_string(), Value::String(c_snip));
                    ev.insert(
                        "patterns".to_string(),
                        Value::Array(hits.iter().map(|h| Value::String(h.0.to_string())).collect()),
                    );
                    let sum_snip: String = cmd.chars().take(180).collect();
                    queue.add(
                        "PERSIST_UDEV_RUN_RULE",
                        if !hits.is_empty() {
                            SeverityTier::CriticalCompromise
                        } else {
                            SeverityTier::HighRisk
                        },
                        "persistence",
                        &it.path,
                        format!("Suspicious udev {key} rule in {}: {sum_snip}", it.path),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_modules_load(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets = vec!["/etc/modules".to_string()];
    for it in fs.iter_dir("/etc/modules-load.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            targets.push(it.path);
        }
    }
    for mpath in targets {
        let Some(raw) = fs.read_file(&mpath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(mod_name) = s.split_whitespace().next() else {
                continue;
            };
            let mut details = Map::new();
            details.insert("module".to_string(), Value::String(mod_name.to_string()));
            push_node(nodes, total_seen, "modules_load", &mpath, details);
            if !BENIGN_KERNEL_MODS.contains(&mod_name) {
                let is_path_or_hidden = mod_name.contains('/') || mod_name.starts_with('.');
                let mut ev = Map::new();
                ev.insert("module".to_string(), Value::String(mod_name.to_string()));
                ev.insert("config".to_string(), Value::String(mpath.clone()));
                queue.add(
                    "PERSIST_MODULES_LOAD",
                    if is_path_or_hidden {
                        SeverityTier::HighRisk
                    } else {
                        SeverityTier::MediumSuspicious
                    },
                    "persistence",
                    &mpath,
                    format!("Non-standard kernel module '{mod_name}' scheduled for boot loading in {mpath}"),
                    ev,
                    &[],
                    None,
                );
            }
        }
    }
}

fn audit_cron(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets: Vec<(String, String)> = vec![("/etc/crontab".to_string(), "/etc/crontab".to_string())];
    const CRON_DIRS: [&str; 6] = [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron/crontabs",
    ];

    for d in CRON_DIRS {
        for it in fs.iter_dir(d, false, 8, 10_000, queue) {
            if it.kind == FsEntryKind::Reg {
                let base = posix_basename(&it.path);
                if base.starts_with('.') && base != ".placeholder" {
                    let mut details = Map::new();
                    details.insert("hidden_dotfile".to_string(), Value::Bool(true));
                    push_node(nodes, total_seen, "cron", &it.path, details);
                    let mut ev = Map::new();
                    ev.insert("filename".to_string(), Value::String(base.to_string()));
                    queue.add(
                        "PERSIST_CRON_HIDDEN_FILE",
                        SeverityTier::HighRisk,
                        "persistence",
                        &it.path,
                        format!("Hidden dotfile persistence artifact in cron directory: {}", it.path),
                        ev,
                        &["PERSISTENCE_CRON_DROPIN"],
                        None,
                    );
                }
                targets.push((it.path.clone(), it.path));
            } else if it.kind == FsEntryKind::Lnk {
                if let Some(tgt) = it.symlink_target {
                    let is_susp_target = UNTRUSTED_LINK_PREFIXES
                        .iter()
                        .any(|p| tgt.starts_with(p))
                        || tgt.contains("/.");
                    let (resolved_p, anomaly) = fs.resolve_symlink_pinned(&it.path, 8, queue);
                    if is_susp_target && anomaly.is_none() {
                        let mut details = Map::new();
                        details.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        push_node(nodes, total_seen, "cron_symlink", &it.path, details);
                        let mut ev = Map::new();
                        ev.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        ev.insert(
                            "resolved".to_string(),
                            resolved_p.clone().map_or(Value::Null, Value::String),
                        );
                        queue.add(
                            "PERSIST_CRON_SYMLINK_REDIRECT",
                            SeverityTier::CriticalCompromise,
                            "persistence",
                            &it.path,
                            format!(
                                "Cron persistence symlink {} redirects to untrusted/hidden target '{tgt}'",
                                it.path
                            ),
                            ev,
                            &["PERSISTENCE_CRON_SYMLINK_REDIRECT", "PERSISTENCE_CRON_DROPIN"],
                            None,
                        );
                    }
                    if let (Some(rp), None) = (resolved_p, anomaly) {
                        targets.push((it.path, rp));
                    }
                }
            }
        }
    }

    let env_re = rules().cron_env_var.as_ref();
    for (report_path, read_path) in targets {
        let Some(raw) = fs.read_file(&read_path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let hits = match_suspicious_commands(&text);
        for (label, snippet) in &hits {
            let mut details = Map::new();
            details.insert("pattern".to_string(), Value::String((*label).to_string()));
            details.insert("command".to_string(), Value::String(snippet.clone()));
            push_node(nodes, total_seen, "cron", &report_path, details);

            let sev = if matches!(
                *label,
                "download_pipe_exec" | "dev_tcp_revshell" | "nc_revshell" | "base64_pipe_exec"
            ) {
                SeverityTier::CriticalCompromise
            } else {
                SeverityTier::HighRisk
            };
            let mut ev = Map::new();
            ev.insert("pattern".to_string(), Value::String((*label).to_string()));
            ev.insert("line".to_string(), Value::String(snippet.clone()));
            queue.add(
                "PERSIST_CRON_SUSPICIOUS_JOB",
                sev,
                "persistence",
                &report_path,
                format!("Suspicious cron command ({label}) in {report_path}"),
                ev,
                &["PERSISTENCE_CRON_DROPIN"],
                None,
            );
        }

        if hits.is_empty() && report_path != "/etc/crontab" {
            let owned = is_pkg_owned(&report_path, v_pkg, fs.usrmerge());
            let active_lines: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|ln| {
                    !ln.is_empty()
                        && !ln.starts_with('#')
                        && !env_re.is_some_and(|re| re.is_match(ln))
                })
                .collect();
            if let Some(&first_active) = active_lines.first() {
                let non_distro_ref = active_lines
                    .iter()
                    .any(|ln| ln.contains("/usr/local/") || ln.contains("/opt/"));
                if owned == Some(false) || non_distro_ref {
                    let snip_200: String = first_active.chars().take(200).collect();
                    let mut details = Map::new();
                    details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    details.insert("command".to_string(), Value::String(snip_200));
                    push_node(nodes, total_seen, "cron", &report_path, details);

                    let snip_240: String = first_active.chars().take(240).collect();
                    let mut ev = Map::new();
                    ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    ev.insert("line".to_string(), Value::String(snip_240));
                    queue.add(
                        "PERSIST_CRON_UNTRUSTED_EXEC",
                        SeverityTier::HighRisk,
                        "persistence",
                        &report_path,
                        format!("Unowned/non-distro cron drop-in job in {report_path}"),
                        ev,
                        &["PERSISTENCE_CRON_DROPIN"],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_apt_hooks(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(hook_re) = rules().apt_hook.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/apt/apt.conf.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for caps in hook_re.captures_iter(&text) {
            let hook_type = caps.get(1).map_or("", |m| m.as_str());
            let cmd = caps.get(2).map_or("", |m| m.as_str()).trim();
            let hits = match_suspicious_commands(cmd);
            let is_standard = STANDARD_APT_HOOK_ALLOWLIST.iter().any(|tok| cmd.contains(tok));
            if !hits.is_empty() || !is_standard {
                let mut details = Map::new();
                details.insert("hook".to_string(), Value::String(hook_type.to_string()));
                details.insert("command".to_string(), Value::String(cmd.to_string()));
                push_node(nodes, total_seen, "apt_hook", &it.path, details);

                let mut ev = Map::new();
                ev.insert("hook".to_string(), Value::String(hook_type.to_string()));
                let c_snip: String = cmd.chars().take(240).collect();
                ev.insert("command".to_string(), Value::String(c_snip));
                ev.insert(
                    "patterns".to_string(),
                    Value::Array(hits.iter().map(|h| Value::String(h.0.to_string())).collect()),
                );
                let sum_snip: String = cmd.chars().take(180).collect();
                queue.add(
                    "PERSIST_APT_HOOK",
                    if !hits.is_empty() {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    },
                    "persistence",
                    &it.path,
                    format!("Suspicious APT/DPkg hook ({hook_type}) in {}: {sum_snip}", it.path),
                    ev,
                    &["PERSISTENCE_APT_HOOK"],
                    None,
                );
            }
        }
    }
}

fn audit_motd_nm_binfmt_dropins(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    const DIR_SPECS: [(&str, &str, &str, Option<&str>, bool); 4] = [
        (
            "/etc/update-motd.d",
            "update_motd",
            "PERSIST_UPDATE_MOTD",
            Some("PERSISTENCE_MOTD_SCRIPT"),
            true,
        ),
        (
            "/etc/NetworkManager/dispatcher.d",
            "nm_dispatcher",
            "PERSIST_NM_DISPATCHER",
            Some("PERSISTENCE_NM_DISPATCHER"),
            true,
        ),
        (
            "/etc/profile.d",
            "profile_dropin",
            "PERSIST_PROFILE_DROPIN",
            Some("PERSISTENCE_PROFILE_NON_SHEBANG"),
            false,
        ),
        (
            "/etc/xdg/autostart",
            "xdg_autostart",
            "PERSIST_XDG_AUTOSTART",
            None,
            false,
        ),
    ];

    for (dpath, vec_name, code, alias_opt, flag_unowned) in DIR_SPECS {
        for it in fs.iter_dir(dpath, false, 8, 10_000, queue) {
            if it.kind != FsEntryKind::Reg {
                continue;
            }
            let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                continue;
            };
            let has_shebang = raw.starts_with(b"#!");
            let text = String::from_utf8_lossy(&raw);
            let hits = match_suspicious_commands(&text);
            let aliases: Vec<&str> = alias_opt.into_iter().collect();

            for (label, snippet) in &hits {
                let mut details = Map::new();
                details.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                details.insert("pattern".to_string(), Value::String((*label).to_string()));
                push_node(nodes, total_seen, vec_name, &it.path, details);

                let sev = if matches!(
                    *label,
                    "download_pipe_exec" | "dev_tcp_revshell" | "nc_revshell" | "ld_preload_inject"
                ) {
                    SeverityTier::CriticalCompromise
                } else {
                    SeverityTier::HighRisk
                };
                let mut ev = Map::new();
                ev.insert("pattern".to_string(), Value::String((*label).to_string()));
                ev.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                ev.insert("line".to_string(), Value::String(snippet.clone()));
                queue.add(
                    code,
                    sev,
                    "persistence",
                    &it.path,
                    format!(
                        "Suspicious persistence payload ({label}, shebang={has_shebang}) in {}",
                        it.path
                    ),
                    ev,
                    &aliases,
                    None,
                );
            }

            if hits.is_empty() && flag_unowned {
                let owned = is_pkg_owned(&it.path, v_pkg, fs.usrmerge());
                if owned == Some(false) || text.contains("/usr/local/") {
                    let mut details = Map::new();
                    details.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                    details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    push_node(nodes, total_seen, vec_name, &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    ev.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                    let snip: String = text.chars().take(200).collect();
                    ev.insert("snippet".to_string(), Value::String(snip));
                    queue.add(
                        code,
                        SeverityTier::HighRisk,
                        "persistence",
                        &it.path,
                        format!("Unowned/non-distro {vec_name} persistence script in {}", it.path),
                        ev,
                        &aliases,
                        None,
                    );
                }
            }
        }
    }

    // /etc/binfmt.d/*
    for it in fs.iter_dir("/etc/binfmt.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(sep) = s.chars().next() else {
                continue;
            };
            let parts: Vec<&str> = s.split(sep).collect();
            if let (Some(&magic), Some(&interp)) = (parts.get(4), parts.get(6)) {
                record_ref_binary(refs, interp);
                let suspicious_interp = interp.starts_with("/tmp/")
                    || interp.starts_with("/dev/shm/")
                    || interp.starts_with("/var/tmp/")
                    || interp.starts_with("/home/")
                    || interp.starts_with("/root/")
                    || interp.contains("/.");
                let hijacks_elf =
                    magic.to_ascii_lowercase().contains("7f454c46") || magic.contains("\\x7fELF");
                if suspicious_interp || hijacks_elf {
                    let mut details = Map::new();
                    details.insert("interpreter".to_string(), Value::String(interp.to_string()));
                    push_node(nodes, total_seen, "binfmt", &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("interpreter".to_string(), Value::String(interp.to_string()));
                    let m_snip: String = magic.chars().take(64).collect();
                    ev.insert("magic".to_string(), Value::String(m_snip));
                    let l_snip: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(l_snip));
                    queue.add(
                        "PERSIST_BINFMT_MISC",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!(
                            "Suspicious binfmt_misc registration in {} (interpreter={interp})",
                            it.path
                        ),
                        ev,
                        &["PERSISTENCE_BINFMT_HIJACK"],
                        None,
                    );
                }
            }
        }
    }
}

fn audit_python_persistence(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(py_re) = rules().py_suspicious.as_ref() else {
        return;
    };
    let mut py_roots: Vec<String> = Vec::new();
    for base in ["/usr/lib", "/usr/local/lib"] {
        for name in fs.list_dir_names(base) {
            if name.starts_with("python3") || name == "python" {
                py_roots.push(format!("{base}/{name}"));
            }
        }
    }

    let mut scan_dirs: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for pr in py_roots {
        for sub in ["", "/dist-packages", "/site-packages"] {
            let cand = format!("{pr}{sub}");
            if seen.insert(cand.clone()) {
                scan_dirs.push(cand);
            }
        }
    }

    for sdir in scan_dirs {
        for it in fs.iter_dir(&sdir, false, 8, 10_000, queue) {
            if it.kind != FsEntryKind::Reg {
                continue;
            }
            let base = posix_basename(&it.path);
            if base == "sitecustomize.py" || base == "usercustomize.py" {
                let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&raw);
                if py_re.is_match(&text) {
                    push_node(nodes, total_seen, "python_sitecustomize", &it.path, Map::new());
                    let mut ev = Map::new();
                    ev.insert("file".to_string(), Value::String(base.to_string()));
                    let snip: String = text.chars().take(240).collect();
                    ev.insert("snippet".to_string(), Value::String(snip));
                    queue.add(
                        "PERSIST_PYTHON_SITECUSTOMIZE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!("Malicious/suspicious code execution inside Python {base}: {}", it.path),
                        ev,
                        &["PERSISTENCE_PYTHON_SITE_HIJACK"],
                        None,
                    );
                }
            } else if base.ends_with(".pth") && !BENIGN_PTH_NAMES.contains(&base) {
                let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&raw);
                for line in text.lines() {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    if s.starts_with("import ") || s.starts_with("import\t") {
                        let is_susp = py_re.is_match(s);
                        let is_benign_ns = s.contains("sys.modules")
                            || s.contains("types.ModuleType")
                            || s.contains("_editable");
                        if is_susp || !is_benign_ns {
                            let snip_200: String = s.chars().take(200).collect();
                            let mut details = Map::new();
                            details.insert("line".to_string(), Value::String(snip_200));
                            push_node(nodes, total_seen, "python_pth", &it.path, details);

                            let snip_240: String = s.chars().take(240).collect();
                            let mut ev = Map::new();
                            ev.insert("line".to_string(), Value::String(snip_240));
                            queue.add(
                                "PERSIST_PYTHON_ROGUE_PTH",
                                if is_susp {
                                    SeverityTier::CriticalCompromise
                                } else {
                                    SeverityTier::HighRisk
                                },
                                "persistence",
                                &it.path,
                                format!("Rogue Python .pth file executes inline import statement: {}", it.path),
                                ev,
                                &["PERSISTENCE_PYTHON_SITE_HIJACK"],
                                None,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn audit_pkg_integrity(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    const BIN_PREFIXES: [&str; 8] = [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/lib/",
        "/lib/",
        "/usr/lib64/",
        "/lib64/",
    ];

    let Some(src) = v_pkg else {
        return;
    };

    match src {
        PkgSource::Map(map) => {
            for (ppath, rec) in map {
                if !BIN_PREFIXES.iter().any(|pref| ppath.starts_with(pref)) {
                    continue;
                }
                if rec.sha256.is_none() && rec.md5.is_none() {
                    continue;
                }
                let Some(raw) = fs.read_file(ppath, MAX_PKG_HASH_BYTES, queue) else {
                    continue;
                };
                let (mismatch, obs_hash, exp_hash) = if let Some(ref exp_sha) = rec.sha256 {
                    let obs = hex::encode(Sha256::digest(&raw));
                    (!obs.eq_ignore_ascii_case(exp_sha), obs, exp_sha.to_ascii_lowercase())
                } else if let Some(ref exp_md5) = rec.md5 {
                    let obs = md5_hex(&raw);
                    (!obs.eq_ignore_ascii_case(exp_md5), obs, exp_md5.to_ascii_lowercase())
                } else {
                    (false, String::new(), String::new())
                };
                if mismatch {
                    let mut details = Map::new();
                    details.insert("pkg".to_string(), Value::String(rec.pkg.clone()));
                    push_node(nodes, total_seen, "pkg_integrity", ppath, details);

                    let mut ev = Map::new();
                    ev.insert("package".to_string(), Value::String(rec.pkg.clone()));
                    ev.insert("expected_hash".to_string(), Value::String(exp_hash));
                    ev.insert("observed_hash".to_string(), Value::String(obs_hash));
                    queue.add(
                        "PKG_BINARY_HASH_MISMATCH",
                        SeverityTier::CriticalCompromise,
                        "pkg_integrity",
                        ppath,
                        format!("Packaged binary {ppath} (pkg={}) failed Tier 0 hash verification", rec.pkg),
                        ev,
                        &["PERSIST_PKG_BINARY_TAMPERED"],
                        None,
                    );
                }
            }
        }
        PkgSource::Oracle(oracle) => {
            for pref in BIN_PREFIXES {
                let dir = pref.trim_end_matches('/');
                for it in fs.iter_dir(dir, true, 4, 10_000, queue) {
                    if it.kind != FsEntryKind::Reg {
                        continue;
                    }
                    let rel = it.path.trim_start_matches('/');
                    let Some(lookup) = oracle.lookup(rel) else {
                        continue;
                    };
                    let Some(exp_md5) = lookup.expected_md5 else {
                        continue;
                    };
                    let Some(raw) = fs.read_file(&it.path, MAX_PKG_HASH_BYTES, queue) else {
                        continue;
                    };
                    let obs = md5_hex(&raw);
                    if !obs.eq_ignore_ascii_case(&exp_md5) {
                        let mut details = Map::new();
                        details.insert("pkg".to_string(), Value::String(lookup.package.clone()));
                        push_node(nodes, total_seen, "pkg_integrity", &it.path, details);

                        let mut ev = Map::new();
                        ev.insert("package".to_string(), Value::String(lookup.package.clone()));
                        ev.insert("expected_hash".to_string(), Value::String(exp_md5.to_ascii_lowercase()));
                        ev.insert("observed_hash".to_string(), Value::String(obs));
                        queue.add(
                            "PKG_BINARY_HASH_MISMATCH",
                            SeverityTier::CriticalCompromise,
                            "pkg_integrity",
                            &it.path,
                            format!(
                                "Packaged binary {} (pkg={}) failed Tier 0 hash verification",
                                it.path, lookup.package
                            ),
                            ev,
                            &["PERSIST_PKG_BINARY_TAMPERED"],
                            None,
                        );
                    }
                }
            }
        }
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

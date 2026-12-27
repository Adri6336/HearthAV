// SPDX-License-Identifier: GPL-2.0-only
//! Surgical unprivileged `dev` and `agent` zone launcher with Landlock positive
//! allowlists (ABI 1..10), strict project-path validation, sanitized environment,
//! and DNS/TCP port allowlist presets.
use std::{
    collections::BTreeMap,
    env,
    ffi::{CString, OsStr},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Error, ErrorKind, Read},
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::Command,
};

/// Zone confinement posture selected by `hearth-ctl run --zone dev|agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneKind {
    /// Interactive developer zone: project + ephemeral home/tmp, read-only user
    /// toolchains (`~/.rustup`, `~/.cargo/bin`, `~/.nvm/versions`), optional
    /// Wayland socket, and loopback dev-server binds.
    Dev,
    /// Strict autonomous agent zone: project + ephemeral home/tmp + minimal
    /// system runtime only (no Wayland, no user toolchains, no TCP binds).
    Agent,
}

impl ZoneKind {
    /// Stable lowercase identifier for environment metadata and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Agent => "agent",
        }
    }

    /// Built-in default domain allowlist preset matching `hearth-dns`.
    pub const fn default_domains(self) -> &'static [&'static str] {
        match self {
            Self::Dev => &[
                "crates.io",
                "*.crates.io",
                "static.rust-lang.org",
                "github.com",
                "*.github.com",
                "*.githubusercontent.com",
                "npmjs.org",
                "*.npmjs.org",
                "pypi.org",
                "*.pypi.org",
                "*.pythonhosted.org",
                "api.anthropic.com",
                "*.anthropic.com",
                "api.openai.com",
                "*.openai.com",
            ],
            Self::Agent => &[
                "api.anthropic.com",
                "*.anthropic.com",
                "api.openai.com",
                "*.openai.com",
            ],
        }
    }
}

/// Parsed, validated launch specification for `hearth-ctl run --zone dev|agent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneSpec {
    /// Selected zone posture (`Dev` or `Agent`).
    pub kind: ZoneKind,
    /// Project directory path requested by the user (canonicalized before launch).
    pub project: PathBuf,
    /// Effective validated DNS domain allowlist (preset + `--allow-domain` additions).
    pub allow_domains: Vec<String>,
    /// True when the caller explicitly passed `--allow-domain` on the command line.
    pub custom_domains: bool,
    /// Explicit `--wayland` request (valid in `Dev` mode only).
    pub wayland: bool,
    /// Explicitly allowlisted environment variable names passed via `--pass-env`.
    pub pass_env: Vec<String>,
    /// Target program and arguments after `--`.
    pub command: Vec<String>,
}

/// Access class for a single Landlock `PATH_BENEATH` rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathAccess {
    /// Full read/write/execute/create/remove/refer/truncate inside writable zone roots.
    Rwx,
    /// Read + directory traversal + execute (system runtimes and read-only toolchains).
    Rx,
    /// Read-only files and directories (`/etc/ssl`, `/etc/resolv.conf`, `/proc/self`, etc.).
    Ro,
    /// Read + write + device ioctl where applicable (`/dev/null`, `/dev/tty`, Wayland socket).
    RwDev,
}

/// One path rule in a planned Landlock ruleset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathRule {
    /// Target filesystem path.
    pub path: PathBuf,
    /// Requested access class.
    pub access: PathAccess,
    /// When `false`, missing (`ENOENT`) paths are skipped cleanly.
    pub required: bool,
}

/// One TCP port rule for Landlock ABI >= 4 fallback confinement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetPortRule {
    /// TCP port number (`0` permits ephemeral bind on Linux Landlock ABI >= 4).
    pub port: u16,
    /// Permit `LANDLOCK_ACCESS_NET_CONNECT_TCP`.
    pub connect: bool,
    /// Permit `LANDLOCK_ACCESS_NET_BIND_TCP`.
    pub bind: bool,
}

/// Complete, pure, inspectable Landlock policy plan prior to kernel syscall application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandlockPlan {
    /// Positive path allowlist entries.
    pub paths: Vec<PathRule>,
    /// Whether Landlock ABI >= 4 TCP port restrictions should be enabled.
    pub restrict_tcp: bool,
    /// Permitted TCP port rules when `restrict_tcp` is `true`.
    pub tcp_ports: Vec<NetPortRule>,
    /// Whether Landlock ABI >= 6 abstract UNIX + signal scoping should be enabled.
    pub restrict_scope: bool,
}

const MAX_ALLOW_DOMAINS: usize = 64;
const MAX_PASS_ENV: usize = 32;

const BLOCKED_DNS_SUFFIXES: &[&str] = &[
    "local",
    "localhost",
    "internal",
    "home.arpa",
    "onion",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "cloudflare-gateway.com",
    "dns.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.opendns.com",
    "dns.opendns.com",
    "dns.umbrella.com",
    "doh.umbrella.com",
    "dns.nextdns.io",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "doh.cleanbrowsing.org",
    "freedns.controld.com",
    "dns.controld.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "doh.dns.apple.com",
    "use-application-dns.net",
    "dns.sb",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
    "dns.switch.ch",
    "dns.digitale-gesellschaft.ch",
];

fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && !BLOCKED_DNS_SUFFIXES
            .iter()
            .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

/// Multi-label public suffixes and shared multi-tenant hosting suffixes that
/// must never be wildcarded (`*.<suffix>`), matching `hearth-dns`.
const BLOCKED_WILDCARD_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "co.in",
    "co.nz",
    "co.za",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "workers.dev",
    "appspot.com",
    "herokuapp.com",
    "cloudfront.net",
    "amazonaws.com",
    "azurewebsites.net",
    "storage.googleapis.com",
];

fn is_blocked_public_suffix_wildcard(apex: &str) -> bool {
    BLOCKED_WILDCARD_PUBLIC_SUFFIXES.contains(&apex)
}

/// Validate an exact (`api.example.org`) or wildcard suffix (`*.crates.io`) domain
/// rule using the exact same restrictions as `hearth-dns`.
pub fn valid_domain_rule(entry: &str) -> bool {
    if let Some(apex) = entry.strip_prefix("*.") {
        valid_hostname(apex) && !is_blocked_public_suffix_wildcard(apex)
    } else {
        valid_hostname(entry)
    }
}

/// Environment variables that can inject code, redirect toolchain/TLS trust
/// roots, or override sandbox filesystem roots and are therefore rejected even
/// when requested via `--pass-env` (normalized case-insensitively, RC-19).
fn is_forbidden_pass_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("NPM_CONFIG_")
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
        || upper.starts_with("CARGO_TARGET_")
        || matches!(
            upper.as_str(),
            "PATH"
                | "HOME"
                | "TMPDIR"
                | "XDG_CONFIG_HOME"
                | "XDG_STATE_HOME"
                | "XDG_CACHE_HOME"
                | "XDG_RUNTIME_DIR"
                | "WAYLAND_DISPLAY"
                | "PWD"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONHOME"
                | "PYTHONUSERBASE"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "NODE_EXTRA_CA_CERTS"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "GCONV_PATH"
                | "IFS"
                | "SSH_AUTH_SOCK"
                | "GPG_AGENT_INFO"
                | "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_SYSTEM"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_COUNT"
                | "GIT_EXEC_PATH"
                | "GIT_SSH_COMMAND"
                | "CARGO_HOME"
                | "RUSTFLAGS"
                | "CARGO_ENCODED_RUSTFLAGS"
                | "RUSTC_WRAPPER"
                | "RUSTC_WORKSPACE_WRAPPER"
                | "PIP_CONFIG_FILE"
                | "PIP_INDEX_URL"
                | "PIP_EXTRA_INDEX_URL"
                | "UV_INDEX_URL"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "CURL_CA_BUNDLE"
                | "REQUESTS_CA_BUNDLE"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "HEARTH_ZONE"
                | "HEARTH_ZONE_DOMAINS"
                | "HEARTH_ZONE_DNS_ENFORCED"
        )
}

fn valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Parse CLI arguments following `hearth-ctl run --zone <dev|agent>`.
///
/// Expected shape:
/// `<PROJECT> [--allow-domain <DOMAIN>...] [--wayland] [--pass-env <VAR>...] -- <CMD> [ARGS...]`
pub fn parse_run_args(kind: ZoneKind, rest: &[&str]) -> io::Result<ZoneSpec> {
    let Some((&project_raw, mut tail)) = rest.split_first() else {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "missing project directory path",
        ));
    };
    if project_raw.is_empty() || project_raw.starts_with('-') {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "expected a project directory path before options",
        ));
    }

    let mut allow_domains: Vec<String> = kind
        .default_domains()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut custom_domains = false;
    let mut wayland = false;
    let mut pass_env = Vec::new();
    let mut command = Vec::new();
    let mut saw_separator = false;

    while let Some((&arg, next)) = tail.split_first() {
        match arg {
            "--" => {
                saw_separator = true;
                command = next.iter().map(|s| (*s).to_owned()).collect();
                break;
            }
            "--wayland" => {
                if kind == ZoneKind::Agent {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "--wayland is not permitted in agent zones",
                    ));
                }
                wayland = true;
                tail = next;
            }
            "--allow-domain" => {
                let Some((&domain_raw, after)) = next.split_first() else {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "--allow-domain requires a domain argument",
                    ));
                };
                let normalized = domain_raw.to_ascii_lowercase();
                if !valid_domain_rule(&normalized) {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!("invalid or blocked domain rule: {domain_raw}"),
                    ));
                }
                custom_domains = true;
                if !allow_domains.iter().any(|d| d == &normalized) {
                    if allow_domains.len() >= MAX_ALLOW_DOMAINS {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "domain allowlist exceeds 64 entries",
                        ));
                    }
                    allow_domains.push(normalized);
                }
                tail = after;
            }
            "--pass-env" => {
                let Some((&var, after)) = next.split_first() else {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "--pass-env requires an environment variable name",
                    ));
                };
                if !valid_env_name(var) || is_forbidden_pass_env(var) {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!("environment variable cannot be allowlisted: {var}"),
                    ));
                }
                if !pass_env.iter().any(|v| v == var) {
                    if pass_env.len() >= MAX_PASS_ENV {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "too many --pass-env entries (limit 32)",
                        ));
                    }
                    pass_env.push(var.to_owned());
                }
                tail = after;
            }
            unknown => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("unknown zone option before --: {unknown}"),
                ));
            }
        }
    }

    if !saw_separator || command.is_empty() || command[0].is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "expected `-- <CMD> [ARGS...]` after zone options",
        ));
    }

    Ok(ZoneSpec {
        kind,
        project: PathBuf::from(project_raw),
        allow_domains,
        custom_domains,
        wayland,
        pass_env,
        command,
    })
}

const FORBIDDEN_SYSTEM_ROOTS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
    "/usr", "/var",
];

const FORBIDDEN_HOME_SUBTREES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
    ".docker",
    ".cargo",
    ".pip",
    ".mozilla",
    ".librewolf",
    ".config",
    ".local",
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    ".var",
    "snap",
];

fn path_is_same_or_inside(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

/// Fail-closed validation of an already canonicalized `<PROJECT>` directory.
///
/// Rejects `/`, top-level OS/kernel trees, `/tmp` itself, `$HOME` itself, any
/// ancestor of `$HOME` (such as `/home`), and every credential, browser,
/// startup persistence, or HearthAV state subtree.
pub fn validate_project_path(canonical_project: &Path, home: &Path) -> io::Result<()> {
    if !canonical_project.is_absolute()
        || canonical_project
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "project path must be canonical and absolute",
        ));
    }
    if canonical_project == Path::new("/") || canonical_project == Path::new("/tmp") {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "refusing to grant zone write access to / or /tmp",
        ));
    }
    for sys in FORBIDDEN_SYSTEM_ROOTS {
        let sys_path = Path::new(sys);
        if path_is_same_or_inside(canonical_project, sys_path) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing system path as zone project: {sys}"),
            ));
        }
    }
    if home.is_absolute() && home != Path::new("/") {
        if canonical_project == home || home.starts_with(canonical_project) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "refusing $HOME or an ancestor of $HOME as zone project",
            ));
        }
        for rel in FORBIDDEN_HOME_SUBTREES {
            let blocked = home.join(rel);
            if path_is_same_or_inside(canonical_project, &blocked) {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("refusing sensitive or startup path as zone project: ~/{rel}"),
                ));
            }
        }
    }
    Ok(())
}

fn valid_wayland_display(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\0')
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn dev_toolchain_paths(home: &Path) -> [PathBuf; 3] {
    [
        home.join(".rustup"),
        home.join(".cargo/bin"),
        home.join(".nvm/versions"),
    ]
}

/// Build the pure, testable Landlock policy plan for a `dev` or `agent` zone.
pub fn build_landlock_plan(
    spec: &ZoneSpec,
    canonical_project: &Path,
    ephemeral_root: &Path,
    home: &Path,
    xdg_runtime_dir: Option<&Path>,
    wayland_display: Option<&str>,
    daemon_zone_active: bool,
) -> LandlockPlan {
    let mut paths = vec![
        PathRule {
            path: canonical_project.to_path_buf(),
            access: PathAccess::Rwx,
            required: true,
        },
        PathRule {
            path: ephemeral_root.to_path_buf(),
            access: PathAccess::Rwx,
            required: true,
        },
    ];

    for rx in ["/usr", "/bin", "/lib", "/lib64", "/etc/alternatives"] {
        paths.push(PathRule {
            path: PathBuf::from(rx),
            access: PathAccess::Rx,
            required: rx == "/usr",
        });
    }

    for ro in [
        "/etc/ld.so.cache",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/ca-certificates.conf",
        "/etc/ca-certificates.conf.d",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
        "/etc/localtime",
        "/etc/os-release",
        "/proc/self",
        "/sys/devices/system/cpu",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ] {
        paths.push(PathRule {
            path: PathBuf::from(ro),
            access: PathAccess::Ro,
            required: false,
        });
    }

    for rw in ["/dev/null", "/dev/tty", "/dev/ptmx", "/dev/pts"] {
        paths.push(PathRule {
            path: PathBuf::from(rw),
            access: PathAccess::RwDev,
            required: rw == "/dev/null",
        });
    }

    if spec.kind == ZoneKind::Dev {
        if home.is_absolute() && home != Path::new("/") {
            for tc in dev_toolchain_paths(home) {
                paths.push(PathRule {
                    path: tc,
                    access: PathAccess::Rx,
                    required: false,
                });
            }
        }
        if let (Some(rt), Some(display)) = (xdg_runtime_dir, wayland_display) {
            if spec.wayland
                && !display.is_empty()
                && rt.is_absolute()
                && valid_wayland_display(display)
            {
                paths.push(PathRule {
                    path: rt.join(display),
                    access: PathAccess::RwDev,
                    required: false,
                });
            }
        }
    }

    let restrict_tcp = !daemon_zone_active;
    let tcp_ports = if restrict_tcp {
        let mut ports = vec![
            NetPortRule {
                port: 443,
                connect: true,
                bind: false,
            },
            NetPortRule {
                port: 80,
                connect: true,
                bind: false,
            },
            NetPortRule {
                port: 53,
                connect: true,
                bind: false,
            },
        ];
        if spec.kind == ZoneKind::Dev {
            // Port 0 authorizes ephemeral TCP binds on Linux Landlock ABI >= 4;
            // common dev-server ports allow local loopback preview/LSP workflows.
            ports.push(NetPortRule {
                port: 0,
                connect: false,
                bind: true,
            });
            for dev_port in [3000u16, 5173, 8000, 8080, 8443] {
                ports.push(NetPortRule {
                    port: dev_port,
                    connect: true,
                    bind: true,
                });
            }
        }
        ports
    } else {
        Vec::new()
    };

    LandlockPlan {
        paths,
        restrict_tcp,
        tcp_ports,
        restrict_scope: true,
    }
}

const SAFE_PASSTHROUGH_ENV: &[&str] = &[
    "TERM",
    "COLORTERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "NO_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "USER",
    "LOGNAME",
    "SHELL",
];

/// Enforce fail-closed semantics for `--allow-domain`: standalone unprivileged
/// invocations outside a `hearthd` cgroup have no `hearth_dns` stub resolver or
/// BPF egress map attached (Landlock only filters TCP ports), so explicit
/// `--allow-domain` rules must fail closed instead of silently running unenforced.
pub fn validate_domain_enforcement(spec: &ZoneSpec, daemon_zone_active: bool) -> io::Result<()> {
    if spec.custom_domains && !daemon_zone_active {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "--allow-domain requires a hearthd-managed zone with hearth_dns and BPF cgroup enforcement",
        ));
    }
    Ok(())
}

/// Build the sanitized child environment for a `dev` or `agent` zone with
/// explicit `hearth_dns` daemon-zone enforcement status.
pub fn build_sanitized_env_with_enforcement(
    spec: &ZoneSpec,
    canonical_project: &Path,
    ephemeral_root: &Path,
    home: &Path,
    caller_env: &BTreeMap<String, String>,
    daemon_zone_active: bool,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for &key in SAFE_PASSTHROUGH_ENV {
        if let Some(val) = caller_env.get(key) {
            out.insert(key.to_owned(), val.clone());
        }
    }
    out.entry("LANG".to_owned())
        .or_insert_with(|| "C.UTF-8".to_owned());

    let mut path_parts = Vec::new();
    if spec.kind == ZoneKind::Dev && home.is_absolute() && home != Path::new("/") {
        let cargo_bin = home.join(".cargo/bin");
        if cargo_bin.is_dir() {
            path_parts.push(cargo_bin.to_string_lossy().into_owned());
        }
    }
    path_parts.push("/usr/local/bin:/usr/bin:/bin".to_owned());
    out.insert("PATH".to_owned(), path_parts.join(":"));

    out.insert(
        "HOME".to_owned(),
        ephemeral_root.join("home").to_string_lossy().into_owned(),
    );
    out.insert(
        "TMPDIR".to_owned(),
        ephemeral_root.join("tmp").to_string_lossy().into_owned(),
    );
    out.insert(
        "XDG_CONFIG_HOME".to_owned(),
        ephemeral_root
            .join("config")
            .to_string_lossy()
            .into_owned(),
    );
    out.insert(
        "XDG_STATE_HOME".to_owned(),
        ephemeral_root.join("state").to_string_lossy().into_owned(),
    );
    out.insert(
        "XDG_CACHE_HOME".to_owned(),
        ephemeral_root.join("cache").to_string_lossy().into_owned(),
    );
    out.insert(
        "PWD".to_owned(),
        canonical_project.to_string_lossy().into_owned(),
    );
    out.insert("HEARTH_ZONE".to_owned(), spec.kind.as_str().to_owned());
    if daemon_zone_active {
        out.insert("HEARTH_ZONE_DNS_ENFORCED".to_owned(), "hearth_dns".to_owned());
        out.insert("HEARTH_ZONE_DOMAINS".to_owned(), spec.allow_domains.join(","));
    } else {
        out.insert("HEARTH_ZONE_DNS_ENFORCED".to_owned(), "none".to_owned());
    }

    if spec.kind == ZoneKind::Dev {
        if let (Some(rt), Some(display)) = (
            caller_env.get("XDG_RUNTIME_DIR"),
            caller_env.get("WAYLAND_DISPLAY"),
        ) {
            if spec.wayland
                && !display.is_empty()
                && Path::new(rt).is_absolute()
                && valid_wayland_display(display)
            {
                out.insert("XDG_RUNTIME_DIR".to_owned(), rt.clone());
                out.insert("WAYLAND_DISPLAY".to_owned(), display.clone());
            }
        }
    }

    for var in &spec.pass_env {
        if valid_env_name(var) && !is_forbidden_pass_env(var) {
            if let Some(val) = caller_env.get(var) {
                out.insert(var.clone(), val.clone());
            }
        }
    }

    out
}

/// Build the sanitized child environment for a standalone `dev` or `agent` zone.
///
/// Strips all credential and code-injection variables (`AWS_*`, `GITHUB_TOKEN`,
/// `GH_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `SSH_AUTH_SOCK`, `GPG_AGENT_INFO`,
/// `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `NODE_OPTIONS`, `BASH_ENV`,
/// `ENV`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) unless explicitly allowlisted
/// via `--pass-env` (code-injection variables are always rejected).
pub fn build_sanitized_env(
    spec: &ZoneSpec,
    canonical_project: &Path,
    ephemeral_root: &Path,
    home: &Path,
    caller_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    build_sanitized_env_with_enforcement(spec, canonical_project, ephemeral_root, home, caller_env, false)
}

// --- Linux Landlock UAPI bindings (ABI 1..10) ---
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;

const FILE_ONLY_FS_MASK: u64 =
    FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

fn handled_fs_mask(abi: i32) -> u64 {
    let mut mask = (1u64 << 13) - 1;
    if abi >= 2 {
        mask |= FS_REFER;
    }
    if abi >= 3 {
        mask |= FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= FS_IOCTL_DEV;
    }
    mask
}

fn access_bits(access: PathAccess, fs_mask: u64, is_dir: bool) -> u64 {
    let raw = match access {
        PathAccess::Rwx => {
            FS_EXECUTE
                | FS_WRITE_FILE
                | FS_READ_FILE
                | FS_READ_DIR
                | FS_REMOVE_DIR
                | FS_REMOVE_FILE
                | FS_MAKE_DIR
                | FS_MAKE_REG
                | FS_MAKE_SOCK
                | FS_MAKE_FIFO
                | FS_MAKE_SYM
                | FS_REFER
                | FS_TRUNCATE
        }
        PathAccess::Rx => FS_READ_FILE | FS_READ_DIR | FS_EXECUTE,
        PathAccess::Ro => FS_READ_FILE | FS_READ_DIR,
        PathAccess::RwDev => FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | FS_TRUNCATE | FS_IOCTL_DEV,
    };
    let filtered = if is_dir { raw } else { raw & FILE_ONLY_FS_MASK };
    filtered & fs_mask
}

/// Apply `plan` to the current process via Linux Landlock ABI 1..10.
///
/// Always sets `PR_SET_NO_NEW_PRIVS` before invoking `landlock_restrict_self`.
pub fn apply_landlock(plan: &LandlockPlan) -> io::Result<()> {
    // SAFETY: probing the Landlock ABI version takes null attr and zero size.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "Linux Landlock ABI >= 1 is required for dev/agent zones",
        ));
    }
    let abi = abi as i32;
    let fs_mask = handled_fs_mask(abi);
    let net_mask = if abi >= 4 && plan.restrict_tcp {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    };
    let scope_mask = if abi >= 6 && plan.restrict_scope {
        SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL
    } else {
        0
    };
    let attr = LandlockRulesetAttr {
        handled_access_fs: fs_mask,
        handled_access_net: net_mask,
        scoped: scope_mask,
    };
    let attr_size = if abi >= 6 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else if abi >= 4 {
        16
    } else {
        8
    };
    // SAFETY: `attr` is initialized and `attr_size` matches the probed UAPI prefix.
    let ruleset_raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            (&attr as *const LandlockRulesetAttr).cast::<libc::c_void>(),
            attr_size,
            0u32,
        )
    };
    if ruleset_raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fresh Landlock ruleset descriptor owned exclusively by this scope.
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_raw as i32) };

    for rule in &plan.paths {
        let open_res = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&rule.path);
        let fd = match open_res {
            Ok(file) => file,
            Err(err) if !rule.required && err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(Error::new(
                    err.kind(),
                    format!("cannot open Landlock path {}: {err}", rule.path.display()),
                ));
            }
        };
        let meta = fd.metadata()?;
        let allowed = access_bits(rule.access, fs_mask, meta.is_dir());
        if allowed == 0 {
            continue;
        }
        let path_attr = LandlockPathBeneathAttr {
            allowed_access: allowed,
            parent_fd: fd.as_raw_fd(),
        };
        // SAFETY: `ruleset` and `path_attr.parent_fd` are live descriptors.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                (&path_attr as *const LandlockPathBeneathAttr).cast::<libc::c_void>(),
                0u32,
            )
        };
        if rc != 0 {
            let err = Error::last_os_error();
            return Err(Error::new(
                err.kind(),
                format!("landlock_add_rule failed for {}: {err}", rule.path.display()),
            ));
        }
    }

    if net_mask != 0 {
        for rule in &plan.tcp_ports {
            let mut allowed = 0u64;
            if rule.connect {
                allowed |= NET_CONNECT_TCP;
            }
            if rule.bind {
                allowed |= NET_BIND_TCP;
            }
            if allowed == 0 {
                continue;
            }
            let net_attr = LandlockNetPortAttr {
                allowed_access: allowed,
                port: u64::from(rule.port),
            };
            // SAFETY: `ruleset` is live and `net_attr` matches kernel ABI >= 4.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    LANDLOCK_RULE_NET_PORT,
                    (&net_attr as *const LandlockNetPortAttr).cast::<libc::c_void>(),
                    0u32,
                )
            };
            if rc != 0 {
                return Err(Error::last_os_error());
            }
        }
    }

    // SAFETY: setting NO_NEW_PRIVS takes scalar arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `ruleset` is a valid initialized Landlock ruleset descriptor.
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn passwd_home_for_uid(passwd: &str, uid: u32) -> Option<PathBuf> {
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let _user = fields.next();
        let _pw = fields.next();
        let Some(id) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let _gid = fields.next();
        let _gecos = fields.next();
        if let Some(dir) = fields.next() {
            if id == uid && dir.starts_with('/') {
                let p = PathBuf::from(dir);
                return Some(fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }
    None
}

fn resolve_user_home_from(
    passwd: Option<&str>,
    uid: u32,
    env_home: Option<&OsStr>,
) -> io::Result<PathBuf> {
    if let Some(dir) = passwd.and_then(|text| passwd_home_for_uid(text, uid)) {
        return Ok(dir);
    }
    if let Some(h) = env_home.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(h);
        if p.is_absolute() {
            return Ok(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    Err(Error::other("cannot resolve user home directory"))
}

fn resolve_user_home() -> io::Result<PathBuf> {
    // SAFETY: getuid takes no arguments.
    let uid = unsafe { libc::getuid() };
    let passwd = fs::read_to_string("/etc/passwd").ok();
    resolve_user_home_from(passwd.as_deref(), uid, env::var_os("HOME").as_deref())
}

fn create_ephemeral_root(uid: u32, xdg_runtime: Option<&Path>) -> io::Result<PathBuf> {
    let base = xdg_runtime
        .filter(|p| {
            p.is_absolute()
                && fs::symlink_metadata(p)
                    .is_ok_and(|m| m.is_dir() && m.uid() == uid && (m.mode() & 0o022) == 0)
        })
        .unwrap_or_else(|| Path::new("/tmp"));

    let mut rand = [0u8; 6];
    let pid = std::process::id();
    for _ in 0..16 {
        File::open("/dev/urandom")?.read_exact(&mut rand)?;
        let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        let candidate = base.join(format!("hearth-zone-{pid}-{suffix}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                for sub in ["home", "tmp", "config", "state", "cache"] {
                    DirBuilder::new().mode(0o700).create(candidate.join(sub))?;
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(Error::other("failed to create ephemeral zone directory"))
}

fn cgroup_has_daemon_zone(cg: &str) -> bool {
    cg.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("0::/hearth.slice/hearth-agent.slice/hearth-agent-")
            || trimmed.starts_with("0::/hearth.slice/hearth-agent.slice/hearth-online@")
    })
}

fn daemon_zone_active() -> bool {
    fs::read_to_string("/proc/self/cgroup").is_ok_and(|cg| cgroup_has_daemon_zone(&cg))
}

/// Execute `spec` as an ordinary non-root user inside a Landlock-confined `dev`
/// or `agent` zone. On success this replaces the current process via `execvp`.
pub fn exec_zone(spec: &ZoneSpec) -> io::Result<()> {
    // SAFETY: geteuid/getuid take no arguments.
    let euid = unsafe { libc::geteuid() };
    let uid = unsafe { libc::getuid() };
    if euid == 0 || uid == 0 || uid != euid {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "start dev/agent zones as an ordinary non-root user",
        ));
    }

    let canonical_project = fs::canonicalize(&spec.project)?;
    if !canonical_project.is_dir() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "zone project path must be an existing directory",
        ));
    }
    let home = resolve_user_home()?;
    validate_project_path(&canonical_project, &home)?;

    let caller_env: BTreeMap<String, String> = env::vars().collect();
    let xdg_runtime = caller_env.get("XDG_RUNTIME_DIR").map(PathBuf::from);
    let wayland_display = caller_env.get("WAYLAND_DISPLAY").map(String::as_str);

    let daemon_zone = daemon_zone_active();
    validate_domain_enforcement(spec, daemon_zone)?;

    let ephemeral_root = create_ephemeral_root(uid, xdg_runtime.as_deref())?;
    let plan = build_landlock_plan(
        spec,
        &canonical_project,
        &ephemeral_root,
        &home,
        xdg_runtime.as_deref(),
        wayland_display,
        daemon_zone,
    );
    let sanitized_env = build_sanitized_env_with_enforcement(
        spec,
        &canonical_project,
        &ephemeral_root,
        &home,
        &caller_env,
        daemon_zone,
    );

    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: disabling core dumps and setting umask affect only this process.
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::umask(0o077);
    }

    env::set_current_dir(&canonical_project)?;
    apply_landlock(&plan)?;

    let program = &spec.command[0];
    let c_prog = CString::new(program.as_bytes())
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid NUL in command"))?;
    let _ = c_prog;
    let mut cmd = Command::new(program);
    cmd.args(&spec.command[1..]);
    cmd.env_clear();
    for (k, v) in sanitized_env {
        cmd.env(k, v);
    }
    let err = cmd.exec();
    Err(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_run_args_handles_dev_agent_options_and_rejects_bad_inputs() -> io::Result<()> {
        let dev = parse_run_args(
            ZoneKind::Dev,
            &[
                "/home/alice/work/app",
                "--allow-domain",
                "docs.rs",
                "--allow-domain",
                "*.example.org",
                "--wayland",
                "--pass-env",
                "OPENAI_API_KEY",
                "--",
                "cargo",
                "test",
            ],
        )?;
        assert_eq!(dev.kind, ZoneKind::Dev);
        assert_eq!(dev.project, PathBuf::from("/home/alice/work/app"));
        assert!(dev.wayland);
        assert!(dev.allow_domains.iter().any(|d| d == "docs.rs"));
        assert!(dev.allow_domains.iter().any(|d| d == "*.example.org"));
        assert!(dev.allow_domains.iter().any(|d| d == "*.crates.io"));
        assert_eq!(dev.pass_env, vec!["OPENAI_API_KEY"]);
        assert_eq!(dev.command, vec!["cargo", "test"]);

        // Agent mode rejects --wayland fail-closed.
        assert!(parse_run_args(
            ZoneKind::Agent,
            &["/home/alice/work/app", "--wayland", "--", "python3"]
        )
        .is_err());

        // Reject blocked/invalid domains (including broad multi-label PSL wildcards) and code-injection env vars.
        for bad_domain in [
            "*.local",
            "dns.google",
            "*.com",
            "169.254.169.254",
            "*.co.uk",
            "*.org.uk",
            "*.com.au",
            "*.github.io",
            "*.pages.dev",
            "*.vercel.app",
            "*.amazonaws.com",
            "*.storage.googleapis.com",
        ] {
            assert!(parse_run_args(
                ZoneKind::Dev,
                &["/tmp/proj", "--allow-domain", bad_domain, "--", "sh"]
            )
            .is_err());
        }
        for bad_env in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "NODE_PATH",
            "BASH_ENV",
            "ENV",
            "ZDOTDIR",
            "SSH_AUTH_SOCK",
            "HOME",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_SSH_COMMAND",
            "CARGO_HOME",
            "RUSTC_WRAPPER",
            "NPM_CONFIG_USERCONFIG",
            "PIP_CONFIG_FILE",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "XDG_CONFIG_HOME",
            "PERL5OPT",
            "RUBYOPT",
        ] {
            assert!(parse_run_args(
                ZoneKind::Dev,
                &["/tmp/proj", "--pass-env", bad_env, "--", "sh"]
            )
            .is_err());
        }
        assert!(dev.custom_domains);
        assert!(validate_domain_enforcement(&dev, false).is_err());
        assert!(validate_domain_enforcement(&dev, true).is_ok());
        let plain_dev = parse_run_args(ZoneKind::Dev, &["/tmp/proj", "--", "sh"])?;
        assert!(!plain_dev.custom_domains);
        assert!(validate_domain_enforcement(&plain_dev, false).is_ok());
        assert!(parse_run_args(ZoneKind::Agent, &["/tmp/proj", "--"]).is_err());
        assert!(parse_run_args(ZoneKind::Agent, &["/tmp/proj", "sh"]).is_err());
        Ok(())
    }

    #[test]
    fn validate_project_path_rejects_root_home_credentials_and_startup() {
        let home = Path::new("/home/alice");
        for ok in [
            "/home/alice/projects/hearth",
            "/home/alice/src/repo",
            "/tmp/sandbox-work-1",
            "/srv/work/demo",
        ] {
            assert!(
                validate_project_path(Path::new(ok), home).is_ok(),
                "expected allowed project: {ok}"
            );
        }
        for bad in [
            "/",
            "/tmp",
            "/etc",
            "/usr",
            "/home",
            "/home/alice",
            "/home/alice/.ssh",
            "/home/alice/.ssh/sub",
            "/home/alice/.gnupg",
            "/home/alice/.aws",
            "/home/alice/.kube",
            "/home/alice/.mozilla",
            "/home/alice/.config",
            "/home/alice/.config/chromium",
            "/home/alice/.config/systemd/user",
            "/home/alice/.local",
            "/home/alice/.local/state/hearthav",
            "/home/alice/.local/state/hearthav-desktop",
            "/home/alice/.cargo",
            "/home/alice/.claude",
            "relative/path",
            "/home/alice/projects/../.ssh",
        ] {
            assert!(
                validate_project_path(Path::new(bad), home).is_err(),
                "expected rejected project: {bad}"
            );
        }
    }

    #[test]
    fn env_sanitization_strips_secrets_and_injection_unless_allowlisted() -> io::Result<()> {
        let mut caller = BTreeMap::new();
        for (k, v) in [
            ("TERM", "xterm-256color"),
            ("AWS_ACCESS_KEY_ID", "AKIASECRET"),
            ("AWS_SECRET_ACCESS_KEY", "secret"),
            ("GITHUB_TOKEN", "ghp_secret"),
            ("GH_TOKEN", "gho_secret"),
            ("NPM_TOKEN", "npm_secret"),
            ("PYPI_TOKEN", "pypi_secret"),
            ("SSH_AUTH_SOCK", "/run/user/1000/ssh.sock"),
            ("GPG_AGENT_INFO", "/run/user/1000/gpg"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("LD_LIBRARY_PATH", "/tmp"),
            ("PYTHONPATH", "/tmp/py"),
            ("NODE_OPTIONS", "--require=/tmp/evil.js"),
            ("BASH_ENV", "/tmp/evil.sh"),
            ("ENV", "/tmp/evil.sh"),
            ("OPENAI_API_KEY", "sk-openai"),
            ("ANTHROPIC_API_KEY", "sk-ant"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("WAYLAND_DISPLAY", "wayland-0"),
        ] {
            caller.insert(k.to_owned(), v.to_owned());
        }

        let agent_spec = parse_run_args(
            ZoneKind::Agent,
            &[
                "/home/alice/proj",
                "--pass-env",
                "ANTHROPIC_API_KEY",
                "--",
                "python3",
            ],
        )?;
        let agent_env = build_sanitized_env(
            &agent_spec,
            Path::new("/home/alice/proj"),
            Path::new("/tmp/hearth-zone-test"),
            Path::new("/home/alice"),
            &caller,
        );
        assert_eq!(agent_env.get("ANTHROPIC_API_KEY").map(String::as_str), Some("sk-ant"));
        for stripped in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
            "PYPI_TOKEN",
            "SSH_AUTH_SOCK",
            "GPG_AGENT_INFO",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "OPENAI_API_KEY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
        ] {
            assert!(!agent_env.contains_key(stripped), "agent leaked {stripped}");
        }
        assert_eq!(
            agent_env.get("HOME").map(String::as_str),
            Some("/tmp/hearth-zone-test/home")
        );
        assert_eq!(
            agent_env.get("TMPDIR").map(String::as_str),
            Some("/tmp/hearth-zone-test/tmp")
        );

        let dev_spec = parse_run_args(
            ZoneKind::Dev,
            &["/home/alice/proj", "--wayland", "--", "cargo", "build"],
        )?;
        let dev_env = build_sanitized_env(
            &dev_spec,
            Path::new("/home/alice/proj"),
            Path::new("/tmp/hearth-zone-test"),
            Path::new("/home/alice"),
            &caller,
        );
        assert_eq!(
            dev_env.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-0")
        );
        assert!(!dev_env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!dev_env.contains_key("OPENAI_API_KEY"));
        assert_eq!(
            dev_env.get("HEARTH_ZONE_DNS_ENFORCED").map(String::as_str),
            Some("none")
        );
        assert!(!dev_env.contains_key("HEARTH_ZONE_DOMAINS"));

        // Dev zone WITHOUT --wayland MUST NOT leak Wayland env vars or socket even when host has WAYLAND_DISPLAY.
        let dev_no_wl = parse_run_args(ZoneKind::Dev, &["/home/alice/proj", "--", "cargo", "test"])?;
        let dev_no_wl_env = build_sanitized_env(
            &dev_no_wl,
            Path::new("/home/alice/proj"),
            Path::new("/tmp/hearth-zone-test"),
            Path::new("/home/alice"),
            &caller,
        );
        assert!(!dev_no_wl_env.contains_key("WAYLAND_DISPLAY"));
        assert!(!dev_no_wl_env.contains_key("XDG_RUNTIME_DIR"));
        let dev_no_wl_plan = build_landlock_plan(
            &dev_no_wl,
            Path::new("/home/alice/proj"),
            Path::new("/tmp/hearth-zone-test"),
            Path::new("/home/alice"),
            Some(Path::new("/run/user/1000")),
            Some("wayland-0"),
            false,
        );
        assert!(!dev_no_wl_plan
            .paths
            .iter()
            .any(|r| r.path == Path::new("/run/user/1000/wayland-0")));
        let daemon_env = build_sanitized_env_with_enforcement(
            &dev_no_wl,
            Path::new("/home/alice/proj"),
            Path::new("/tmp/hearth-zone-test"),
            Path::new("/home/alice"),
            &caller,
            true,
        );
        assert_eq!(
            daemon_env.get("HEARTH_ZONE_DNS_ENFORCED").map(String::as_str),
            Some("hearth_dns")
        );
        assert!(daemon_env.contains_key("HEARTH_ZONE_DOMAINS"));
        Ok(())
    }

    #[test]
    fn landlock_plan_isolates_dev_vs_agent_and_excludes_credentials() -> io::Result<()> {
        let home = Path::new("/home/alice");
        let proj = Path::new("/home/alice/projects/demo");
        let eph = Path::new("/tmp/hearth-zone-1234");
        let rt = Path::new("/run/user/1000");

        let dev_spec = parse_run_args(
            ZoneKind::Dev,
            &["/home/alice/projects/demo", "--wayland", "--", "cargo"],
        )?;
        let dev_plan = build_landlock_plan(&dev_spec, proj, eph, home, Some(rt), Some("wayland-0"), false);
        assert!(dev_plan
            .paths
            .iter()
            .any(|r| r.path == home.join(".cargo/bin") && r.access == PathAccess::Rx));
        assert!(dev_plan
            .paths
            .iter()
            .any(|r| r.path == home.join(".rustup") && r.access == PathAccess::Rx));
        assert!(dev_plan
            .paths
            .iter()
            .any(|r| r.path == rt.join("wayland-0") && r.access == PathAccess::RwDev));
        // Must NEVER grant ~/.cargo root, credentials, ~/.ssh, browsers, or STARTUP paths.
        for forbidden in [
            home.join(".cargo"),
            home.join(".cargo/credentials.toml"),
            home.join(".cargo/config.toml"),
            home.join(".npmrc"),
            home.join(".pypirc"),
            home.join(".git-credentials"),
            home.join(".ssh"),
            home.join(".gnupg"),
            home.join(".aws"),
            home.join(".mozilla"),
            home.join(".local/state/hearthav"),
        ] {
            assert!(
                !dev_plan.paths.iter().any(|r| r.path == forbidden),
                "dev plan unexpectedly granted {}",
                forbidden.display()
            );
        }
        assert!(dev_plan.restrict_tcp);
        assert!(dev_plan.tcp_ports.iter().any(|p| p.port == 443 && p.connect));
        assert!(dev_plan.tcp_ports.iter().any(|p| p.port == 0 && p.bind));

        let agent_spec = parse_run_args(
            ZoneKind::Agent,
            &["/home/alice/projects/demo", "--", "python3"],
        )?;
        let agent_plan =
            build_landlock_plan(&agent_spec, proj, eph, home, Some(rt), Some("wayland-0"), false);
        assert!(!agent_plan
            .paths
            .iter()
            .any(|r| r.path == home.join(".cargo/bin")));
        assert!(!agent_plan
            .paths
            .iter()
            .any(|r| r.path == rt.join("wayland-0")));
        assert!(agent_plan.tcp_ports.iter().all(|p| !p.bind));
        assert!(agent_plan
            .tcp_ports
            .iter()
            .any(|p| p.port == 443 && p.connect));
        assert!(agent_plan
            .tcp_ports
            .iter()
            .any(|p| p.port == 80 && p.connect));
        Ok(())
    }

    #[test]
    fn rc19_forbidden_pass_env_is_case_insensitive_and_blocks_toolchain_injections() {
        for bad in [
            "npm_config_userconfig",
            "Npm_Config_Userconfig",
            "npm_config_script_shell",
            "git_config_global",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "git_config_value_0",
            "ld_preload",
            "NODE_EXTRA_CA_CERTS",
            "RUSTFLAGS",
            "rustflags",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
        ] {
            assert!(
                is_forbidden_pass_env(bad),
                "RC-19: forbidden env {bad} MUST be rejected regardless of case"
            );
            assert!(
                parse_run_args(
                    ZoneKind::Dev,
                    &["/home/alice/projects/demo", "--pass-env", bad, "--", "env"]
                )
                .is_err(),
                "RC-19: parse_run_args MUST reject --pass-env {bad}"
            );
        }
        assert!(!is_forbidden_pass_env("RUST_LOG"));
        assert!(!is_forbidden_pass_env("MY_APP_FEATURE_FLAG"));
    }

    #[test]
    fn m_core1_daemon_zone_is_rooted_and_home_prefers_passwd() -> io::Result<()> {
        // Real system-root daemon zones must match.
        assert!(cgroup_has_daemon_zone(
            "0::/hearth.slice/hearth-agent.slice/hearth-agent-dev1.scope\n"
        ));
        assert!(cgroup_has_daemon_zone(
            "0::/hearth.slice/hearth-agent.slice/hearth-online@1000.service\n"
        ));
        // Spoofed user-slice or nested cgroups MUST be rejected.
        assert!(!cgroup_has_daemon_zone(
            "0::/user.slice/user-1000.slice/hearth-agent.slice/hearth-agent-x.scope\n"
        ));
        assert!(!cgroup_has_daemon_zone(
            "0::/user.slice/user-1000.slice/hearth-agent.slice/hearth-online@1000.service\n"
        ));
        assert!(!cgroup_has_daemon_zone(
            "0::/system.slice/hearth-agent.slice/hearth-agent-x.scope\n"
        ));

        // /etc/passwd MUST take precedence over a spoofed HOME=/tmp/fake.
        let passwd = "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n";
        let resolved = resolve_user_home_from(Some(passwd), 1000, Some(OsStr::new("/tmp/fake")))?;
        assert_eq!(resolved, PathBuf::from("/home/alice"));

        // Fall back to $HOME only when UID is absent from /etc/passwd.
        let fallback = resolve_user_home_from(Some(passwd), 2000, Some(OsStr::new("/tmp/fake")))?;
        assert_eq!(fallback, PathBuf::from("/tmp/fake"));
        Ok(())
    }
}

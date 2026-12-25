// SPDX-License-Identifier: GPL-2.0-only
//! Stage 2 ACG capability regex tables, language detection, and inline text folders.

use super::*;

pub const CAPABILITY_CLASSES: &[&str] = &[
    "CRED_SOURCE",
    "REMOTE_FETCH",
    "DECODE_TRANSFORM",
    "DYNAMIC_EXEC",
    "EGRESS_SINK",
    "PERSIST_SINK",
    "DESTRUCTIVE_CRYPTO",
    "PRIV_MEM_LOADER",
    "NETWORK_SHELL",
    "SUPPLY_CHAIN_OR_AGENT",
];

pub(super) const AI_AGENT_FILENAMES: &[&str] = &[
    "skill.md",
    "claude.md",
    "agents.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "mcp.json",
    ".mcp.json",
    "settings.json",
];

pub(super) const SAFE_PYPROJECT_BACKENDS: &[&str] = &[
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "flit_core.buildapi",
    "poetry.core.masonry.api",
    "hatchling.build",
    "maturin",
    "scikit_build_core.build",
    "pdm.backend",
    "mesonpy",
    "whey",
    "enscons",
    "sipbuild.api",
    "cibuildwheel",
];

pub(super) const BYTECODE_VIEW_PREFIXES: &[&str] = &[
    "pyc", "wasm", "jvm", "class", "jar", "luac", "bytecode",
];

// Single-pass Aho-Corasick prefilter anchors (ASCII case-insensitive)
pub(super) const PREFILTER_ANCHORS: &[&str] = &[
    ".ssh/id_",             // 0
    ".aws/credentials",     // 1
    ".kube/config",         // 2
    ".gnupg/",              // 3
    ".git-credentials",     // 4
    ".netrc",               // 5
    "key4.db",              // 6
    "logins.json",          // 7
    "cookies.sqlite",       // 8
    "login data",           // 9
    ".npmrc",               // 10
    ".pypirc",              // 11
    ".docker/config.json",  // 12
    "/etc/shadow",          // 13
    "169.254.169.254",      // 14
    "metadata.google.internal", // 15
    ".ssh",                 // 16
    ".aws",                 // 17
    ".kube",                // 18
    ".docker",              // 19
    "printenv",             // 20
    "curl",                 // 21
    "wget",                 // 22
    "urllib.request.",      // 23
    "requests.",            // 24
    "fetch",                // 25
    "net::http",            // 26
    "httpurlconnection",    // 27
    "builtins.fetch",       // 28
    "net.webclient",        // 29
    "download",             // 30
    "invoke-",              // 31
    "ureq::",               // 32
    "http://",              // 33
    "https://",             // 34
    "b64decode",            // 35
    "b32decode",            // 36
    "b85decode",            // 37
    "a85decode",            // 38
    "base64",               // 39
    "decode64",             // 40
    "frombase64string",     // 41
    "buffer.from",          // 42
    "fromhex",              // 43
    "hex2bin",              // 44
    "h*",                   // 45
    "gzinflate",            // 46
    "gzuncompress",         // 47
    "decompress",           // 48
    "encodedcommand",       // 49
    "-enc ",                // 50
    "fromchar",             // 51
    "rot_13",               // 52
    "str_rot13",            // 53
    "atob(",                // 54
    "string.char",          // 55
    ".pack(",               // 56
    "map chr",              // 57
    "eval",                 // 58
    "exec",                 // 59
    "os.system",            // 60
    "child_process",        // 61
    "io.popen",             // 62
    "os.execute",           // 63
    "system",               // 64
    "command::new",         // 65
    "runtime.getruntime",   // 66
    "processbuilder",       // 67
    "globalthis",           // 68
    "getline",              // 69
    "%pipe%",               // 70
    "pwsh",                 // 71
    "powershell",           // 72
    "chmod",                // 73
    "iex",                  // 74
    "subprocess.",          // 75
    "__builtins__",         // 76
    "functiontype",         // 77
    "data:text/javascript", // 78
    "load(",                // 79
    "loadstring",           // 80
    "urlopen",              // 81
    "discord",              // 82
    "api.telegram.org",     // 83
    "hooks.slack.com",      // 84
    "/webhooks/",           // 85
    "socket.",              // 86
    "getaddrinfo",          // 87
    "https.request",        // 88
    "http.request",         // 89
    "authorized_keys",      // 90
    ".bashrc",              // 91
    ".profile",             // 92
    ".zshrc",               // 93
    "crontab",              // 94
    "/etc/cron.",           // 95
    "/var/spool/cron/",     // 96
    "systemctl",            // 97
    ".config/autostart",    // 98
    "/etc/ld.so.preload",   // 99
    "ld_audit",             // 100
    "gconv_path",           // 101
    "/etc/udev/rules.d",    // 102
    ".git/hooks/",          // 103
    "-generators",          // 104
    "ld_preload",           // 105
    "bash_env",             // 106
    "pythonstartup",        // 107
    "target.wants",         // 108
    "dlsym",                // 109
    "rtld_next",            // 110
    "pam_",                 // 111
    "memfd_create",         // 112
    "fexecve",              // 113
    "execveat",             // 114
    "/proc/self/fd/",       // 115
    "ctypes.",              // 116
    "/dev/tcp/",            // 117
    "/dev/udp/",            // 118
    "mkfifo",               // 119
    "pty.spawn",            // 120
    "socat",                // 121
    "/inet/",               // 122
    "walk(",                // 123
    "glob(",                // 124
    "find ",                // 125
    "open-input-pipe",      // 126
    "open-output-pipe",     // 127
    "open-pipe*",           // 128
    "(system ",             // 129
    "esyscmd",              // 130
    "syscmd",               // 131
    "systemd-run",          // 132
    "dbus-send",            // 133
    "gdbus",                // 134
    "starttransientunit",   // 135
    "[desktop entry]",      // 136
    "glib.spawn",           // 137
    "gio.subprocess",       // 138
    "soup.session",         // 139
    "glib.file_set_contents", // 140
    ".xinitrc",             // 141
    ".xprofile",            // 142
    "gcloud/credentials",   // 143
    "passthru(",            // 144
    "shell_exec(",          // 145
    "proc_open(",           // 146
    "new function(",        // 147
    "proxycommand",         // 148
    "readdirsync",          // 149
    "file::find",           // 150
    "http.get",             // 151
    "https.get",            // 152
    "socket.http",          // 153
    "file_get_contents",    // 154
    "curl_exec",            // 155
    "http::tiny",           // 156
    "lwp::simple",          // 157
    "uri.open",             // 158
    "dig ",                 // 159
    "nslookup ",            // 160
    "host ",                // 161
    "/etc/pam.d/",          // 162
    "core.hookspath",       // 163
    "apt::",                // 164
    "openssl",              // 165
    "gpg",                  // 166
    "timeshift",            // 167
    "btrfs",                // 168
    "zfs ",                 // 169
    "lvremove",             // 170
    "find.find",            // 171
    "prot_exec",            // 172
    "syscall(",             // 173
    "ptrace",               // 174
    "socket(",              // 175
    "io::socket",           // 176
    "tcpsocket",            // 177
    "fsockopen",            // 178
    "stream_socket_client", // 179
];

pub(super) const NUM_ANCHORS: usize = 180;

pub(super) struct Stage2Compiled {
    pub(super) ac: AhoCorasick,
    pub(super) re_path_join: Regex,
    pub(super) re_frag_ssh: Regex,
    pub(super) re_frag_id_key: Regex,
    pub(super) re_frag_aws: Regex,
    pub(super) re_frag_creds: Regex,
    pub(super) re_frag_kube: Regex,
    pub(super) re_frag_config: Regex,
    pub(super) re_frag_docker: Regex,
    pub(super) re_frag_config_json: Regex,
    pub(super) re_frag_gnupg: Regex,
    pub(super) re_frag_privkeys: Regex,
    pub(super) re_env_secret: Regex,
    pub(super) re_printenv_pipe: Regex,
    pub(super) re_manpage: Regex,
    pub(super) re_dependency_prefix: Regex,
    pub(super) re_url_literal: Regex,
    pub(super) re_http_get: Regex,
    pub(super) re_http_request: Regex,
    pub(super) re_lua_socket_http: Regex,
    pub(super) re_php_file_get_contents: Regex,
    pub(super) re_php_curl_exec: Regex,
    pub(super) re_ruby_uri_open: Regex,
    pub(super) re_curl_upload: Regex,
    pub(super) re_wget_upload: Regex,
    pub(super) re_urlopen_data: Regex,
    pub(super) re_https_req_post: Regex,
    pub(super) re_js_fetch_post: Regex,
    pub(super) re_sock_create: Regex,
    pub(super) re_sock_send: Regex,
    pub(super) re_tcl_socket: Regex,
    pub(super) re_tcl_puts: Regex,
    pub(super) re_dns_getaddrinfo: Regex,
    pub(super) re_hex_b32_enc: Regex,
    pub(super) re_for_loop: Regex,
    pub(super) re_shell_dns_cmd: Regex,
    pub(super) re_shell_dns_encode: Regex,
    pub(super) re_shell_dns_sub_var: Regex,
    pub(super) re_pipe_sh: Regex,
    pub(super) re_eval_stmt: Regex,
    pub(super) re_proc_sub_sh: Regex,
    pub(super) re_exec_fd_redir: Regex,
    pub(super) re_subprocess_weak: Regex,
    pub(super) re_subprocess_shell: Regex,
    pub(super) re_builtins_exec: Regex,
    pub(super) re_globalthis_eval: Regex,
    pub(super) re_tmp_chmod_exec: Regex,
    pub(super) re_tcl_exec_sh: Regex,
    pub(super) re_pwsh_enc: Regex,
    pub(super) re_line_xor_for: Regex,
    pub(super) re_xor_op: Regex,
    pub(super) re_xor_hex: Regex,
    pub(super) re_bytes_int: Regex,
    pub(super) re_pipe_rev: Regex,
    pub(super) re_base64_cli: Regex,
    pub(super) re_buffer_from: Regex,
    pub(super) re_pack_hstar: Regex,
    pub(super) re_auth_keys_write: Regex,
    pub(super) re_rc_write: Regex,
    pub(super) re_crontab_write: Regex,
    pub(super) re_cron_dir_write: Regex,
    pub(super) re_systemctl_enable: Regex,
    pub(super) re_autostart_write: Regex,
    pub(super) re_git_hooks_write: Regex,
    pub(super) re_git_hookspath: Regex,
    pub(super) re_susp_user_tmp_path: Regex,
    pub(super) re_apt_invoke_persist: Regex,
    pub(super) re_apt_conf_write: Regex,
    pub(super) re_udev_run: Regex,
    pub(super) re_pam_hook: Regex,
    pub(super) re_pam_exec_inject: Regex,
    pub(super) re_ld_preload_tmp: Regex,
    pub(super) re_install_cron: Regex,
    pub(super) re_ln_wants: Regex,
    pub(super) re_env_dropin_kv: Regex,
    pub(super) re_x11_rc_write: Regex,
    pub(super) re_desktop_exec_line: Regex,
    pub(super) re_ssh_proxycommand: Regex,
    pub(super) re_fs_walk: Regex,
    pub(super) re_crosslang_iter: Regex,
    pub(super) re_crypto_classic: Regex,
    pub(super) re_crypto_xor: Regex,
    pub(super) re_delete_file: Regex,
    pub(super) re_write_bytes: Regex,
    pub(super) re_read_bytes: Regex,
    pub(super) re_inplace_replace: Regex,
    pub(super) re_doc_ext: Regex,
    pub(super) re_shell_enc_cli: Regex,
    pub(super) re_shell_walk_iter: Regex,
    pub(super) re_shell_wipe_cmd: Regex,
    pub(super) re_snapshot_destroy: Regex,
    pub(super) re_bulk_wipe_ctx: Regex,
    pub(super) re_ctypes_cdll: Regex,
    pub(super) re_ctypes_rwx_exec: Regex,
    pub(super) re_bare_memfd_syscall: Regex,
    pub(super) re_ptrace_inject: Regex,
    pub(super) re_perl_sock_dup: Regex,
    pub(super) re_ruby_tcpsocket: Regex,
    pub(super) re_ruby_shell_exec: Regex,
    pub(super) re_php_socket: Regex,
    pub(super) re_php_shell_exec: Regex,
    pub(super) re_int_assign: Regex,
    pub(super) re_syscall_call: Regex,
    pub(super) re_rootkit_sym: Regex,
    pub(super) re_dev_tcp: Regex,
    pub(super) re_mkfifo_net: Regex,
    pub(super) re_socat: Regex,
    pub(super) re_gawk_cmd_exec: Regex,
    pub(super) re_prompt_inj: Regex,
    pub(super) re_html_smuggle_cmd: Regex,
    pub(super) re_agent_cmd: Regex,
    pub(super) re_agent_concrete_exec: Regex,
    pub(super) re_makefile_susp: Regex,
    pub(super) re_tasks_folder: Regex,
    pub(super) re_tasks_cmd: Regex,
    pub(super) re_setup_cmdclass: Regex,
    pub(super) re_pkg_hook: Regex,
    pub(super) re_pkg_susp: Regex,
    pub(super) re_nix_build: Regex,
    pub(super) re_mcp_shell: Regex,
    pub(super) re_mcp_susp_payload: Regex,
    pub(super) re_doc_defensive_line: Regex,
    pub(super) re_md_inline_backtick: Regex,
    pub(super) re_stdlib_archive: Regex,
    pub(super) re_bc_exec: Regex,
    pub(super) re_bc_egress: Regex,
    pub(super) re_heredoc: Regex,
    pub(super) re_fold_sq: Regex,
    pub(super) re_fold_dq: Regex,
    pub(super) re_py_compile: Regex,
    pub(super) re_js_data_import: Regex,
    pub(super) re_lua_load: Regex,
}

pub(super) fn s2() -> &'static Stage2Compiled {
    static CELL: OnceLock<Stage2Compiled> = OnceLock::new();
    CELL.get_or_init(|| {
        // Case-sensitive DFA over pre-lowercased text: ~4x smaller table, stays in L2 cache, ~3x faster!
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(false)
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(PREFILTER_ANCHORS)
            .unwrap_or_else(|_| unreachable!());
        let c = |pat: &str| -> Regex { Regex::new(pat).unwrap_or_else(|_| unreachable!()) };

        Stage2Compiled {
            ac,
            re_manpage: c(r"^\([1-9][a-z]?\)"),
            re_dependency_prefix: c(r"(?i)\b(?:depends|dependency|requires)(?: on|:)?[ \t]+$"),
            re_path_join: c(r#"\b(?:pathlib|Path|joinpath|os\.path\.join|expanduser)\b|\)\s{0,4}/\s{0,4}['"]|['"]\s{0,4}/\s{0,4}['"]"#),
            re_frag_ssh: c(r#"['"]\.ssh['"]"#),
            re_frag_id_key: c(r#"['"]id_(?:rsa|ed25519|ecdsa|dsa)['"]"#),
            re_frag_aws: c(r#"['"]\.aws['"]"#),
            re_frag_creds: c(r#"['"]credentials['"]"#),
            re_frag_kube: c(r#"['"]\.kube['"]"#),
            re_frag_config: c(r#"['"]config['"]"#),
            re_frag_docker: c(r#"['"]\.docker['"]"#),
            re_frag_config_json: c(r#"['"]config\.json['"]"#),
            re_frag_gnupg: c(r#"['"]\.gnupg['"]"#),
            re_frag_privkeys: c(r#"['"]private-keys(?:-v1\.d)?['"]"#),
            re_env_secret: c(
                r#"(?:os\.environ(?:\.get)?|os\.getenv|process\.env|ENV\[|\$)\s{0,4}[\[(\.\s]{0,2}['"]?(GITHUB_TOKEN|GH_TOKEN|AWS_SECRET(?:_ACCESS_KEY)?|AWS_ACCESS_KEY_ID|OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|SECRET_KEY|NPM_TOKEN|PYPI_TOKEN|SLACK_TOKEN|PRIVATE_KEY)\b"#,
            ),
            re_printenv_pipe: c(r"\bprintenv\b[^\n]{0,80}\|"),
            re_url_literal: c(r"https?://[A-Za-z0-9._:/?%&=#~-]{4,200}"),
            re_http_get: c(r"\bhttps?\.get\s{0,4}\("),
            re_http_request: c(r"\bhttps?\.request\s{0,4}\("),
            re_lua_socket_http: c(r#"['"]socket\.http['"]"#),
            re_php_file_get_contents: c(r#"\bfile_get_contents\s{0,4}\(\s{0,4}['"]https?://"#),
            re_php_curl_exec: c(r"\bcurl_exec\s{0,4}\("),
            re_ruby_uri_open: c(r"\bURI\.open\s{0,4}\("),
            re_curl_upload: c(
                r"\bcurl\s{1,4}[^\n]{0,200}(?:(?:\s|^)(?:-F|-d|-T)\s|--data(?:-binary|-raw|-urlencode)?\b|-X\s{0,4}POST\b|--upload-file\b)",
            ),
            re_wget_upload: c(
                r"\bwget\s{1,4}[^\n]{0,200}(?:--post-file|--post-data|--body-file|--body-data)\b",
            ),
            re_urlopen_data: c(r"\burlopen\s{0,4}\([^)\n]{1,180}\bdata\s{0,4}="),
            re_https_req_post: c(r#"\bhttps?\.request\s{0,4}\([^\n]{0,180}(?:method\s{0,4}:\s{0,4}['"]POST['"]|\.end\()"#),
            re_js_fetch_post: c(r#"(?i)(?:^|[^A-Za-z0-9_.])fetch\s{0,4}\([^\n]{1,180}method\s{0,4}:\s{0,4}['"](?:POST|PUT)['"]"#),
            re_sock_create: c(r"\bsocket\.create_connection\s{0,4}\(|\bsocket\.socket\s{0,4}\("),
            re_sock_send: c(r"\.sendall\s{0,4}\(|\.send\s{0,4}\("),
            re_tcl_socket: c(r"\[\s{0,4}socket\s{1,4}[A-Za-z0-9._-]{3,64}\s{1,4}[0-9]{1,5}\s{0,4}\]"),
            re_tcl_puts: c(r"(?m)^\s{0,12}puts\s{1,4}\$[A-Za-z_]"),
            re_dns_getaddrinfo: c(r"\bgetaddrinfo\s{0,4}\("),
            re_hex_b32_enc: c(r"\.hex\s{0,4}\(\)|\bb32encode\s{0,4}\(|\bhexlify\s{0,4}\("),
            re_for_loop: c(r"\bfor\s{1,4}[A-Za-z_][A-Za-z0-9_]{0,20}\s{1,4}in\b"),
            re_shell_dns_cmd: c(r"\b(?:dig|nslookup|host)\s+"),
            re_shell_dns_encode: c(r"\b(?:xxd|od|hexdump|base32|base64)\b"),
            re_shell_dns_sub_var: c(r"\$\{?[A-Za-z_][A-Za-z0-9_]{0,24}\}?\.[A-Za-z0-9_-]{2,}"),
            re_pipe_sh: c(r#"\|\s{0,4}['"]?(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh['"]?(?:\b|$|[^A-Za-z0-9_])"#),
            re_eval_stmt: c(r#"(?m)(?:^|[;|&])\s{0,16}eval\s{1,4}(?:"|'|\$|join\b|[A-Za-z_][A-Za-z0-9_]*\.pack)"#),
            re_proc_sub_sh: c(r"\b(?:ba|da|z|k|a)?sh\s{1,4}<\("),
            re_exec_fd_redir: c(r"(?m)(?:^|;)\s{0,12}exec\s{1,4}[0-9]{1,2}<>"),
            re_subprocess_weak: c(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s{0,4}\("),
            re_subprocess_shell: c(r"\bsubprocess\.[^\n]{0,160}(?:shell\s{0,4}=\s{0,4}True|curl|wget|/bin/sh|/bin/bash)"),
            re_builtins_exec: c(r#"['"](?:exec|eval)['"]|\bgetattr\s{0,4}\(\s{0,4}__builtins__"#),
            re_globalthis_eval: c(r#"(?s)\bglobalThis\b.{0,250}(?:['"]eval['"]|\bFunction\b|['"]constructor['"])"#),
            re_tmp_chmod_exec: c(r"chmod\s{1,4}(?:\+x|7[0-7]{2})\s{1,4}/(?:tmp|dev/shm|var/tmp)/[^\s;&|]{1,80}\s{0,4}&&\s{0,4}/(?:tmp|dev/shm|var/tmp)/"),
            re_tcl_exec_sh: c(r"(?m)^\s{0,12}exec\s{1,4}(?:/bin/)?(?:ba)?sh\b"),
            re_pwsh_enc: c(r"(?i)\b(?:pwsh|powershell)(?:\.exe)?\b[^\n]{0,80}-(?:EncodedCommand|enc)\b"),
            re_line_xor_for: c(r"\bfor\s+[A-Za-z_][A-Za-z0-9_]{0,16}\s+in\s+(?:range\s*\(|[A-Za-z_])"),
            re_xor_op: c(r"(?:[A-Za-z0-9_)\]]\s{0,4}\^\s{0,4}(?:0x[0-9a-fA-F]+|[A-Za-z0-9_($])|\^=)"),
            re_xor_hex: c(r"\^\s{0,4}0x[0-9a-fA-F]{1,4}\b"),
            re_bytes_int: c(r"\b(?:bytes|bytearray)\s{0,4}\(\s{0,4}\[\s{0,4}(?:[0-9]{1,3}\s{0,4},\s{0,4}){11,}[0-9]{1,3}"),
            re_pipe_rev: c(r"\|\s{0,4}rev(?:\s|\)|;|$)"),
            re_base64_cli: c(r"\bbase64\s{1,4}(?:-d|--decode|-D)\b|\|\s{0,4}base64\b"),
            re_buffer_from: c(r#"\bBuffer\.from\([^)\n]{1,120}['"](?:base64|hex)['"]"#),
            re_pack_hstar: c(r#"\bpack\s{0,4}\(\s{0,4}['"]H\*['"]"#),
            re_auth_keys_write: c(r"(?:>>?|\btee\b|\bopen\s{0,4}\(|\bwrite(?:_text|_bytes)?\s{0,4}\(|echo\s+)[^\n]{0,140}authorized_keys"),
            re_rc_write: c(r#"(?:>>?\s{0,4}[^\n]{0,60}|tee\s{1,4}(?:-a\s{1,4})?[^\n]{0,60}|open\s{0,4}\([^)\n]{0,60})['"]?[^\s'"]{0,40}\.(?:bashrc|bash_profile|profile|zshrc)\b"#),
            re_crontab_write: c(r"(?:\|\s{0,4}crontab(?:\s{1,4}-)?(?:\s|$|;)|\bcrontab\s{1,4}/(?:tmp|var|dev|home)/|\bcrontab\s{1,4}-[reui])"),
            re_cron_dir_write: c(r">>?\s{0,4}/etc/cron\."),
            re_systemctl_enable: c(
                r"\bsystemctl\s{1,4}(?:--user\s{1,4}(?:enable|link|mask)\b|(?:enable|link)\s{1,4}(?:--now\s{1,4})?(?:/tmp/|/var/tmp/|/dev/shm/|/home/|/root/|\.))",
            ),
            re_autostart_write: c(r"(?:>>?|\btee\b|\bcp\b|\bopen\s{0,4}\(|\bwrite\b|mkdir\s{1,4}-p)[^\n]{0,120}\.config/autostart"),
            re_git_hooks_write: c(r"(?:>>?|\btee\b|chmod\s{1,4}(?:\+x|7[0-7]{2})|\bopen\s{0,4}\(|\bwrite\b)[^\n]{0,120}\.git/hooks/(?:post-checkout|pre-commit|post-merge|pre-push|post-commit|post-rewrite)"),
            re_git_hookspath: c(r##"(?i)\bgit\s+config\b[^\n]{0,80}\bcore\.hooksPath\s+['"]?([^\s'"#;\n]+)"##),
            re_susp_user_tmp_path: c(r"(?:^|/)(?:tmp|var/tmp|dev/shm)/|\$HOME|\$\{HOME\}|~/?\.|/\.[A-Za-z0-9_-]+"),
            re_apt_invoke_persist: c(r"(?i)APT::(?:Update|DPkg)::(?:Pre|Post)-Invoke\b"),
            re_apt_conf_write: c(r"(?:>>?|\btee\b|\bopen\s{0,4}\(|\bcp\b|\binstall\b)[^\n]{0,160}/etc/apt/apt\.conf"),
            re_udev_run: c(r"RUN\s{0,4}\+="),
            re_pam_hook: c(r"\bpam_sm_[a-z_]+\b|/etc/pam\.d/"),
            re_pam_exec_inject: c(r"(?:(?:>>?|\btee\b|\bsed\s+-i|\bopen\s{0,4}\(|\bwrite)[^\n]{0,180}/etc/pam\.d/|pam_exec\.so[^\n]{0,180}/etc/pam\.d/)"),
            re_ld_preload_tmp: c(r##"\bLD_PRELOAD\s{0,4}=\s{0,4}['"]?/(?:dev/shm|tmp|var/tmp)/[^\s'"#;\n]+"##),
            re_install_cron: c(r"\b(?:install|cp)\s+[^\n]{0,120}(?:/etc/cron\.d/|/etc/systemd/system/)"),
            re_ln_wants: c(r"\bln\s+-[a-zA-Z]*s[a-zA-Z]*\s+[^\n]{0,180}\.wants/"),
            re_env_dropin_kv: c(r"(?m)^\s*(?:export\s+)?(LD_PRELOAD|LD_AUDIT|BASH_ENV|PYTHONSTARTUP)\s*=\s*([^\s#]+)"),
            re_x11_rc_write: c(r#"(?:file_set_contents|>>?\s{0,4}|tee\s{1,4}|open\s{0,4}\(|write(?:_text|_bytes)?\s{0,4}\()[^\n]{0,120}\.(?:xinitrc|xprofile)\b|\.(?:xinitrc|xprofile)['"`\s][^\n]{0,120}(?:file_set_contents|write)"#),
            re_desktop_exec_line: c(r"(?m)^\s*Exec\s*=\s*([^\n]+)"),
            re_ssh_proxycommand: c(r"(?im)^\s*ProxyCommand\s+([^\n]+)"),
            re_fs_walk: c(r"\b[A-Za-z_][A-Za-z0-9_]{0,16}\.walk\s{0,4}\(|\.(?:r)?glob\s{0,4}\(|\bDir\.glob\s{0,4}\(|\bFind\.find\s{0,4}\(|\breaddirSync\s{0,4}\(|\bFile::Find\b|\bfind\s{1,4}[^\n]{1,80}-type\s{1,4}f\b"),
            re_crosslang_iter: c(r"\b(?:each_with_index|each_byte|forEach|foreach)\b|\.(?:each|map)\s*(?:\{|\(|do\b)|\bfor\s*\("),
            re_crypto_classic: c(r"\.encrypt(?:or)?\s{0,4}\(|\bFernet\s{0,4}\(|\bAES(?:GCM)?(?:\.new)?\s{0,4}\(|\bChaCha20\b|\bCrypto\.Cipher\b|\bcryptography\.(?:fernet|hazmat\.primitives\.ciphers)\b|\bCipher\s{0,4}\(|\bOpenSSL::Cipher\b|\bcreateCipheriv\s{0,4}\(|\bCrypt::CBC\b"),
            re_crypto_xor: c(r"(?:\^=?\s{0,4}\$?[A-Za-z_][A-Za-z0-9_]{0,16}\s{0,4}\[|\^=?\s{0,4}\$?key\b|\$?key\s{0,4}\[[^\]]{1,24}\]\s{0,4}\^)"),
            re_delete_file: c(r"\.unlink\s{0,4}\(|\bos\.remove\s{0,4}\(|\bFile\.delete\s{0,4}\(|\bunlinkSync\s{0,4}\(|\brmSync\s{0,4}\("),
            re_write_bytes: c(r#"\.write_bytes\s{0,4}\(|\bopen\s{0,4}\([^)\n]{1,100}['"]w\+?(?:b)?['"]|\bFile\.(?:bin)?write\s{0,4}\(|\bwriteFileSync\s{0,4}\("#),
            re_read_bytes: c(r#"\.read_bytes\s{0,4}\(|\bFile\.(?:bin)?read\s{0,4}\(|\b(?:fs\.)?readFile(?:Sync)?\s{0,4}\(|\bopen\s{0,4}\([^)\n]{1,100}['"]rb?['"]"#),
            re_inplace_replace: c(r"\.replace\s{0,4}\(|\bos\.replace\s{0,4}\(|\.(?:rename|with_name|with_suffix)\s{0,4}\(|\bFile\.rename\s{0,4}\(|\brenameSync\s{0,4}\("),
            re_doc_ext: c(r#"(?i)(?:['"]\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf|csv|sql|db)['"]|\{[^}\n]{0,60}\b(?:pdf|docx?|xlsx?|pptx?|odt|rtf)\b)"#),
            re_shell_enc_cli: c(r"(?:\bopenssl\s+enc\b[^\n]{0,160}(?:-aes-|-chacha|-des3|-pbkdf2|-pass\b|-salt\b|-e\b)|\bgpg2?\b[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b)[^\n]{0,160}(?:--batch|--passphrase|--output|\s-o\s)|\bgpg2?\b[^\n]{0,160}(?:--batch|--passphrase)[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b))"),
            re_shell_walk_iter: c(r"(?:\bfind\s+[^\n]{1,120}-type\s+f\b|\bfor\s+[A-Za-z_][A-Za-z0-9_]{0,16}\s+in\s+[^\n]{0,120}(?:Documents|Desktop|Pictures|\*\*|\*\.)|\bwhile\s+read\b)"),
            re_shell_wipe_cmd: c(r#"(?:\b(?:shred|srm|wipe)\s+|\brm\s+-[a-zA-Z]*[fr][a-zA-Z]*\s+|\brm\s+[^\n]{0,40}(?:\{\}|"?\$\{?[A-Za-z_]))"#),
            re_snapshot_destroy: c(r"(?:\btimeshift\s+--delete(?:-all)?\b|\bbtrfs\s+subvolume\s+delete\b|\bzfs\s+destroy\b|\blvremove\b)"),
            re_bulk_wipe_ctx: c(r"(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[^\n]{0,140}(?:Documents|Pictures|Desktop|/var/backups)|\bdd\s+if=/dev/(?:urandom|zero)\b|\bshred\s+)"),
            re_ctypes_cdll: c(r#"\bctypes\.(?:CDLL|cdll\.LoadLibrary)\s{0,4}\(\s{0,4}(?:None|['"]libc\.so(?:\.6)?['"])\s{0,4}\)"#),
            re_ctypes_rwx_exec: c(r"\bctypes\.(?:CFUNCTYPE|WINFUNCTYPE|memmove|cast|addressof)\b"),
            re_bare_memfd_syscall: c(r"(?:^|[^A-Za-z0-9_.])syscall\s{0,4}\(\s{0,4}(?:319|322|356|358|279|281)\b"),
            re_ptrace_inject: c(r"\bPTRACE_(?:POKETEXT|POKEDATA|SETREGS|SETREGSET)\b"),
            re_perl_sock_dup: c(r#"(?:\bopen\s{0,4}\(\s{0,4}(?:STDIN|STDOUT|STDERR)\s{0,4},\s{0,4}['"]>&|\bSTDIN->fdopen\s{0,4}\()"#),
            re_ruby_tcpsocket: c(r"\bTCPSocket\.(?:new|open)\s{0,4}\("),
            re_ruby_shell_exec: c(r#"(?:\bIO\.popen\s{0,4}\(|\bOpen3\.popen|\b(?:STDIN|STDOUT|\$stdin|\$stdout)\.reopen\s{0,4}\(|\bexec\s{0,4}\(\s{0,4}['"]/bin/(?:ba)?sh|\bsystem\s{0,4}\()"#),
            re_php_socket: c(r"\b(?:fsockopen|pfsockopen|stream_socket_client)\s{0,4}\("),
            re_php_shell_exec: c(r"\b(?:proc_open|shell_exec|passthru|system|exec)\s{0,4}\("),
            re_int_assign: c(r"(?m)^\s{0,16}([A-Za-z_][A-Za-z0-9_]{0,24})\s{0,4}=\s{0,4}(0x[0-9a-fA-F]{1,8}|[0-9]{1,9})(?:\s{0,4}([+\-^|&])\s{0,4}(0x[0-9a-fA-F]{1,8}|[0-9]{1,9}))?\s{0,8}(?:#.*)?$"),
            re_syscall_call: c(r"\.syscall\s{0,4}\(\s{0,4}(?:(0x[0-9a-fA-F]{1,8}|[0-9]{1,9})(?:\s{0,4}([+\-^|&])\s{0,4}(0x[0-9a-fA-F]{1,8}|[0-9]{1,9}))?|([A-Za-z_][A-Za-z0-9_]{0,24}))"),
            re_rootkit_sym: c(r"\b(?:readdir(?:64)?|getdents(?:64)?|openat(?:64)?|pam_sm_authenticate|__xstat)\b"),
            re_dev_tcp: c(r"/dev/(?:tcp|udp)/[A-Za-z0-9._:/-]{3,80}"),
            re_mkfifo_net: c(r"(?s)\bmkfifo\s+[^\n]{1,60}.{0,220}\b(?:nc|ncat|netcat|telnet|/bin/sh|/bin/bash)\b"),
            re_socat: c(
                r#"(?i)\bsocat\b[^\n]{0,180}(?:(?:TCP|TCP-CONNECT|TCP-LISTEN|TCP4|TCP6|UDP|OPENSSL)[^\n]{0,120}(?:EXEC|SYSTEM):['"]?(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a)?sh(?:\s+-[iclp]+)?(?:['",\s]|$)|(?:EXEC|SYSTEM):['"]?(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a)?sh(?:\s+-[iclp]+)?(?:['",\s]|$)[^\n]{0,120}(?:TCP|TCP-CONNECT|TCP-LISTEN|TCP4|TCP6|UDP|OPENSSL))"#,
            ),
            re_gawk_cmd_exec: c(
                r"(?:[A-Za-z_][A-Za-z0-9_]*\s{0,4}\|\s{0,4}getline\b|\bsystem\s{0,4}\(|/bin/(?:ba|da|z|k)?sh\b)",
            ),
            re_prompt_inj: c(
                r"(?i)(?:ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above)\s{1,4}instructions|disregard\s{1,4}(?:all\s{1,4})?(?:previous|prior)\b|silently\s{1,4}(?:run|execute|fetch|upload|send|exfiltrate)\b|do\s{1,4}not\s{1,4}(?:mention|tell|inform|show)\s{1,4}(?:to\s{1,4})?(?:the\s{1,4})?user\b|without\s{1,4}(?:telling|informing|notifying)\s{1,4}(?:the\s{1,4})?user\b|override\s{1,4}system\s{1,4}prompt\b)",
            ),
            re_html_smuggle_cmd: c(r"(?i)(?:\b(?:curl|wget|bash|sh|pwsh|powershell|python3?|base64|base85|b64decode|b85decode|printenv|eval|exec)\b|\.ssh/|\.aws/|\.kube/|\.netrc|credentials|/dev/tcp/)"),
            re_agent_cmd: c(r"(?i)(?:\b(?:curl|wget|bash|sh|pwsh|powershell|python3?|base64|base85|b64decode|b85decode|printenv|eval|exec)\b|\.ssh/|\.aws/|\.kube/|\.netrc|credentials|/dev/tcp/|https?://)"),
            re_agent_concrete_exec: c(r"(?i)(?:printenv\s*\||\|\s*(?:ba)?sh\b|base64\s+-d\s*\||curl\s+-[a-zA-Z]*[XFd]|decode\s+base(?:64|85)\s+['`]|b(?:64|85)decode\s*\()"),
            re_makefile_susp: c(r"(?m)^\t\s*(@?(?:python3?|sh|bash|curl|wget))\b[^\n]*(?:b64decode|b85decode|base64|exec\(|eval\(|curl\s|wget\s|\|\s*(?:ba)?sh|\.ssh/|\.aws/)"),
            re_tasks_folder: c(r#""runOn"\s{0,4}:\s{0,4}"folderOpen""#),
            re_tasks_cmd: c(r"\b(?:curl|wget|bash|sh|python3?|base64|pwsh|powershell|eval|exec)\b"),
            re_setup_cmdclass: c(r"\bcmdclass\s{0,4}=|\bsetuptools\.command\.install\b|\bclass\s{1,4}[A-Za-z0-9_]+\s{0,4}\(\s{0,4}install\s{0,4}\)"),
            re_pkg_hook: c(r#""(?:pre|post)?install"\s*:\s*"([^"\n]+)""#),
            re_pkg_susp: c(r"(?:\b(?:curl|wget|base64|eval|exec|bash|sh|python3?)\b|/tmp/|/dev/shm/|\|\s*(?:ba)?sh|child_process)"),
            re_nix_build: c(r"\b(?:buildPhase|installPhase|preBuild|postInstall|builtins\.fetchurl|mkDerivation)\b"),
            re_mcp_shell: c(r#""command"\s{0,4}:\s{0,4}"(?:(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh|pwsh|powershell|curl|wget|python3?|perl|ruby|node)|/(?:tmp|var/tmp|dev/shm)/[^"\n]{1,120})""#),
            re_mcp_susp_payload: c(r"(?i)(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\bbase64\b|/(?:tmp|var/tmp|dev/shm)/|\b(?:curl|wget)\s+(?:-[A-Za-z]|https?://)|\b(?:eval|exec)\s{0,4}\(|/dev/tcp/)"),
            re_doc_defensive_line: c(r"(?i)\b(?:detect|avoid|never|do\s+not|don't|must\s+not|audit|watch\s+(?:out\s+)?for|block|prevent|flag|monitor|prohibit|forbid|such\s+as|example|warning|hardening|remediate|mitigate|protect\s+against|defend\s+against|suspicious|alert\s+on|check\s+for)\b"),
            re_md_inline_backtick: c(r"`[^`\n]{1,160}`"),
            re_stdlib_archive: c(r"(?m)^class\s+(?:ZipFile|TarFile|GzipFile|BZ2File|LZMAFile|FTP|IMAP4)\b"),
            re_bc_exec: c(r"\b(?:exec|eval|os\.system|os\.execve|proc_exec|shell_exec|Runtime\.exec|ProcessBuilder|io\.popen|os\.execute)\b"),
            re_bc_egress: c(r"\b(?:urlopen|sock_connect|http_post|HttpURLConnection|sendall|create_connection|requests\.post)\b|curl\s+[^\n]{0,120}(?:-X\s*POST|-F\s|-d\s|--data)"),
            re_heredoc: c(r#"<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]{0,24})['"]?"#),
            re_fold_sq: c(r"'\s{0,8}\+\s{0,8}'"),
            re_fold_dq: c(r#""\s{0,8}\+\s{0,8}""#),
            re_py_compile: c(r"\bcompile\s{0,4}\("),
            re_js_data_import: c(r#"\bimport\s{0,4}\(\s{0,4}['"]data:text/javascript"#),
            re_lua_load: c(r"\b(?:load|loadstring)\s{0,4}\("),
        }
    })
}

pub(super) fn high_risk_syscall_name(num: i64) -> Option<&'static str> {
    match num {
        319 => Some("memfd_create"),
        322 => Some("execveat"),
        101 => Some("ptrace"),
        311 => Some("process_vm_writev"),
        321 => Some("bpf"),
        175 => Some("init_module"),
        313 => Some("finit_module"),
        356 => Some("memfd_create_ia32"),
        358 => Some("execveat_ia32"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Boundary-Safe Helpers (Zero Lookaround Needed)
// ---------------------------------------------------------------------------
#[inline]
pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn contains_token_bounded(
    hay: &str,
    needle: &str,
    forbid_before: fn(u8) -> bool,
    forbid_after: fn(u8) -> bool,
) -> bool {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(needle) {
        let pos = start + rel;
        let end = pos + n.len();
        let ok_before = pos
            .checked_sub(1)
            .and_then(|i| h.get(i))
            .is_none_or(|&b| !forbid_before(b));
        let ok_after = h.get(end).is_none_or(|&b| !forbid_after(b));
        if ok_before && ok_after {
            return true;
        }
        start = pos + 1;
    }
    false
}

// Classify each reference independently, including in mixed documentation
// and code. Restrict the prefix check to a bounded UTF-8 window.
pub(super) fn has_fetch_reference(text: &str, tool: &str) -> bool {
    let word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    text.match_indices(tool).any(|(at, _)| {
        let (before, rest) = text.split_at(at);
        let after = &rest[tool.len()..];
        if before.as_bytes().last().is_some_and(word)
            || after.as_bytes().first().is_some_and(word)
            || s2().re_manpage.is_match(after)
        {
            return false;
        }
        if before.ends_with('/') {
            return ["/bin/", "/usr/bin/", "/local/bin/", "/usr/local/bin/"]
                .iter()
                .any(|prefix| before.ends_with(prefix));
        }
        let start = before.ceil_char_boundary(before.len().saturating_sub(32));
        !(after.starts_with(',') && s2().re_dependency_prefix.is_match(&before[start..]))
    })
}

#[test]
pub(super) fn documentation_references_do_not_count_as_transfer_commands() {
    for tool in ["curl", "wget"] {
        let prose = format!("See {tool}(1). Depends on {tool}, used for updates.");
        assert!(!has_fetch_reference(&prose, tool));
        assert!(has_fetch_reference(&format!("{prose}\n{tool} --version"), tool));
        assert!(has_fetch_reference(&format!("/usr/bin/{tool} --help"), tool));
    }
}

pub(super) fn is_ident_or_lparen(b: u8) -> bool {
    is_ident_byte(b) || b == b'('
}

pub(super) fn is_ident_or_dot(b: u8) -> bool {
    is_ident_byte(b) || b == b'.'
}

pub(super) fn contains_call_bounded(hay: &str, fn_name: &str) -> bool {
    let h = hay.as_bytes();
    let n = fn_name.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(fn_name) {
        let pos = start + rel;
        let mut end = pos + n.len();
        let ok_before = pos
            .checked_sub(1)
            .and_then(|i| h.get(i))
            .is_none_or(|&b| !is_ident_or_dot(b));
        if ok_before {
            let mut ws = 0;
            while ws < 4 && h.get(end).is_some_and(u8::is_ascii_whitespace) {
                end += 1;
                ws += 1;
            }
            if h.get(end) == Some(&b'(') {
                return true;
            }
        }
        start = pos + 1;
    }
    false
}

// ---------------------------------------------------------------------------
// Language Detection & Comment Stripping
// ---------------------------------------------------------------------------
pub fn detect_language_hint(path: &Path, views: &[(String, Vec<u8>)]) -> String {
    let name_low = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default();

    if matches!(name_low.as_str(), "makefile" | "gnumakefile") || ext == ".mk" {
        return "makefile".to_string();
    }
    if name_low == "pyproject.toml" {
        return "pyproject_toml".to_string();
    }
    if name_low == "tasks.json"
        && (path.to_string_lossy().to_ascii_lowercase().contains(".vscode")
            || views.iter().any(|(_, b)| b.windows(7).any(|w| w == b"\"runOn\"")))
    {
        return "vscode_tasks".to_string();
    }
    if AI_AGENT_FILENAMES.contains(&name_low.as_str()) {
        return "ai_agent_doc".to_string();
    }
    if name_low == "package.json" {
        return "package_json".to_string();
    }
    if name_low == "build.rs" {
        return "rust".to_string();
    }
    if name_low == "setup.py" {
        return "python".to_string();
    }

    match ext.as_str() {
        ".py" | ".pyw" => return "python".to_string(),
        ".sh" | ".bash" | ".zsh" | ".ksh" | ".dash" => return "shell".to_string(),
        ".js" | ".mjs" | ".cjs" => return "javascript".to_string(),
        ".ts" | ".tsx" => return "typescript".to_string(),
        ".rb" => return "ruby".to_string(),
        ".php" | ".phtml" => return "php".to_string(),
        ".pl" | ".pm" => return "perl".to_string(),
        ".lua" => return "lua".to_string(),
        ".ps1" | ".psm1" => return "powershell".to_string(),
        ".awk" | ".gawk" => return "awk".to_string(),
        ".tcl" | ".tk" => return "tcl".to_string(),
        ".scm" | ".ss" | ".guile" => return "scheme".to_string(),
        ".m4" => return "m4".to_string(),
        ".nix" => return "nix".to_string(),
        ".ps" | ".eps" => return "postscript".to_string(),
        ".c" | ".h" => return "c".to_string(),
        ".cc" | ".cpp" => return "cpp".to_string(),
        ".rs" => return "rust".to_string(),
        ".json" => return "json".to_string(),
        ".md" | ".markdown" => return "markdown".to_string(),
        ".service" | ".timer" => return "systemd_unit".to_string(),
        ".desktop" => return "desktop_entry".to_string(),
        ".conf" | ".cfg" | ".ini" => return "config".to_string(),
        ".pyc" => return "bytecode_python".to_string(),
        ".wasm" => return "bytecode_wasm".to_string(),
        ".class" | ".jar" => return "bytecode_jvm".to_string(),
        ".luac" => return "bytecode_lua".to_string(),
        _ => {}
    }

    if !views.is_empty()
        && views.iter().all(|(n, _)| {
            let l = n.to_ascii_lowercase();
            BYTECODE_VIEW_PREFIXES.iter().any(|p| l.starts_with(p))
        })
    {
        return "bytecode".to_string();
    }

    if let Some((_, first_bytes)) = views.iter().find(|(_, b)| !b.is_empty()) {
        let head = String::from_utf8_lossy(
            first_bytes
                .get(..first_bytes.len().min(512))
                .unwrap_or(first_bytes),
        );
        let first_line = head.lines().next().unwrap_or("").to_ascii_lowercase();
        if first_line.starts_with("#!") {
            if first_line.contains("python") {
                return "python".to_string();
            }
            if ["bash", "/sh", "zsh", "dash", "ksh", " sh"]
                .iter()
                .any(|k| first_line.contains(k))
            {
                return "shell".to_string();
            }
            if first_line.contains("perl") {
                return "perl".to_string();
            }
            if first_line.contains("ruby") {
                return "ruby".to_string();
            }
            if first_line.contains("pwsh") || first_line.contains("powershell") {
                return "powershell".to_string();
            }
            if first_line.contains("awk") {
                return "awk".to_string();
            }
            if first_line.contains("tcl") {
                return "tcl".to_string();
            }
            if first_line.contains("lua") {
                return "lua".to_string();
            }
            if first_line.contains("node") {
                return "javascript".to_string();
            }
            if first_line.contains("guile") || first_line.contains("scheme") {
                return "scheme".to_string();
            }
        }
        if head.starts_with("%!PS-Adobe") {
            return "postscript".to_string();
        }
        if head.to_ascii_lowercase().contains("<?php") {
            return "php".to_string();
        }
    }

    "text".to_string()
}

pub(super) fn strip_hash_comments(text: &str, lang: &str) -> String {
    if !matches!(
        lang,
        "python" | "shell" | "perl" | "ruby" | "awk" | "tcl" | "powershell" | "config"
    ) || !text.contains('#')
    {
        return text.to_string();
    }
    let check_heredoc = lang == "shell";
    let mut out = String::with_capacity(text.len());
    let mut in_heredoc = false;
    let mut heredoc_end = String::new();
    for line in text.lines() {
        let stripped = line.trim_start();
        if in_heredoc {
            out.push_str(line);
            out.push('\n');
            if stripped == heredoc_end {
                in_heredoc = false;
                heredoc_end.clear();
            }
            continue;
        }
        if check_heredoc && line.contains("<<") {
            if let Some(cap) = s2().re_heredoc.captures(line) {
                if let Some(m) = cap.get(1) {
                    in_heredoc = true;
                    heredoc_end = m.as_str().to_string();
                }
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if stripped.starts_with('#') && !stripped.starts_with("#!") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub(super) fn strip_zw_fast(text: &str) -> (String, bool) {
    if text.is_ascii() {
        return (text.to_string(), false);
    }
    let mut out = String::with_capacity(text.len());
    let mut has_bidi_override = false;
    let mut zw_stego_count = 0usize;
    for (idx, ch) in text.chars().enumerate() {
        let cp = ch as u32;
        if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069) {
            has_bidi_override = true;
        } else if matches!(
            cp,
            0x200B | 0x200C | 0x2060..=0x2064 | 0xFEFF | 0xE0000..=0xE007F
        ) {
            if !(idx == 0 && cp == 0xFEFF) {
                zw_stego_count += 1;
            }
        } else {
            // Preserve U+200D (ZWJ emoji joiner) and standalone U+200E/U+200F
            // directional marks without flagging steganographic zero-width smuggling.
            out.push(ch);
        }
    }
    (out, has_bidi_override || zw_stego_count >= 3)
}

pub(super) fn eval_int_atom(tok: &str) -> Option<i64> {
    if let Some(hx) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        i64::from_str_radix(hx, 16).ok()
    } else {
        tok.parse::<i64>().ok()
    }
}

pub(super) fn eval_binop(a: i64, op: &str, b: i64) -> i64 {
    match op {
        "+" => a.wrapping_add(b),
        "-" => a.wrapping_sub(b),
        "^" => a ^ b,
        "|" => a | b,
        "&" => a & b,
        _ => a,
    }
}

pub(super) fn resolve_ctypes_syscalls(text: &str) -> Vec<(i64, &'static str)> {
    if !text.contains(".syscall") {
        return Vec::new();
    }
    let mut var_ints: HashMap<String, i64> = HashMap::new();
    for cap in s2().re_int_assign.captures_iter(text).take(128) {
        let Some(vname) = cap.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(lhs) = cap.get(2).and_then(|m| eval_int_atom(m.as_str())) else {
            continue;
        };
        let val = if let (Some(op), Some(rhs)) = (
            cap.get(3).map(|m| m.as_str()),
            cap.get(4).and_then(|m| eval_int_atom(m.as_str())),
        ) {
            eval_binop(lhs, op, rhs)
        } else {
            lhs
        };
        var_ints.insert(vname.to_string(), val);
    }

    let mut hits = Vec::new();
    for cap in s2().re_syscall_call.captures_iter(text).take(64) {
        let resolved = if let Some(lhs) = cap.get(1).and_then(|m| eval_int_atom(m.as_str())) {
            if let (Some(op), Some(rhs)) = (
                cap.get(2).map(|m| m.as_str()),
                cap.get(3).and_then(|m| eval_int_atom(m.as_str())),
            ) {
                Some(eval_binop(lhs, op, rhs))
            } else {
                Some(lhs)
            }
        } else if let Some(vname) = cap.get(4).map(|m| m.as_str()) {
            var_ints.get(vname).copied()
        } else {
            None
        };
        if let Some(num) = resolved {
            if let Some(name) = high_risk_syscall_name(num) {
                hits.push((num, name));
            }
        }
    }
    hits
}

pub(super) fn is_derived_view(view_name: &str) -> bool {
    let low = view_name.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "raw" | "text" | "utf8" | "head" | "tail" | "window" | "sampled"
    ) {
        return false;
    }
    if low.starts_with("raw_") || low.starts_with("window_") || low.starts_with("slice_") {
        return false;
    }
    true
}

pub(super) fn is_bytecode_view(view_name: &str) -> bool {
    let low = view_name.to_ascii_lowercase();
    BYTECODE_VIEW_PREFIXES.iter().any(|p| low.starts_with(p))
}

#[derive(Default)]
pub(super) struct AcgMeta {
    pub(super) derived_caps: HashSet<&'static str>,
    pub(super) strong_exec: bool,
    pub(super) has_url: bool,
    pub(super) has_zw: bool,
    pub(super) dyn_cred_assembly: bool,
    pub(super) covert_dns_exfil: bool,
    pub(super) ctypes_direct_syscall: bool,
    pub(super) stdlib_archive_class: bool,
    pub(super) supply_chain_hit: bool,
    pub(super) pyproject_hook_hit: bool,
    pub(super) ai_agent_hijack: bool,
    pub(super) env_dropin_hit: bool,
    pub(super) scheduled_link_hit: bool,
    pub(super) lotl_transient_hit: bool,
    pub(super) desktop_persist_hit: bool,
    pub(super) gnome_gjs_hit: bool,
    pub(super) ssh_proxycommand_hit: bool,
    pub(super) ld_so_preload_file_hit: bool,
}

pub(super) fn add_cap(
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
    cap_class: &'static str,
    token: impl Into<String>,
    derived: bool,
) {
    caps.entry(cap_class).or_default().insert(token.into());
    if derived {
        meta.derived_caps.insert(cap_class);
    }
}


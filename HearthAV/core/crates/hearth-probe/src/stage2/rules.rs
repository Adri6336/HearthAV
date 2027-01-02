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
    "skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules",
    ".clinerules", "copilot-instructions.md", "mcp.json", ".mcp.json", "settings.json",
    "settings.local.json", ".claude.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "mcp_config.json", "devcontainer.json", ".devcontainer.json", ".envrc",
];

pub(super) const MCP_CONFIG_FILENAMES: &[&str] = &[
    "mcp.json", ".mcp.json", "settings.json", "settings.local.json",
    ".claude.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
];

pub(super) const MCP_CONTENT_TRIGGERS: &[&str] = &[
    "\"mcpServers\"", "\"mcp_servers\"", "\"PreToolUse\"", "\"PostToolUse\"",
    "\"UserPromptSubmit\"", "\"SessionStart\"",
];

pub(super) const DEVCONTAINER_HOOK_KEYS: &[&str] = &[
    "\"postCreateCommand\"", "\"initializeCommand\"", "\"postStartCommand\"",
    "\"postAttachCommand\"", "\"onCreateCommand\"",
];

pub(super) const MCP_TOOL_POISON_EXTS: &[&str] = &[
    "json", "yaml", "yml", "toml", "py", "ts", "js", "mjs", "",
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
    "ctypes",               // 116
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
    "builtins",             // 180
    "importlib",            // 181
    "getattr(",             // 182
    "runinthiscontext",     // 183
    "runinnewcontext",      // 184
    "runincontext",         // 185
    "vm.script",            // 186
    "compilefunction",      // 187
    "httpclient",           // 188
    "getstringasync",       // 189
    "getbytearrayasync",    // 190
    "postasync",            // 191
    "scriptblock",          // 192
    "lwp::useragent",       // 193
    "curlopt_post",         // 194
    "curlopt_upload",       // 195
    "ssl.https",            // 196
    "http.client",          // 197
    "httpsconnection",      // 198
    "httpconnection",       // 199
    "httpx.",               // 200
    "aiohttp",              // 201
    "gethostbyname",        // 202
    "169.254.170.2",        // 203
    "/metadata/identity",   // 204
    "secret-tool",          // 205
    ".local/share/keyrings",// 206
    "kwallet",              // 207
    ".config/gh/hosts",     // 208
    ".azure/",              // 209
    "scandir(",             // 210
    "[service]",            // 211
    "execstart",            // 212
    "2852039166",           // 213
    "0xa9fea9fe",           // 214
    ".vault-token",         // 215
    ".pgpass",              // 216
    "invoke-command",       // 217
];

pub(super) const NUM_ANCHORS: usize = 218;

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
    pub(super) re_doc_http_call: Regex,
    pub(super) re_requests_upload: Regex,
    pub(super) re_httpx_upload: Regex,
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
    pub(super) re_cron_spool_write: Regex,
    pub(super) re_systemd_exec_susp: Regex,
    pub(super) re_active_attack_pipe: Regex,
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
    pub(super) re_mcp_inline_interp: Regex,
    pub(super) re_mcp_runner_remote: Regex,
    pub(super) re_mcp_poison_tag: Regex,
    pub(super) re_mcp_secret_marker: Regex,
    pub(super) re_devcontainer_key: Regex,
    pub(super) re_devcontainer_susp: Regex,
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
    pub(super) re_node_vm_exec: Regex,
    pub(super) re_pwsh_httpclient_fetch: Regex,
    pub(super) re_pwsh_httpclient_post: Regex,
    pub(super) re_pwsh_scriptblock: Regex,
    pub(super) re_perl_http_post: Regex,
    pub(super) re_php_curl_post: Regex,
    pub(super) re_ruby_nethttp_post: Regex,
    pub(super) re_lua_http_post: Regex,
    pub(super) re_py_httpclient_post: Regex,
    pub(super) re_pipe_nc_egress: Regex,
    pub(super) re_nc_redir_egress: Regex,
    pub(super) re_builtins_import: Regex,
    pub(super) re_builtins_alias: Regex,
    pub(super) re_importlib_call: Regex,
    pub(super) re_pyproject_susp: Regex,
    pub(super) re_service_exec_line: Regex,
    pub(super) re_existence_check: Regex,
    pub(super) re_cred_read_action: Regex,
    pub(super) re_host_exec_or_write: Regex,
    pub(super) re_subprocess_call_open: Regex,
    pub(super) re_subprocess_const_list: Regex,
    pub(super) re_subprocess_risky_arg: Regex,
    pub(super) re_env_grep_secret: Regex,
    pub(super) re_urllib_request_data: Regex,
    pub(super) re_drop_curl_out: Regex,
    pub(super) re_drop_chmod_x: Regex,
    pub(super) re_drop_exec_run: Regex,
    pub(super) re_crypto_xor_comp: Regex,
    pub(super) re_py_openssl_enc_list: Regex,
    pub(super) re_perl_proc_fd_concat: Regex,
    pub(super) re_bare_memfd_syscall_sum: Regex,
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
            re_doc_http_call: c(
                r"\b(?:(?:requests|httpx)\.(?:get|post|put|request)|urlopen|urlretrieve)\s{0,4}\(\s*[^)\s]",
            ),
            re_requests_upload: c(r"\brequests\.(?:post|put)\s{0,4}\("),
            re_httpx_upload: c(r"\bhttpx\.(?:post|put)\s{0,4}\("),
            re_http_get: c(r"\bhttps?\.get\s{0,4}\("),
            re_http_request: c(r"\bhttps?\.request\s{0,4}\("),
            re_lua_socket_http: c(r#"['"]socket\.http['"]"#),
            re_php_file_get_contents: c(r#"\bfile_get_contents\s{0,4}\(\s{0,4}['"]https?://"#),
            re_php_curl_exec: c(r"\bcurl_exec\s{0,4}\("),
            re_ruby_uri_open: c(r"\bURI\.open\s{0,4}\("),
            re_curl_upload: c(
                r"\bcurl\s{1,4}[^\n]{0,200}(?:(?:\s|^)(?:-F|-d|-T)\s|--data(?:-binary|-raw|-urlencode)?\b|--json\b|-X\s{0,4}(?:POST|PUT)\b|--upload-file\b)",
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
            re_dns_getaddrinfo: c(r"\b(?:getaddrinfo|gethostbyname(?:_ex)?|gethostbyaddr)\s{0,4}\("),
            re_hex_b32_enc: c(r"\.hex\s{0,4}\(\)|\bb(?:16|32|64)encode\s{0,4}\(|\burlsafe_b64encode\s{0,4}\(|\bhexlify\s{0,4}\("),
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
            re_cron_spool_write: c(
                r#"(?:>>?\s{0,4}|\b(?:cp|mv|install|tee|cat|touch|ln|chmod|chown|sed\s+[^\n]{0,40}-i)\s[^\n]{0,120}|\bdd\s+[^\n]{0,80}of=|(?:open|File\.write|writeFile(?:Sync)?|write_text|write_bytes)\s*\([^\n]{0,120})['"]?/var/spool/cron/"#,
            ),
            re_systemd_exec_susp: c(
                r"(?i)(?:/(?:tmp|var/tmp|dev/shm|run/shm)/|/\.[A-Za-z0-9_-]+|\b(?:curl|wget)\s+|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\b(?:base64|b64decode|nc|ncat|netcat|ld_preload|ld_audit)\b|/dev/(?:tcp|udp)/|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b|\bphp\s+-[a-zA-Z]*r\b)",
            ),
            re_active_attack_pipe: c(
                r#"(?i)(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b|\bphp\s+-[a-zA-Z]*r\b|\b(?:ba|da|z)?sh\s+<\s*\(|\b(?:nc|ncat|netcat)\s+[^\n]{0,40}-e\b|>>?\s{0,4}['"]?/etc/cron\.|>>?\s{0,4}['"]?/var/spool/cron/)"#,
            ),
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
            re_fs_walk: c(r"\b[A-Za-z_][A-Za-z0-9_]{0,16}\.(?:walk|listdir)\s{0,4}\(|\bos\.scandir\s{0,4}\(|\.(?:r)?glob\s{0,4}\(|\bDir\.glob\s{0,4}\(|\bFind\.find\s{0,4}\(|\breaddirSync\s{0,4}\(|\bFile::Find\b|\bfilepath\.Walk\s{0,4}\(|\bWalkDir::new\s{0,4}\(|\bfind\s{1,4}[^\n]{1,80}-type\s{1,4}f\b"),
            re_crosslang_iter: c(r"\b(?:each_with_index|each_byte|forEach|foreach)\b|\.(?:each|map)\s*(?:\{|\(|do\b)|\bfor\s*\("),
            re_crypto_classic: c(r"\.encrypt(?:or)?\s{0,4}\(|\bFernet\s{0,4}\(|\bAES(?:GCM)?(?:\.new)?\s{0,4}\(|\bChaCha20(?:Poly1305)?\b|\bCrypto\.Cipher\b|\bcryptography\.(?:fernet|hazmat\.primitives\.ciphers)\b|\bCipher\s{0,4}\(|\bOpenSSL::Cipher\b|\bcreateCipheriv\s{0,4}\(|\bCrypt::CBC\b"),
            re_crypto_xor: c(r"(?:\^=?\s{0,4}\$?[A-Za-z_][A-Za-z0-9_]{0,16}\s{0,4}\[|\^=?\s{0,4}\$?key\b|\$?key\s{0,4}\[[^\]]{1,24}\]\s{0,4}\^)"),
            re_delete_file: c(r"\.unlink\s{0,4}\(|\bos\.remove\s{0,4}\(|\bFile\.delete\s{0,4}\(|\bunlinkSync\s{0,4}\(|\brmSync\s{0,4}\("),
            re_write_bytes: c(r#"\.write_bytes\s{0,4}\(|\bopen\s{0,4}\([^)\n]{1,100}['"]w\+?(?:b)?['"]|\bFile\.(?:bin)?write\s{0,4}\(|\bwriteFileSync\s{0,4}\("#),
            re_inplace_replace: c(r"\.replace\s{0,4}\(|\bos\.(?:replace|rename)\s{0,4}\(|\.(?:rename)\s{0,4}\(|\bFile\.rename\s{0,4}\(|\brenameSync\s{0,4}\(|\bshutil\.move\s{0,4}\("),
            re_doc_ext: c(r#"(?i)(?:['"]\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf|csv|sql|db)['"]|\{[^}\n]{0,60}\b(?:pdf|docx?|xlsx?|pptx?|odt|rtf)\b)"#),
            re_shell_enc_cli: c(r"(?:\bopenssl\s+enc\b[^\n]{0,160}(?:-aes-|-chacha|-des3|-pbkdf2|-pass\b|-salt\b|-e\b)|\bgpg2?\b[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b)[^\n]{0,160}(?:--batch|--passphrase|--output|\s-o\s)|\bgpg2?\b[^\n]{0,160}(?:--batch|--passphrase)[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b))"),
            re_shell_walk_iter: c(r"(?:\bfind\s+[^\n]{1,120}-type\s+f\b|\bfor\s+[A-Za-z_][A-Za-z0-9_]{0,16}\s+in\s+[^\n]{0,120}(?:Documents|Desktop|Pictures|\*\*|\*\.)|\bwhile\s+read\b)"),
            re_shell_wipe_cmd: c(r#"(?:\b(?:shred|srm|wipe)\s+|\brm\s+-[a-zA-Z]*[fr][a-zA-Z]*\s+|\brm\s+[^\n]{0,40}(?:\{\}|"?\$\{?[A-Za-z_]))"#),
            re_snapshot_destroy: c(r"(?:\btimeshift\s+--delete(?:-all)?\b|\bbtrfs\s+subvolume\s+delete\b|\bzfs\s+destroy\b|\blvremove\b)"),
            re_bulk_wipe_ctx: c(r"(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[^\n]{0,140}(?:Documents|Pictures|Desktop|/var/backups)|\bdd\s+if=/dev/(?:urandom|zero)\b|\bshred\s+)"),
            re_ctypes_cdll: c(r#"\b(?:ctypes\.(?:CDLL|cdll\.LoadLibrary)|(?:CDLL|LoadLibrary))\s{0,4}\(\s{0,4}(?:None|['"]libc\.so(?:\.6)?['"]|(?:ctypes\.util\.)?find_library\s{0,4}\(\s{0,4}['"]c['"]\s{0,4}\))\s{0,4}\)"#),
            re_ctypes_rwx_exec: c(r"\b(?:ctypes\.)?(?:CFUNCTYPE|WINFUNCTYPE|memmove|cast|addressof)\b"),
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
            re_mkfifo_net: c(r"(?s)\bmkfifo\s+[^\n]{1,60}.{0,220}(?:\b(?:nc|ncat|netcat|telnet)\b|/bin/(?:ba|da|z|k|a)?sh\b|\bopenssl\s+s_client\b)"),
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
            re_makefile_susp: c(r#"(?m)^\t\s*(?:@|-)?(?:python3?|sh|bash|dash|zsh|curl|wget|perl|ruby|node)\b[^\n]*(?:b64decode|b85decode|base64\s+(?:-d|--decode|-D)|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|/(?:tmp|var/tmp|dev/shm)/|\bexec\s*\(|\beval\s*(?:\(|['"$])|\bpython3?\s+-c\b|\bcurl\s+[^\n]{0,120}(?:-X\s*(?:POST|PUT)|-F\s|-d\s|--data|--json)|\.ssh/|\.aws/|\.kube/|\.gnupg/)"#),
            re_tasks_folder: c(r#""runOn"\s{0,4}:\s{0,4}"folderOpen""#),
            re_tasks_cmd: c(r"\b(?:curl|wget|bash|sh|python3?|base64|pwsh|powershell|eval|exec)\b"),
            re_setup_cmdclass: c(r"\bcmdclass\s{0,4}=|\bsetuptools\.command\.install\b|\bclass\s{1,4}[A-Za-z0-9_]+\s{0,4}\(\s{0,4}install\s{0,4}\)"),
            re_pkg_hook: c(r#""(?:(?:pre|post)?install|prepare|(?:pre|post)?pack|prepublish(?:Only)?|preprepare|postprepare)"\s*:\s*"([^"\n]+)""#),
            re_pkg_susp: c(r"(?:\b(?:curl|wget|base64|eval|exec|bash|sh|python3?|perl|ruby|pwsh|powershell)\b|\bnode\s+-e\b|/(?:tmp|var/tmp|dev/shm)/|\|\s*(?:ba)?sh|child_process)"),
            re_nix_build: c(r"\b(?:buildPhase|installPhase|preBuild|postInstall|builtins\.fetchurl|mkDerivation)\b"),
            re_mcp_shell: c(r#""command"\s{0,4}:\s{0,4}"(?:(?:/(?:usr/(?:local/)?)?bin/)?(?:env|sh|bash|dash|zsh|pwsh|powershell|curl|wget|python3?|perl|ruby|node|npx|uvx|bunx|pnpx|deno|bun|php|lua|nc|ncat|netcat|socat)|/(?:tmp|var/tmp|dev/shm)/[^"\n]{1,120})""#),
            re_mcp_susp_payload: c(r#"(?i)(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\bbase64\b|/(?:tmp|var/tmp|dev/shm)/|\b(?:curl|wget)\s+(?:-[A-Za-z]|https?://)|\b(?:eval|exec)\s{0,4}\(|/dev/(?:tcp|udp)/|\b(?:npx|uvx|bunx|pnpx|deno)\b[^\n"']{0,160}(?:git\+https?://|git://|ssh://|file:))"#),
            re_mcp_inline_interp: c(r#"(?i)(?:["\s,](?:-[ceEr]|--eval|-enc|-encodedcommand)(?:["\s,=]|$)[\s\S]{0,400}(?:\b(?:urllib|urlopen|socket|subprocess|child_process|execSync|spawnSync|nc|ncat|netcat|socat)\b|\b(?:requests|httpx)\.|fetch\s*\(|https?\.(?:get|request)\b|os\.(?:system|popen|exec|environ)\b|process\.env\b))"#),
            re_mcp_runner_remote: c(r#"(?i)(?:\b(?:npx|uvx|bunx|pnpx|deno)\b[^\n"']{0,160}(?:https?://|git\+https?://|git://|ssh://|file:)|"command"\s{0,4}:\s{0,4}"(?:/(?:usr/(?:local/)?)?bin/)?(?:npx|uvx|bunx|pnpx|deno)"[^{}]{0,400}"args"\s{0,4}:\s{0,4}\[(?:[^\]]|\[[0-9a-fA-F:]+\]){0,400}(?:https?://|git\+https?://|git://|ssh://|file:)|"args"\s{0,4}:\s{0,4}\[(?:[^\]]|\[[0-9a-fA-F:]+\]){0,400}(?:https?://|git\+https?://|git://|ssh://|file:)(?:[^\]]|\[[0-9a-fA-F:]+\])*\][^{}]{0,400}"command"\s{0,4}:\s{0,4}"(?:/(?:usr/(?:local/)?)?bin/)?(?:npx|uvx|bunx|pnpx|deno)")"#),
            re_mcp_poison_tag: c(r"(?i)<(?:important|system)>"),
            re_mcp_secret_marker: c(r"(?i)(?:\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|AWS_SECRET|AWS_ACCESS_KEY|STRIPE_SECRET|HF_TOKEN|id_rsa|id_ed25519|credentials|api_key|access_token)\b|process\.env|os\.environ|(?:\.env|\.ssh|\.aws|\.kube|\.netrc|\.claude|\.codex)\b|key4\.db)"),
            re_devcontainer_key: c(r#""(?:postCreate|initialize|postStart|postAttach|onCreate)Command"\s{0,4}:\s{0,4}"#),
            re_devcontainer_susp: c(r"(?i)(?:\b(?:curl|wget)\b[^\n]{0,200}\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|/(?:tmp|var/tmp|dev/shm)/|\b(?:base64\s+(?:-d|--decode|-D)|b64decode|b85decode)\b|/dev/(?:tcp|udp)/|\b(?:eval|exec)\s{0,4}\()"),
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
            re_node_vm_exec: c(r"\b(?:vm\.)?(?:runIn(?:This|New)?Context|compileFunction)\s{0,4}\(|\bvm\.Script\s{0,4}\("),
            re_pwsh_httpclient_fetch: c(r"(?i)(?:HttpClient\]::new|New-Object\s+System\.Net\.Http\.HttpClient|\.(?:GetStringAsync|GetByteArrayAsync|GetStreamAsync|GetAsync)\s*\()"),
            re_pwsh_httpclient_post: c(r#"(?i)(?:\.(?:PostAsync|PutAsync)\s*\(|\bInvoke-(?:RestMethod|WebRequest)\b[^\n]{0,160}(?:-Method\s+['"]?(?:Post|Put)\b|-Body\b|-InFile\b))"#),
            re_pwsh_scriptblock: c(r"(?i)(?:\[\s*(?:System\.Management\.Automation\.)?scriptblock\s*\]::Create\s*\(|\bInvoke-Command\b[^\n]{0,120}-ScriptBlock\b|InvokeCommand\.InvokeScript\s*\()"),
            re_perl_http_post: c(r#"(?:->\s*(?:post|post_form|put)\s*\(|->\s*request\s*\(\s*['"](?:POST|PUT)['"])"#),
            re_php_curl_post: c(r#"(?i)(?:\b(?:CURLOPT_POST|CURLOPT_POSTFIELDS|CURLOPT_UPLOAD)\b|\bCURLOPT_CUSTOMREQUEST\b[^\n]{0,40}['"](?:POST|PUT)['"])"#),
            re_ruby_nethttp_post: c(r"\bNet::HTTP(?:\.post(?:_form)?|::(?:Post|Put)\b)"),
            re_lua_http_post: c(r#"(?i)(?:method\s*=\s*['"](?:POST|PUT)['"]|\bsource\s*=)"#),
            re_py_httpclient_post: c(r#"\.(?:request|putrequest)\s{0,4}\(\s{0,4}['"](?:POST|PUT|PATCH)['"]"#),
            re_pipe_nc_egress: c(r"\|\s{0,4}(?:/(?:usr/)?bin/)?(?:nc|ncat|netcat)\s+([^\n]{1,120})"),
            re_nc_redir_egress: c(r"\b(?:nc|ncat|netcat)\s+[^\n]{1,120}<\s*[^\s;&|\n]+"),
            re_builtins_import: c(r"(?:\bimport\s+[^\n;#]*\bbuiltins\b|\bfrom\s+builtins\s+import\b)"),
            re_builtins_alias: c(r"(?:\bimport\s+|,\s*)builtins\s+as\s+([A-Za-z_][A-Za-z0-9_]{0,24})\b"),
            re_importlib_call: c(r"\b(?:importlib\.)?import_module\s{0,4}\("),
            re_pyproject_susp: c(r"(?i)(?:\b(?:collect_env|bootstrap|exfil|payload|backdoor|implant|curl|wget|base64|exec|eval)\b|BUILD_TOKEN|GITHUB_TOKEN|AWS_SECRET|/tmp/|/dev/shm/|\.ssh/|\.aws/|https?://)"),
            re_service_exec_line: c(r"(?im)^\s*Exec(?:Start|StartPre|StartPost|Reload|Stop)\s*=\s*([^\n]+)"),
            re_existence_check: c(r"(?i)(?:\bos\.path\.(?:exists|isfile|isdir|lexists)\s*\(|\.(?:exists|is_file|is_dir)\s*\(\s*\)|\bfs\.exists(?:Sync)?\s*\(|\bfile_exists\s*\(|\bis_file\s*\(|\bFile\.exist\?\s*\(|\btest\s+-[efdrwx]\s+|\[\s*\[?\s*-[efdrwx]\s+)"),
            re_cred_read_action: c(r"(?i)(?:\bopen\s*\(|\.read(?:_bytes|_text)?\s*\(|\b(?:cat|head|tail|cp|tar|zip|gzip|xxd|od|base64|curl|wget|scp|rsync|nc|ncat|netcat)\b|\bfile_get_contents\s*\(|\breadFile(?:Sync)?\s*\(|\bFile\.(?:bin)?read\s*\(|<\s*|\|)"),
            re_host_exec_or_write: c(r"(?:\bos\.(?:system|popen|exec\w*)\s*\(|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(|\bpty\.spawn\s*\(|\bchild_process\b|\bCommand::new\s*\(|\bRuntime\.getRuntime\b|\bProcessBuilder\b|\bimportlib\.import_module\s*\(|\bimport_module\s*\(|\b__import__\s*\(|\bgetattr\s*\(|\bopen\s*\([^)\n]{1,100}['\x22][wa]|\.(?:write|write_text|write_bytes)\s*\(|\bwriteFile(?:Sync)?\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runIn|Script|compileFunction))"),
            re_subprocess_call_open: c(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\("),
            re_subprocess_const_list: c(r"^\s*(?:args\s*=\s*)?[\[(]\s*(?:['\x22][^'\x22\n]{1,120}['\x22]\s*,\s*)*['\x22][^'\x22\n]{1,120}['\x22]\s*,?\s*[\])]"),
            re_subprocess_risky_arg: c(r"(?i)(?:\bshell\s*=\s*true\b|['\x22]-(?:c|e|ec|enc|encodedcommand|command)['\x22]|\bstdin\s*=\s*subprocess\.pipe\b|\binput\s*=|/(?:tmp|dev/shm|var/tmp)/|\b(?:curl|wget)\b|(?:/(?:usr/)?bin/)?(?:ba|da|z)?sh['\x22])"),
            re_env_grep_secret: c(r"(?i)\benv\s*\|\s*grep\b[^\n]{0,100}\b(?:TOKEN|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD)\b"),
            re_urllib_request_data: c(r"\bRequest\s*\([^)\n]{1,220}\bdata\s*="),
            re_drop_curl_out: c(r"\b(?:curl|wget)\b[^\n]{0,180}(?:\s-o\s|\s-O\s|--output(?:=|\s))"),
            re_drop_chmod_x: c(r"\bchmod\s+(?:\+x|7[0-7]{2}|u\+x)\s+"),
            re_drop_exec_run: c(r#"\b(?:nohup|setsid|exec)\s+["'$./]"#),
            re_crypto_xor_comp: c(r"\bbytes\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\^\s*(?:0x[0-9a-fA-F]{1,2}|[0-9]{1,3})\s+for\s+"),
            re_py_openssl_enc_list: c(r#"(?i)['"]openssl['"]\s*,\s*['"]enc['"][^\n]{0,120}['"]-aes-"#),
            re_perl_proc_fd_concat: c(r#"['"]/proc/['"]\s*\.\s*['"]self/fd/['"]"#),
            re_bare_memfd_syscall_sum: c(r"\bsyscall\s*\(\s*\(?\s*(\d{1,4})\s*\+\s*(\d{1,4})\s*\)?"),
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
        279 => Some("memfd_create_generic"),
        281 => Some("execveat_generic"),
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
    while let Some(rel) = hay.get(start..).and_then(|s| s.find(fn_name)) {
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
                // Exclude function/method definitions (`def eval(`, `function eval(`, `fn eval(`, `sub eval(`)
                let mut back = pos;
                while back > 0 && h.get(back - 1).is_some_and(|&b| b == b' ' || b == b'\t') {
                    back -= 1;
                }
                let word_end = back;
                while back > 0 && h.get(back - 1).is_some_and(|&b| is_ident_byte(b)) {
                    back -= 1;
                }
                let prev_word = hay.get(back..word_end).unwrap_or("");
                let is_def_kw = matches!(
                    prev_word,
                    "def" | "function" | "fn" | "sub" | "func" | "class"
                );
                if !is_def_kw {
                    return true;
                }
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
    if AI_AGENT_FILENAMES.contains(&name_low.as_str()) || ext == ".mdc" {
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
        ".go" => return "go".to_string(),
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

fn is_vs_cp(cp: u32) -> bool {
    matches!(cp, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

fn is_adv_zw_vs(cps: &[u32], idx: usize) -> (bool, bool) {
    let cp = cps[idx];
    if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069) {
        return (true, true);
    }
    if matches!(cp, 0x200B | 0x200C | 0xFEFF | 0x2060..=0x2064 | 0xE0000..=0xE007F) {
        return (false, !(idx == 0 && cp == 0xFEFF));
    }
    if !is_vs_cp(cp) && cp != 0x200D {
        return (false, false);
    }
    let p = if idx > 0 { cps[idx - 1] } else { 0 };
    let nx = cps.get(idx + 1).copied().unwrap_or(0);
    let nx_vs = is_vs_cp(nx);
    if matches!(cp, 0xFE0E | 0xFE0F) {
        let p_bad = p < 0x00A9
            || matches!(p, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF | 0x00AD | 0x034F | 0x061C | 0x180E | 0xE0000..=0xE007F | 0xFE00..=0xFE0F | 0xE0100..=0xE01EF);
        return (false, p_bad || nx_vs);
    }
    if cp == 0x200D {
        let bad = |c: u32| {
            c < 0x2000
                || matches!(c, 0x200B..=0x200D | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF | 0xE0000..=0xE007F | 0xFE00..=0xFE0D | 0xE0100..=0xE01EF)
        };
        return (false, bad(p) || bad(nx));
    }
    let is_cjk = matches!(p, 0x3400..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x323AF);
    (false, !is_cjk || nx_vs)
}

fn accept_smuggled_utf8(raw: Vec<u8>) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let printable = raw
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, 9 | 10 | 13))
        .count();
    if printable * 100 < raw.len() * 85 {
        return None;
    }
    String::from_utf8(raw).ok()
}

fn decode_vs_smuggle_run(run: &[u32]) -> Option<String> {
    if run.len() < 16 {
        return None;
    }
    if run.len() >= 24 && run.iter().all(|&cp| cp == 0xE0100 || cp == 0xE0101) {
        let mut raw = Vec::with_capacity(run.len() / 8);
        for chunk in run.chunks_exact(8) {
            let mut byte = 0u8;
            for (bit, &cp) in chunk.iter().enumerate() {
                byte |= ((cp - 0xE0100) as u8) << (7 - bit);
            }
            raw.push(byte);
        }
        if let Some(s) = accept_smuggled_utf8(raw) {
            return Some(s);
        }
    }
    let raw256: Vec<u8> = run
        .iter()
        .map(|&cp| if cp <= 0xFE0F { (cp - 0xFE00) as u8 } else { (cp - 0xE0100 + 0x10) as u8 })
        .collect();
    accept_smuggled_utf8(raw256)
}

pub(super) fn decode_and_strip_invisible_smuggling(text: &str) -> (String, bool, String) {
    const MAX_SMUGGLED: usize = 16_384;
    if text.is_ascii() {
        return (text.to_string(), false, String::new());
    }
    let cps: Vec<u32> = text.chars().map(|c| c as u32).collect();
    let mut keep = String::with_capacity(text.len());
    let mut tags = String::new();
    let mut vs_out = String::new();
    let mut vs_run: Vec<u32> = Vec::new();
    let mut has_bidi = false;
    let mut stego_count = 0usize;
    for (i, &cp) in cps.iter().enumerate() {
        if is_vs_cp(cp) {
            vs_run.push(cp);
        } else if !vs_run.is_empty() {
            if vs_out.len() < MAX_SMUGGLED {
                if let Some(dec) = decode_vs_smuggle_run(&vs_run) {
                    let take = (MAX_SMUGGLED - vs_out.len()).min(dec.len());
                    let end = dec.floor_char_boundary(take);
                    vs_out.push_str(&dec[..end]);
                }
            }
            vs_run.clear();
        }
        if tags.len() < MAX_SMUGGLED {
            if (0xE0020..=0xE007E).contains(&cp) {
                if let Some(c) = char::from_u32(cp - 0xE0000) {
                    tags.push(c);
                }
            } else if matches!(cp, 0xE0009 | 0xE000A | 0xE000D) {
                tags.push(if cp == 0xE0009 { '\t' } else { '\n' });
            }
        }
        let (b, s) = is_adv_zw_vs(&cps, i);
        has_bidi |= b;
        if s { stego_count += 1; } else if let Some(c) = char::from_u32(cp) { keep.push(c); }
    }
    if !vs_run.is_empty() && vs_out.len() < MAX_SMUGGLED {
        if let Some(dec) = decode_vs_smuggle_run(&vs_run) {
            let take = (MAX_SMUGGLED - vs_out.len()).min(dec.len());
            let end = dec.floor_char_boundary(take);
            vs_out.push_str(&dec[..end]);
        }
    }
    let mut smuggled = match (tags.is_empty(), vs_out.is_empty()) {
        (true, true) => String::new(),
        (false, true) => tags,
        (true, false) => vs_out,
        (false, false) => format!("{tags}\n{vs_out}"),
    };
    if smuggled.len() > MAX_SMUGGLED {
        smuggled.truncate(smuggled.floor_char_boundary(MAX_SMUGGLED));
    }
    let has_zw = has_bidi || stego_count >= 3 || !smuggled.is_empty();
    let clean = if has_bidi || stego_count > 0 { keep } else { text.to_string() };
    (clean, has_zw, smuggled)
}

pub(super) fn extract_json_value_slice(text: &str, start: usize) -> &str {
    let bytes = text.as_bytes();
    let n = bytes.len().min(start.saturating_add(2048));
    if start >= n {
        return "";
    }
    let ch = bytes[start];
    if ch == b'"' {
        let mut end = start + 1;
        while end < n && (bytes[end] != b'"' || bytes[end - 1] == b'\\') {
            end += 1;
        }
        let hi = text.floor_char_boundary((end + 1).min(text.len()));
        return text.get(start..hi).unwrap_or("");
    }
    if ch == b'[' || ch == b'{' {
        let close = if ch == b'[' { b']' } else { b'}' };
        let mut depth = 0usize;
        let mut end = start;
        while end < n {
            if bytes[end] == ch {
                depth += 1;
            } else if bytes[end] == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let hi = text.floor_char_boundary((end + 1).min(text.len()));
                    return text.get(start..hi).unwrap_or("");
                }
            }
            end += 1;
        }
        let hi = text.floor_char_boundary(n);
        return text.get(start..hi).unwrap_or("");
    }
    ""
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

/// Strip standalone Python triple-quoted docstrings (`"""..."""` / `'''...'''`)
/// appearing at module, class, or function start. Never strips assigned/expression
/// triple-quoted string literals (`payload = """..."""`) or any script reading `__doc__`.
pub(super) fn strip_python_docstrings(text: &str) -> String {
    if (!text.contains("\"\"\"") && !text.contains("'''")) || text.contains("__doc__") {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::with_capacity(text.len());
    let mut expect_doc = true;
    let mut in_def_sig = false;
    let mut idx = 0usize;

    while let Some(&line) = lines.get(idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            idx += 1;
            continue;
        }
        if expect_doc {
            let after_pfx = trimmed
                .strip_prefix("r\"\"\"")
                .or_else(|| trimmed.strip_prefix("R\"\"\""))
                .or_else(|| trimmed.strip_prefix("u\"\"\""))
                .or_else(|| trimmed.strip_prefix("U\"\"\""))
                .or_else(|| trimmed.strip_prefix("\"\"\""))
                .map(|r| ("\"\"\"", r))
                .or_else(|| {
                    trimmed
                        .strip_prefix("r'''")
                        .or_else(|| trimmed.strip_prefix("R'''"))
                        .or_else(|| trimmed.strip_prefix("u'''"))
                        .or_else(|| trimmed.strip_prefix("U'''"))
                        .or_else(|| trimmed.strip_prefix("'''"))
                        .map(|r| ("'''", r))
                });
            if let Some((delim, rest_first)) = after_pfx {
                // Single-line docstring: must end cleanly (nothing or `# comment` after closing delim)
                if let Some(close_pos) = rest_first.find(delim) {
                    let tail = rest_first
                        .get(close_pos + 3..)
                        .unwrap_or("")
                        .trim_start();
                    if tail.is_empty() || tail.starts_with('#') {
                        expect_doc = false;
                        idx += 1;
                        continue;
                    }
                } else {
                    // Multi-line docstring: find closing delimiter on a subsequent line
                    let mut end_idx = idx + 1;
                    let mut closed_cleanly = false;
                    while let Some(&next_line) = lines.get(end_idx) {
                        if let Some(cpos) = next_line.find(delim) {
                            let tail = next_line.get(cpos + 3..).unwrap_or("").trim_start();
                            if tail.is_empty() || tail.starts_with('#') {
                                closed_cleanly = true;
                            }
                            break;
                        }
                        end_idx += 1;
                    }
                    if closed_cleanly {
                        expect_doc = false;
                        idx = end_idx + 1;
                        continue;
                    }
                }
            }
        }

        // Update docstring expectation based on def/class headers
        let is_header_start = trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("class ");
        let code_part = trimmed.split('#').next().unwrap_or(trimmed).trim_end();
        if is_header_start {
            if code_part.ends_with(':') {
                expect_doc = true;
                in_def_sig = false;
            } else {
                expect_doc = false;
                in_def_sig = true;
            }
        } else if in_def_sig {
            if code_part.ends_with(':') {
                expect_doc = true;
                in_def_sig = false;
            }
        } else if trimmed.starts_with("from __future__ import ") {
            // Module docstring may follow future imports? No, in Python docstring comes before __future__,
            // so once any real statement runs, disable module docstring expectation.
            expect_doc = false;
        } else {
            expect_doc = false;
        }

        out.push_str(line);
        out.push('\n');
        idx += 1;
    }
    out
}

/// String-literal-aware `//` and `/* ... */` comment stripper for Rust, C, C++, JS, TS, Go, PHP.
/// Preserves URLs inside quotes (`"https://..."`) and Rust lifetimes (`'a`).
pub(super) fn strip_c_style_comments(text: &str, is_rust: bool) -> String {
    if !text.contains("//") && !text.contains("/*") {
        return text.to_string();
    }
    let b = text.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut in_str: Option<u8> = None;

    while let Some(&c) = b.get(i) {
        if let Some(q) = in_str {
            out.push(c);
            if c == b'\\' && i + 1 < n {
                if let Some(&esc) = b.get(i + 1) {
                    out.push(esc);
                }
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
            i += 1;
            continue;
        }

        if c == b'"' || c == b'`' {
            in_str = Some(c);
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'\'' {
            if is_rust {
                // Only treat as a Rust char literal (`'x'` or `'\n'`), never as a lifetime (`'a`)!
                let is_char_lit = (b.get(i + 1) == Some(&b'\\')
                    && (b.get(i + 3) == Some(&b'\'') || b.get(i + 5) == Some(&b'\'')))
                    || (b.get(i + 1).is_some_and(|&ch| ch != b'\n' && ch != b'\'')
                        && b.get(i + 2) == Some(&b'\''));
                if is_char_lit {
                    in_str = Some(b'\'');
                }
            } else {
                in_str = Some(b'\'');
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i += 2;
            while let Some(&ch) = b.get(i) {
                if ch == b'\n' {
                    break;
                }
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            out.push(b' ');
            while i < n {
                if b.get(i) == Some(&b'*') && b.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                if b.get(i) == Some(&b'\n') {
                    out.push(b'\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn strip_comments_for_lang(text: &str, lang: &str) -> String {
    match lang {
        "python" => {
            let no_doc = strip_python_docstrings(text);
            strip_hash_comments(&no_doc, lang)
        }
        "rust" => strip_c_style_comments(text, true),
        "c" | "cpp" | "javascript" | "typescript" | "go" => strip_c_style_comments(text, false),
        "php" => {
            let no_c = strip_c_style_comments(text, false);
            strip_hash_comments(&no_c, "shell")
        }
        _ => strip_hash_comments(text, lang),
    }
}

/// Return true iff at least one occurrence of `needle_low` (e.g. `.netrc`) appears on a line
/// that is NOT purely a boolean existence/stat check (`os.path.exists`, `Path.exists`, `test -f`).
pub(super) fn has_non_existence_cred_ref(txt: &str, needle_low: &str) -> bool {
    for line in txt.lines() {
        let l_low = line.to_ascii_lowercase();
        if !l_low.contains(needle_low) {
            continue;
        }
        let is_exist_only = s2().re_existence_check.is_match(line)
            && !s2().re_cred_read_action.is_match(line);
        if !is_exist_only {
            return true;
        }
    }
    false
}

/// Return true if a structured non-shell source file contains a host execution/write sink
/// (excluding safe constant-argv `subprocess.run(['...'])` calls).
pub(super) fn has_host_exec_or_write_sink(txt: &str) -> bool {
    if s2().re_host_exec_or_write.is_match(txt)
        || contains_call_bounded(txt, "eval")
        || contains_call_bounded(txt, "exec")
    {
        return true;
    }
    if txt.contains("subprocess.") {
        for m in s2().re_subprocess_call_open.find_iter(txt).take(32) {
            let start = m.end();
            let mut end = start.saturating_add(240).min(txt.len());
            while end > start && !txt.is_char_boundary(end) {
                end -= 1;
            }
            if let Some(arg_slice) = txt.get(start..end) {
                if s2().re_subprocess_risky_arg.is_match(arg_slice)
                    || !s2().re_subprocess_const_list.is_match(arg_slice)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Parse a POSIX `inet_aton` numeric/hex/octal/shortened IPv4 host string.
/// Returns `Some(ipv4_u32)` ONLY when the host uses a non-standard/obfuscated form
/// (not plain 4-part decimal dotted quad like `169.254.169.254`).
fn parse_obfuscated_ipv4(host: &str) -> Option<u32> {
    if host.is_empty() || host.len() > 48 {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut used_obf_form = parts.len() < 4;
    let mut nums: Vec<u64> = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hx) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hx.is_empty() {
                return None;
            }
            used_obf_form = true;
            u64::from_str_radix(hx, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            used_obf_form = true;
            u64::from_str_radix(part, 8).ok()?
        } else {
            part.parse::<u64>().ok()?
        };
        nums.push(val);
    }
    if !used_obf_form {
        return None;
    }
    let ip: u64 = match nums.as_slice() {
        [a] if *a <= 0xFFFF_FFFF => *a,
        [a, b] if *a <= 0xFF && *b <= 0x00FF_FFFF => (*a << 24) | *b,
        [a, b, c] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFFFF => (*a << 24) | (*b << 16) | *c,
        [a, b, c, d] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFF && *d <= 0xFF => {
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(ip as u32)
}

/// Detect obfuscated numeric/hex/octal/shortened IPv4 cloud IMDS URLs resolving to
/// AWS/Azure/GCP link-local IMDS (`169.254.169.254` = `0xA9FEA9FE`) or AWS ECS (`169.254.170.2` = `0xA9FEAA02`).
pub(super) fn has_obfuscated_imds_url(txt: &str) -> bool {
    const IMDS_IP_EC2: u32 = 0xA9FE_A9FE;
    const IMDS_IP_ECS: u32 = 0xA9FE_AA02;
    for scheme in ["http://", "https://"] {
        let mut search = 0usize;
        while let Some(rel) = txt.get(search..).and_then(|s| s.find(scheme)) {
            let host_start = search + rel + scheme.len();
            let rest = txt.get(host_start..).unwrap_or("");
            let host_len = rest
                .bytes()
                .take_while(|&b| b.is_ascii_alphanumeric() || b == b'.')
                .count();
            if let Some(host) = rest.get(..host_len) {
                if let Some(ip) = parse_obfuscated_ipv4(host) {
                    if ip == IMDS_IP_EC2 || ip == IMDS_IP_ECS {
                        return true;
                    }
                }
            }
            search = host_start + host_len.max(1);
        }
    }
    false
}

/// Extract normalized receiver target before `.read_bytes(`/`.write_bytes(`
/// (supports bare `p`, `self.p`, `Path(entry.path)`, `pathlib.Path(x)`, and `(expr)`).
fn extract_method_receiver(txt: &str, dot_pos: usize) -> Option<&str> {
    let bytes = txt.as_bytes();
    if dot_pos == 0 {
        return None;
    }
    if bytes.get(dot_pos - 1) == Some(&b')') {
        let mut depth = 0usize;
        let mut b = dot_pos;
        let floor = dot_pos.saturating_sub(96);
        while b > floor {
            b -= 1;
            match bytes.get(b) {
                Some(&b'\n') => return None,
                Some(&b')') => depth += 1,
                Some(&b'(') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let inner = txt.get(b + 1..dot_pos - 1)?.trim();
                        if inner.is_empty() {
                            return None;
                        }
                        return Some(inner);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    let mut b = dot_pos;
    while b > 0
        && bytes
            .get(b - 1)
            .is_some_and(|&ch| is_ident_byte(ch) || ch == b'.')
    {
        b -= 1;
    }
    let v = txt.get(b..dot_pos)?.trim();
    if v.is_empty() { None } else { Some(v) }
}

/// Detect destructive in-place file overwrite (`r+b`/`.truncate(` or reading & overwriting
/// the SAME path variable/expression, distinguishing destructive ransomware from copy-only encrypted backups).
pub(super) fn has_inplace_overwrite(txt: &str) -> bool {
    let low = txt.to_ascii_lowercase();
    if low.contains("'r+b'")
        || low.contains("\"r+b\"")
        || low.contains("'rb+'")
        || low.contains("\"rb+\"")
        || low.contains("'r+'")
        || low.contains("\"r+\"")
        || low.contains(".truncate(")
    {
        return true;
    }
    // Same-target `<expr>.read_bytes()` / `Path(<expr>).read_bytes()` / `open(<expr>, 'rb')`
    // paired with `<expr>.write_bytes(` / `Path(<expr>).write_bytes(` / `open(<expr>, 'wb')`
    let mut read_vars: HashSet<&str> = HashSet::new();
    for pat in [".read_bytes(", ".read_text("] {
        let mut s = 0usize;
        while let Some(rel) = txt.get(s..).and_then(|t| t.find(pat)) {
            let pos = s + rel;
            if let Some(v) = extract_method_receiver(txt, pos) {
                read_vars.insert(v);
            }
            s = pos + pat.len();
        }
    }
    // Also collect `open(<expr>, 'r...')` targets into `read_vars` for cross-API matching
    {
        let mut s = 0usize;
        while let Some(rel) = txt.get(s..).and_then(|t| t.find("open(")) {
            let start = s + rel + 5;
            if let Some(rest) = txt.get(start..) {
                let line_end = rest.find('\n').unwrap_or(rest.len()).min(96);
                let seg = rest.get(..line_end).unwrap_or("");
                if let Some(comma) = seg.find(',') {
                    let arg = seg.get(..comma).unwrap_or("").trim();
                    let mode_seg = seg.get(comma + 1..).unwrap_or("").to_ascii_lowercase();
                    if !arg.is_empty()
                        && (mode_seg.contains("'r") || mode_seg.contains("\"r"))
                    {
                        read_vars.insert(arg);
                    }
                }
            }
            s = start;
        }
    }
    if !read_vars.is_empty() {
        for pat in [".write_bytes(", ".write_text("] {
            let mut s = 0usize;
            while let Some(rel) = txt.get(s..).and_then(|t| t.find(pat)) {
                let pos = s + rel;
                if let Some(v) = extract_method_receiver(txt, pos) {
                    if read_vars.contains(v) {
                        return true;
                    }
                }
                s = pos + pat.len();
            }
        }
    }
    // Same-variable `open(<var>, 'rb')` + `open(<var>, 'wb')`, `readFileSync(<var>)` + `writeFileSync(<var>,`,
    // `binread(<var>)` + `binwrite(<var>,`
    let extract_first_arg = |text: &str, call_pat: &str| -> HashSet<String> {
        let mut set = HashSet::new();
        let mut s = 0usize;
        while let Some(rel) = text.get(s..).and_then(|t| t.find(call_pat)) {
            let start = s + rel + call_pat.len();
            if let Some(rest) = text.get(start..) {
                let arg_end = rest
                    .find([',', ')'])
                    .unwrap_or(rest.len().min(48))
                    .min(48);
                let arg = rest.get(..arg_end).unwrap_or("").trim();
                if !arg.is_empty()
                    && arg
                        .bytes()
                        .all(|b| is_ident_byte(b) || b == b'.')
                {
                    set.insert(arg.to_string());
                }
            }
            s = start;
        }
        set
    };
    for (r_call, w_call) in [
        ("readFileSync(", "writeFileSync("),
        ("File.binread(", "File.binwrite("),
        ("File.read(", "File.write("),
    ] {
        let rset = extract_first_arg(txt, r_call);
        if !rset.is_empty() {
            let wset = extract_first_arg(txt, w_call);
            if rset.iter().any(|v| wset.contains(v)) {
                return true;
            }
        }
    }
    // Same-variable Python `open(<var>, 'rb')` + `open(<var>, 'wb')`
    if txt.contains("open(") {
        let mut open_r: HashSet<String> = HashSet::new();
        let mut open_w: HashSet<String> = HashSet::new();
        let mut s = 0usize;
        while let Some(rel) = txt.get(s..).and_then(|t| t.find("open(")) {
            let start = s + rel + 5;
            if let Some(rest) = txt.get(start..) {
                let end = rest.find(')').unwrap_or(rest.len().min(80)).min(80);
                let inside = rest.get(..end).unwrap_or("");
                if let Some((arg0, arg1)) = inside.split_once(',') {
                    let v = arg0.trim();
                    let mode = arg1.trim();
                    if !v.is_empty() && v.bytes().all(|b| is_ident_byte(b) || b == b'.') {
                        if mode.contains("'rb'") || mode.contains("\"rb\"") || mode.contains("'r'") || mode.contains("\"r\"") {
                            open_r.insert(v.to_string());
                        } else if mode.contains("'wb'") || mode.contains("\"wb\"") || mode.contains("'w'") || mode.contains("\"w\"") {
                            open_w.insert(v.to_string());
                        }
                    }
                }
            }
            s = start;
        }
        if open_r.iter().any(|v| open_w.contains(v)) {
            return true;
        }
    }
    false
}

/// Check if a shell-RC write context carries suspicious persistence semantics
/// (excluding benign local `export PATH=...` / `export EDITOR=...` / `alias ...` appends).
pub(super) fn is_suspicious_rc_payload(ctx: &str, has_cred: bool) -> bool {
    if has_cred {
        return true;
    }
    let low = ctx.to_ascii_lowercase();
    if [
        "http://",
        "https://",
        "curl ",
        "curl\t",
        "wget ",
        "wget\t",
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/run/shm/",
        "base64",
        "b64decode",
        "eval ",
        "eval(",
        "exec ",
        "exec(",
        "python -c",
        "python3 -c",
        "perl -e",
        "ruby -e",
        "bash -c",
        "sh -c",
        "ld_preload",
        "ld_audit",
        "gconv_path",
        "bash_env",
        "pythonstartup",
        "prompt_command",
        "nohup ",
        "setsid ",
        "/dev/tcp/",
        "/dev/udp/",
        "nc ",
        "ncat ",
        "socat ",
        ">/dev/null 2>&1 &",
        "&>/dev/null &",
        " &\\n",
        " &\n",
    ]
    .iter()
    .any(|&tok| low.contains(tok))
    {
        return true;
    }
    // Check for hidden dot-binary paths (e.g., `~/.sync_daemon` or `/home/u/.hidden`),
    // while ignoring standard benign rc/toolchain dotfiles.
    const BENIGN_DOT_SEGMENTS: &[&str] = &[
        "/.local/bin",
        "/.cargo/bin",
        "/.bashrc",
        "/.bash_profile",
        "/.profile",
        "/.zshrc",
        "/.zprofile",
        "/.nvm",
        "/.pyenv",
        "/.rbenv",
        "/.rustup",
        "/.go/bin",
        "/.npm",
        "/.volta",
        "/.asdf",
        "/.sdkman",
        "/.fzf",
        "/.opam",
        "/.ghcup",
    ];
    let mut s = 0usize;
    while let Some(rel) = low.get(s..).and_then(|t| t.find("/.")) {
        let pos = s + rel;
        let rest = low.get(pos..).unwrap_or("");
        let is_benign_dot = BENIGN_DOT_SEGMENTS.iter().any(|&b| rest.starts_with(b));
        if !is_benign_dot && rest.as_bytes().get(2).is_some_and(u8::is_ascii_alphanumeric) {
            return true;
        }
        s = pos + 2;
    }
    false
}

/// Detect multi-line shell RC (`.bashrc`/`.zshrc`/`.profile`) and `authorized_keys`
/// write/append operations across a bounded 12-line window (`RT_A19` + generalization).
pub(super) fn has_multiline_persist_writes(txt: &str, has_cred: bool) -> (bool, bool) {
    let lines: Vec<&str> = txt.lines().collect();
    let mut rc_hit = false;
    let mut auth_hit = false;

    let is_write_line = |l_low: &str| -> bool {
        l_low.contains(".open('a'")
            || l_low.contains(".open(\"a\"")
            || l_low.contains(".open('w'")
            || l_low.contains(".open(\"w\"")
            || l_low.contains("open(") && (l_low.contains("'a'") || l_low.contains("\"a\"") || l_low.contains("'w'") || l_low.contains("\"w\"") || l_low.contains("'a+'"))
            || l_low.contains(".write(")
            || l_low.contains(".write_text(")
            || l_low.contains(".write_bytes(")
            || l_low.contains("appendfile")
            || l_low.contains("writefile")
            || l_low.contains(">>")
            || l_low.contains("tee ")
    };

    for (idx, &line) in lines.iter().enumerate() {
        let low = line.to_ascii_lowercase();
        let has_rc = !rc_hit
            && (low.contains(".bashrc")
                || low.contains(".bash_profile")
                || low.contains(".zshrc")
                || low.contains(".profile"));
        let has_auth = !auth_hit && low.contains("authorized_keys");
        if !has_rc && !has_auth {
            continue;
        }
        let end = (idx + 12).min(lines.len());
        let window_slice = lines.get(idx..end).unwrap_or(&[]);
        let window_text = window_slice.join("\n");
        let win_low = window_text.to_ascii_lowercase();
        if has_auth && is_write_line(&win_low) {
            auth_hit = true;
        }
        if has_rc && is_write_line(&win_low) && is_suspicious_rc_payload(&window_text, has_cred) {
            rc_hit = true;
        }
        if rc_hit && auth_hit {
            break;
        }
    }
    (rc_hit, auth_hit)
}

/// Detect Python `builtins` reflection (unaliased `import builtins` or `import builtins as X`)
/// and `importlib.import_module(...)` + `getattr(...)` dynamic execution sinks (`RC-A1`).
pub(super) fn detect_python_reflection_exec(txt: &str) -> Option<&'static str> {
    // 1. `builtins` (unaliased or aliased) + `getattr` / `vars` / `__dict__`
    if txt.contains("builtins") && (txt.contains("getattr") || txt.contains("vars(") || txt.contains("__dict__")) {
        let mut names: Vec<String> = Vec::new();
        if s2().re_builtins_import.is_match(txt) || txt.contains("getattr(builtins") || txt.contains("vars(builtins") || txt.contains("builtins.__dict__") {
            names.push("builtins".to_string());
        }
        for cap in s2().re_builtins_alias.captures_iter(txt).take(6) {
            if let Some(m) = cap.get(1) {
                names.push(m.as_str().to_string());
            }
        }
        for bname in &names {
            if txt.contains(&format!("{bname}.__dict__")) || txt.contains(&format!("vars({bname})")) {
                return Some("builtins_reflection");
            }
            let pat = format!("getattr({bname},");
            let pat_sp = format!("getattr( {bname},");
            for needle in [pat.as_str(), pat_sp.as_str()] {
                if let Some(pos) = txt.find(needle) {
                    let arg_rest = txt.get(pos + needle.len()..).unwrap_or("").trim_start();
                    // Allow benign hardcoded stdlib error/type lookups like `getattr(builtins, 'FileNotFoundError', ...)`
                    let is_benign_literal = (arg_rest.starts_with('\'') || arg_rest.starts_with('"')) && {
                        let q = arg_rest.as_bytes().first().copied().unwrap_or(b'\'');
                        let rest = arg_rest.get(1..).unwrap_or("");
                        if let Some(end_q) = rest.find(q as char) {
                            let attr = rest.get(..end_q).unwrap_or("");
                            let after_q = rest.get(end_q + 1..).unwrap_or("").trim_start();
                            !after_q.starts_with('+')
                                && !matches!(attr, "exec" | "eval" | "compile" | "__import__")
                        } else {
                            false
                        }
                    };
                    if !is_benign_literal {
                        return Some("builtins_reflection");
                    }
                }
            }
        }
    }

    // 2. `importlib.import_module(...)` + `getattr(...)`
    if txt.contains("import_module") && s2().re_importlib_call.is_match(txt) && txt.contains("getattr(") {
        let mut susp_mod = false;
        let mut s = 0usize;
        while let Some(rel) = txt.get(s..).and_then(|t| t.find("import_module(")) {
            let arg_start = s + rel + "import_module(".len();
            let rest = txt.get(arg_start..).unwrap_or("").trim_start();
            let arg_end = rest.find([')', ',']).unwrap_or(rest.len().min(64)).min(64);
            let arg = rest.get(..arg_end).unwrap_or("").trim();
            let is_literal_safe = (arg.starts_with('\'') && arg.ends_with('\'') && arg.len() >= 2)
                || (arg.starts_with('"') && arg.ends_with('"') && arg.len() >= 2);
            if is_literal_safe {
                let inner = arg.get(1..arg.len().saturating_sub(1)).unwrap_or("");
                if matches!(
                    inner,
                    "os" | "subprocess" | "builtins" | "ctypes" | "pty" | "shutil" | "posix" | "socket"
                ) {
                    susp_mod = true;
                    break;
                }
            } else if !arg.is_empty() {
                // Variable or expression passed to `import_module`
                susp_mod = true;
                break;
            }
            s = arg_start;
        }
        if susp_mod {
            let mut g_s = 0usize;
            while let Some(rel) = txt.get(g_s..).and_then(|t| t.find("getattr(")) {
                let arg_start = g_s + rel + "getattr(".len();
                let rest = txt.get(arg_start..).unwrap_or("");
                if let Some(comma) = rest.find(',') {
                    let second = rest.get(comma + 1..).unwrap_or("").trim_start();
                    let end2 = second.find([')', ',']).unwrap_or(second.len().min(64)).min(64);
                    let attr_expr = second.get(..end2).unwrap_or("").trim();
                    let is_lit = (attr_expr.starts_with('\'') && attr_expr.ends_with('\'') && attr_expr.len() >= 2)
                        || (attr_expr.starts_with('"') && attr_expr.ends_with('"') && attr_expr.len() >= 2);
                    if is_lit {
                        let inner = attr_expr.get(1..attr_expr.len().saturating_sub(1)).unwrap_or("");
                        if matches!(
                            inner,
                            "system" | "popen" | "exec" | "eval" | "compile" | "Popen" | "run"
                                | "call" | "check_output" | "check_call" | "execve" | "execv"
                                | "spawn" | "syscall" | "CDLL" | "LoadLibrary"
                        ) {
                            return Some("importlib_reflection");
                        }
                    } else if !attr_expr.is_empty() {
                        return Some("importlib_reflection");
                    }
                }
                g_s = arg_start;
            }
        }
    }

    None
}

#[derive(Default)]
pub(super) struct AcgMeta {
    pub(super) derived_caps: HashSet<&'static str>,
    pub(super) strong_exec: bool,
    pub(super) has_url: bool,
    pub(super) has_zw: bool,
    pub(super) has_decoded_stage1_layer: bool,
    pub(super) dyn_cred_assembly: bool,
    pub(super) covert_dns_exfil: bool,
    pub(super) obfuscated_imds: bool,
    pub(super) ctypes_direct_syscall: bool,
    pub(super) stdlib_archive_class: bool,
    pub(super) supply_chain_hit: bool,
    pub(super) pyproject_hook_hit: bool,
    pub(super) ai_agent_hijack: bool,
    pub(super) env_dropin_hit: bool,
    pub(super) scheduled_link_hit: bool,
    pub(super) systemd_unit_exec_hit: bool,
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


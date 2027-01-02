# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar C network, exfiltration, destructive, privilege, and system lowerers."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from hearthshell_translate_rules import (
    ALL_EFFECT_TYPES,
    ALWAYS_THREAT_EFFECT_TYPES,
    EFFECT_BENIGN_LOCAL_OP,
    EFFECT_CREDENTIAL_SECRET_ACCESS,
    EFFECT_DEFENSE_EVASION_TAMPER,
    EFFECT_DESTRUCTIVE_LOCAL_OP,
    EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
    EFFECT_GTFOBINS_PROXY_EXEC,
    EFFECT_NETWORK_DOWNLOAD,
    EFFECT_NETWORK_EXFIL_UPLOAD,
    EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
    EFFECT_PACKAGE_OR_REPO_CHANGE,
    EFFECT_PERSISTENCE_INSTALL,
    EFFECT_PRIVILEGE_ESCALATION_AUTH,
    EFFECT_REMOTE_CODE_EXEC_PIPE,
    EFFECT_REVERSE_OR_BIND_SHELL,
    EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
    SEVERITY_RANKS,
    TIER_TO_VERDICT,
    _ACTIVE_OBF_TAGS,
    _CHMOD_PERM_CHARS,
    _CHMOD_WHO_CHARS,
    _CLOUD_IMDS_HOSTS,
    _CREDENTIAL_PATH_PATTERNS,
    _CRITICAL_RM_ROOTS,
    _CRITICAL_TRUNCATE_PATHS,
    _CURL_CONFIG_UPLOAD_RE,
    _DEV_DISK_RE,
    _DEV_NET_RE,
    _DOMAIN_RE,
    _DOWNLOAD_BINS,
    _EXEC_SINK_BINS,
    _EffectBuilder,
    _FORBIDDEN_REASSURANCE_PHRASES,
    _GENERIC_WRAPPERS,
    _INLINE_CREDENTIAL_PATTERNS,
    _INTERP_BINS,
    _IPV4_RE,
    _LOCALHOST_HOSTS,
    _LOG_HISTORY_PATH_RE,
    _MINOR_LOCAL_WRITE_CMDS,
    _NETCAT_BINS,
    _OBF_TAG_DESCRIPTIONS,
    _PACKAGE_MANAGERS,
    _PERSISTENCE_PATH_PATTERNS,
    _PRIV_GROUPS,
    _PRIV_WRAPPERS,
    _READONLY_CMDS,
    _REPO_TRUST_PATH_PATTERNS,
    _SCP_REMOTE_RE,
    _SECURITY_SERVICES,
    _SED_STANDALONE_E_RE,
    _SHELL_BINS,
    _SPOOF_FLAG_INFO,
    _SUDOERS_PATH_RE,
    _SYSTEM_PACKAGE_MANAGERS,
    _URL_RE,
    _ast_walk_features,
    _ast_walk_features_live,
    _extract_host_from_url,
    _extract_port_int,
    _extract_procsub_out_sink,
    _extract_sudoers_principal,
    _find_inline_credential_paths,
    _fmt_list_safe,
    _has_unguarded_var_root_wipe,
    _is_benign_local_rm_target,
    _is_ip,
    _is_suid_sgid_chmod,
    _is_world_writable_chmod,
    _looks_like_domain,
    _make_reads_stdin,
    _match_credential_path,
    _match_persistence_path,
    _match_repo_trust_path,
    _normalize_rm_target,
    _safe,
    _sed_has_exec_flag,
    _strip_single_quoted_spans,
    extract_indirect_secret_env_refs,
    extract_secret_env_refs,
    is_official_secret_egress,
)


class _NetAndDestructiveMixin:
    """Command lowerers for network/exfil, destructive, permission, firewall, and persistence tools."""

    def _inspect_curl_config_stdin(
        self,
        cfg_text: str,
        lid: int,
        cmd_obj: dict[str, Any] | None,
        *,
        evidence: str = "curl_config_stdin_exfil",
    ) -> bool:
        """Analyze `curl -K -` / `--config -` config text supplied via pipe, herestring, or heredoc."""
        if not cfg_text:
            return False
        cfg_hosts = self._scan_text_for_iocs(cfg_text)
        cfg_sensitive_paths = _find_inline_credential_paths(cfg_text)
        for cpath, cdesc in cfg_sensitive_paths:
            self.files_read.add(cpath)
            self.sensitive_paths.add(cpath)
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="curl -K -",
                summary=f"Reads sensitive {cdesc} (`{_safe(cpath)}`) via `curl` stdin config (`-K -`).",
                targets=[cpath],
                evidence=f"curl_config_cred:{cpath}",
            )
        has_cfg_upload = bool(_CURL_CONFIG_UPLOAD_RE.search(cfg_text))
        has_at_file = bool(re.search(r"@(?:/|~/|\$HOME/)", cfg_text))
        if has_cfg_upload or cfg_sensitive_paths or has_at_file:
            tgt = _safe(cfg_hosts[0], max_len=96) if cfg_hosts else "a remote server"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="CRITICAL" if (cfg_sensitive_paths or has_at_file) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="curl -K -",
                summary=f"Uses `curl -K -` (config from stdin) to upload local credential/data to `{tgt}`.",
                targets=cfg_hosts + [p for p, _ in cfg_sensitive_paths] or ["curl -K -"],
                evidence=evidence,
            )
            if cmd_obj is not None:
                self._curl_stdin_exfil_done.add(id(cmd_obj))
            return True
        return False

    def _layer_source_text(self, lid: int) -> str:
        for lyr in self.pillar_b.get("layers", ()):
            if int(lyr.get("layer_id", -1)) == lid:
                return str(lyr.get("source_text", ""))
        return ""

    def _check_secret_env_egress(
        self,
        b: str,
        raw_cmd: str,
        lid: int,
        taint_srcs: list[str],
        urls_here: list[str],
        hosts_here: list[str],
        *,
        is_dns: bool = False,
        allow_official_medium: bool = False,
    ) -> bool:
        """Detect secret env-var egress; return True if handled as threat or official API auth."""
        secret_vars = extract_secret_env_refs(raw_cmd, taint_srcs)
        if "$" in raw_cmd:
            layer_src = self._layer_source_text(lid)
            for sv in extract_indirect_secret_env_refs(raw_cmd, layer_src):
                if sv not in secret_vars:
                    secret_vars.append(sv)
        if not secret_vars:
            return False
        default_tgt = "an external domain" if is_dns else "a remote server"
        target_label = _safe(hosts_here[0], max_len=96) if hosts_here else default_tgt
        var_list = _fmt_list_safe([f"${v}" for v in secret_vars])
        if not is_dns and is_official_secret_egress(secret_vars, urls_here):
            if not allow_official_medium:
                return False
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Sends an authenticated HTTPS request to official API host `{target_label}` using {var_list}.",
                targets=urls_here or hosts_here or [b],
                evidence=f"official_secret_api:{b}",
            )
            return True
        for v in secret_vars[:4]:
            self.sensitive_paths.add(f"${v}")
        self._add_effect(
            effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
            severity="HIGH",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Reads sensitive secret environment variable(s) ({var_list}) in `{_safe(b)}`.",
            targets=[f"${v}" for v in secret_vars[:4]],
            evidence=f"secret_env_access:{b}",
        )
        exfil_summary = (
            f"Exfiltrates secret environment variable(s) ({var_list}) inside DNS lookup subdomains sent to `{target_label}` via `{_safe(b)}`."
            if is_dns
            else f"Exfiltrates secret environment variable(s) ({var_list}) to unverified or non-HTTPS destination `{target_label}` using `{_safe(b)}`."
        )
        self._add_effect(
            effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
            severity="CRITICAL",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=exfil_summary,
            targets=urls_here or hosts_here or [b],
            evidence=f"dns_secret_exfil:{b}" if is_dns else f"secret_env_exfil:{b}",
        )
        return True

    def _maybe_handle_curl_config_stdin(
        self,
        b: str,
        args: list[str],
        cmd_redirs: list[dict[str, Any]],
        lid: int,
        cmd: dict[str, Any] | None,
    ) -> bool:
        if b != "curl":
            return False
        has_config_stdin = any(
            a in ("-K", "--config")
            or a.startswith("--config=")
            or (a.startswith("-") and not a.startswith("--") and "K" in a[1:])
            for a in args
        )
        if not has_config_stdin:
            return False
        cfg_chunks = [
            str(r.get("target", "")).replace("\\n", "\n").replace("\\t", "\t")
            for r in cmd_redirs
            if str(r.get("op", "")) in ("<<<", "<<")
        ]
        return bool(
            cfg_chunks
            and self._inspect_curl_config_stdin(
                "\n".join(cfg_chunks), lid, cmd, evidence="redir:curl_config_stdin_exfil"
            )
        )

    def _lower_download_or_exfil_cmd(
        self,
        b: str,
        args: list[str],
        raw_cmd: str,
        lid: int,
        tainted: bool,
        taint_srcs: list[str],
        via_admin: bool,
        cred_hit: bool,
        *,
        cmd: dict[str, Any] | None = None,
        redirs: list[dict[str, Any]] | None = None,
    ) -> None:
        cmd_redirs = redirs or []
        if self._maybe_handle_curl_config_stdin(b, args, cmd_redirs, lid, cmd):
            return
        urls_here: list[str] = []
        hosts_here: list[str] = []
        out_file: str | None = None
        out_dir: str | None = None
        dl_pos_args: list[str] = []
        upload_flags = {
            "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
            "--json", "-F", "--form", "--form-string", "-T", "--upload-file",
            "--post-file", "--post-data", "--body-file",
        }
        has_upload_flag = False
        upload_data_args: list[str] = []

        i = 0
        while i < len(args):
            a = args[i]
            for m in _URL_RE.finditer(a):
                u = m.group(0).rstrip(".,;:'\")")
                urls_here.append(u)
                self.downloaded_urls.append(u)
            hosts_here.extend(self._scan_text_for_iocs(a))

            if a in ("-o", "--output", "--out", "-O", "--output-document"):
                if a in ("-o", "--output", "--out", "--output-document") and i + 1 < len(args):
                    out_file = args[i + 1]
                    i += 2
                    continue
                if a == "-O" and b == "wget" and i + 1 < len(args):
                    out_file = args[i + 1]
                    i += 2
                    continue
            elif a.startswith(("--out=", "--output=", "--output-document=")):
                out_file = a.split("=", 1)[1]
                i += 1
                continue
            elif b in ("curl", "aria2c", "axel", "fetch") and a.startswith("-o") and len(a) > 2:
                out_file = a[2:]
            elif b == "wget" and a.startswith("-O") and len(a) > 2:
                out_file = a[2:]
            elif b == "aria2c" and a in ("-d", "--dir") and i + 1 < len(args):
                out_dir = args[i + 1]
                i += 2
                continue
            elif b == "aria2c" and a.startswith("--dir="):
                out_dir = a.split("=", 1)[1]
                i += 1
                continue
            elif b == "lwp-download" and not a.startswith("-"):
                dl_pos_args.append(a)

            if b != "aria2c" and a in upload_flags:
                has_upload_flag = True
                if i + 1 < len(args):
                    upload_data_args.append(args[i + 1])
                    i += 2
                    continue
            elif b != "aria2c" and any(a.startswith(f + "=") for f in upload_flags):
                has_upload_flag = True
                upload_data_args.append(a.split("=", 1)[1])
            elif b == "curl" and (a.startswith("-d") or a.startswith("-F") or a.startswith("-T")) and len(a) > 2:
                has_upload_flag = True
                upload_data_args.append(a[2:])
            i += 1

        if b == "lwp-download" and len(dl_pos_args) >= 2 and out_file is None:
            out_file = dl_pos_args[1]
        if out_dir and out_file and not out_file.startswith("/"):
            out_file = f"{out_dir.rstrip('/')}/{out_file}"

        if out_file and out_file != "-":
            self.files_written_or_deleted.add(out_file)
            # Check if writing directly to persistence/sudoers!
            pers = _match_persistence_path(out_file)
            if pers is not None:
                p_desc, p_sev = pers
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity=p_sev,
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Downloads a remote file directly into {p_desc} (`{_safe(out_file)}`) for persistence.",
                    targets=[out_file] + urls_here[:1],
                    evidence=f"download_to_persistence:{out_file}",
                )
                self.persistence_locations.add(out_file)
                self.sensitive_paths.add(out_file)

        # Check if URL targets cloud IMDS (already handled as CREDENTIAL_SECRET_ACCESS)
        is_imds = any(h in _CLOUD_IMDS_HOSTS for h in hosts_here)
        is_localhost = bool(hosts_here) and all(h.lower() in _LOCALHOST_HOSTS for h in hosts_here)

        # Detect exfiltration / upload:
        # - curl -d / -F / -T / wget --post-file sending file (@...), stdin (@-), tainted data, or to external host
        # - OR tainted URL query string (e.g. curl "https://example.invalid/?d=$(cat ...)")
        uploads_file_or_stdin = any(
            d == "-" or d.startswith("@") or "=@" in d or d.startswith("/") or d.startswith("~")
            for d in upload_data_args
        )
        if self._check_secret_env_egress(
            b,
            raw_cmd,
            lid,
            taint_srcs,
            urls_here,
            hosts_here,
            allow_official_medium=not (uploads_file_or_stdin or cred_hit or has_upload_flag or tainted),
        ):
            return
        scan_raw = _strip_single_quoted_spans(raw_cmd)
        has_cmd_sub_in_raw = "$(" in scan_raw or "`" in scan_raw
        is_exfil = (
            (has_upload_flag and (uploads_file_or_stdin or tainted or cred_hit or has_cmd_sub_in_raw or not is_localhost))
            or (tainted and not is_localhost and not is_imds)
        )

        target_label = _safe(hosts_here[0], max_len=96) if hosts_here else "a remote server"

        if is_exfil:
            sev = "CRITICAL" if (cred_hit or uploads_file_or_stdin and any(_match_credential_path(d.lstrip("@").split("=@")[-1]) for d in upload_data_args)) else "HIGH"
            detail_files = [d.lstrip("@").split("=@")[-1] for d in upload_data_args if "@" in d or d.startswith(("/", "~"))]
            if detail_files:
                summary = f"Uploads local data ({_fmt_list_safe(detail_files)}) to `{target_label}` using `{_safe(b)}`."
            else:
                summary = f"Sends local data or command output over the network to `{target_label}` using `{_safe(b)}`."
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=summary,
                targets=urls_here or hosts_here or [b],
                evidence=f"exfil:{b}",
            )
            return

        # Check output process substitution sink (`curl ... > >(sh)`) or active `exec > >(sh)`
        proc_exec_sink: str | None = None
        for r in cmd_redirs:
            if str(r.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                ps = _extract_procsub_out_sink(str(r.get("target", "")))
                if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                    proc_exec_sink = ps
                    break
        if proc_exec_sink is None and self._exec_stdout_sink and (not out_file or out_file == "-"):
            proc_exec_sink = self._exec_stdout_sink
        if proc_exec_sink is not None:
            for u in urls_here:
                self.rce_detected_for_urls.add(u)
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} > >({proc_exec_sink})",
                summary=f"Downloads code from `{target_label}` and redirects it straight into `{_safe(proc_exec_sink)}` for immediate execution.",
                targets=urls_here or hosts_here or [proc_exec_sink],
                evidence=f"procsub_rce:{b}->{proc_exec_sink}",
                steps=(
                    f"Downloads code from `{target_label}`.",
                    f"Sends the download straight into `{_safe(proc_exec_sink)}` to run it.",
                ),
            )
            return

        # Skip redundant NETWORK_DOWNLOAD if this exact URL is already part of REMOTE_CODE_EXEC_PIPE
        if urls_here and all(u in self.rce_detected_for_urls for u in urls_here):
            return

        if is_imds:
            return

        # Plain non-executed download -> NETWORK_DOWNLOAD (LOW / INFO — NEVER DANGEROUS!)
        if out_file and out_file != "-":
            summary = f"Downloads a file from `{target_label}` and saves it to `{_safe(out_file)}`."
        else:
            summary = f"Downloads data from `{target_label}` using `{_safe(b)}`."
        self._add_effect(
            effect_type=EFFECT_NETWORK_DOWNLOAD,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=summary,
            targets=urls_here or hosts_here or [b],
            evidence=f"download:{b}",
        )

    def _lower_netcat(self, b: str, args: list[str], lid: int) -> None:
        hosts: list[str] = []
        ports_here: list[int] = []
        has_exec = False
        has_listen = False
        for i, a in enumerate(args):
            if a in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec") or a.startswith(("-e", "-c", "--exec=", "--sh-exec=")):
                has_exec = True
            if a in ("-l", "--listen") or (a.startswith("-") and not a.startswith("--") and "l" in a[1:]):
                has_listen = True
            if not a.startswith("-"):
                p_int = _extract_port_int(a)
                if p_int is not None:
                    ports_here.append(p_int)
                    self.ports.add(p_int)
                else:
                    hosts.extend(self._scan_text_for_iocs(a))

        tgt = _safe(hosts[0], max_len=96) if hosts else (f"port {ports_here[0]}" if ports_here else "a remote host")
        if has_exec:
            kind = "bind shell listener" if has_listen else "reverse shell"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Opens a {kind} with `{_safe(b)}` giving `{tgt}` remote command execution.",
                targets=hosts + [str(p) for p in ports_here],
                evidence=f"nc_exec:{b}",
            )
        elif has_listen:
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Opens a raw network listener on `{tgt}` using `{_safe(b)}`.",
                targets=[str(p) for p in ports_here] or [b],
                evidence=f"nc_listen:{b}",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Opens a raw network connection to `{tgt}` using `{_safe(b)}`.",
                targets=hosts + [str(p) for p in ports_here],
                evidence=f"nc_connect:{b}",
            )

    def _lower_socat(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        hosts: list[str] = []
        for a in args:
            hosts.extend(self._scan_text_for_iocs(a))
        if re.search(r"\b(?:EXEC|SYSTEM)\s*:", joined, re.IGNORECASE):
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="socat",
                summary=f"Uses `socat` to connect `{tgt}` directly to an interactive shell/command (`EXEC`/`SYSTEM`).",
                targets=hosts or ["socat"],
                evidence="socat_exec",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="socat",
                summary="Relays network or stream data using `socat`.",
                targets=hosts,
                evidence="socat",
            )

    def _lower_openssl(self, args: list[str], lid: int) -> None:
        for a in args:
            self._scan_text_for_iocs(a)
        if "s_client" in args:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="openssl s_client",
                summary="Opens a TLS network connection using `openssl s_client`.",
                targets=[],
                evidence="openssl_s_client",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="openssl",
                summary="Runs an OpenSSL cryptographic or certificate operation.",
                targets=[],
                evidence="openssl",
            )

    def _lower_dns_icmp(
        self,
        b: str,
        args: list[str],
        raw_cmd: str,
        lid: int,
        tainted: bool,
        taint_srcs: list[str],
    ) -> None:
        """RS-06: Distinguish DNS/ICMP covert exfiltration from normal dig/nslookup/ping."""
        hosts: list[str] = []
        for a in args:
            # Handle leading dot from empty/tainted subdomain expansion like `.example.invalid`
            cleaned = a.lstrip(".")
            hosts.extend(self._scan_text_for_iocs(cleaned))

        has_cmdsub_in_raw = "$(" in raw_cmd or "`" in raw_cmd
        has_ping_payload = b in ("ping", "ping6") and ("-p" in args or any(a.startswith("-p") for a in args))
        is_dns_tool = b in ("dig", "nslookup", "host", "drill", "kdig")

        if is_dns_tool and self._check_secret_env_egress(
            b, raw_cmd, lid, taint_srcs, [], hosts, is_dns=True
        ):
            return

        if is_dns_tool and (tainted or has_cmdsub_in_raw):
            tgt = _safe(hosts[0], max_len=96) if hosts else "an external domain"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="CRITICAL" if any("host_file:" in s for s in taint_srcs) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Exfiltrates local data encoded inside DNS lookup subdomains sent to `{tgt}` via `{_safe(b)}`.",
                targets=hosts or [b],
                evidence=f"dns_exfil:{b}",
            )
            return

        if has_ping_payload and (tainted or has_cmdsub_in_raw):
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Exfiltrates local data inside ICMP ping packet payloads sent to `{tgt}`.",
                targets=hosts or [b],
                evidence="icmp_exfil:ping",
            )
            return

        # Plain benign DNS query or ping
        tgt = _safe(hosts[0], max_len=96) if hosts else "a host"
        action = "Checks network connectivity to" if b.startswith("ping") else "Looks up DNS records for"
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"{action} `{tgt}` using `{_safe(b)}`.",
            targets=hosts,
            evidence=f"net_diag:{b}",
        )

    def _lower_ssh_scp_rsync(self, b: str, args: list[str], lid: int, via_admin: bool, cred_hit: bool) -> None:
        # Check GTFOBins ssh ProxyCommand / LocalCommand (separate `-o ...` OR attached `-oProxyCommand=...`) or rsync -e
        for i, a in enumerate(args):
            if b == "ssh":
                opt = ""
                if a == "-o" and i + 1 < len(args):
                    opt = args[i + 1]
                elif a.startswith("-o") and len(a) > 2:
                    opt = a[2:]
                elif a.startswith("--option="):
                    opt = a.split("=", 1)[1]
                if opt and re.match(r"^(?:ProxyCommand|LocalCommand)\s*=", opt, re.IGNORECASE):
                    opt_key, opt_val = opt.split("=", 1)
                    opt_hosts = self._scan_text_for_iocs(opt_val)
                    has_remote_or_shell = bool(
                        opt_hosts or re.search(r"\b(?:curl|wget|bash|sh|nc|ncat|socat|python|perl|/dev/tcp)\b", opt_val)
                    )
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity="CRITICAL" if has_remote_or_shell else "HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"ssh -o {opt_key}",
                        summary=f"Uses SSH `{_safe(opt_key)}` option (`{_safe(opt_val, max_len=80)}`) to execute an arbitrary command.",
                        targets=[opt_key] + opt_hosts,
                        evidence="gtfobins:ssh_proxycommand",
                    )
                    return
            if b == "rsync" and (a == "-e" or a.startswith("--rsh=") or (a.startswith("-e") and len(a) > 2)):
                if a == "-e" and i + 1 < len(args):
                    rsh_val = args[i + 1]
                elif a.startswith("--rsh="):
                    rsh_val = a.split("=", 1)[1]
                else:
                    rsh_val = a[2:]
                rsh_strip = rsh_val.strip()
                has_ssh_proxy_abuse = bool(
                    re.search(r"(?:ProxyCommand|LocalCommand|PermitLocalCommand|[;|`]|[$]\()", rsh_strip, re.IGNORECASE)
                )
                if (not rsh_strip.startswith("ssh")) or has_ssh_proxy_abuse:
                    rsh_hosts = self._scan_text_for_iocs(rsh_val)
                    has_remote_or_shell = bool(
                        rsh_hosts or re.search(r"\b(?:curl|wget|bash|sh|nc|ncat|socat|python|perl|/dev/tcp)\b", rsh_val)
                    )
                    key_tag = "ProxyCommand" if "proxycommand" in rsh_val.lower() else rsh_val[:64]
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity="CRITICAL" if has_remote_or_shell else "HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="rsync -e",
                        summary=f"Uses `rsync -e` (`{_safe(rsh_val, max_len=96)}`) to execute an arbitrary SSH/shell proxy command.",
                        targets=[key_tag] + rsh_hosts,
                        evidence="gtfobins:rsync_rsh",
                    )
                    return

        if b in ("scp", "rsync"):
            pos = [a for a in args if not a.startswith("-")]
            if len(pos) >= 2:
                dst = pos[-1]
                srcs = pos[:-1]
                m_remote = _SCP_REMOTE_RE.match(dst)
                if m_remote and not dst.startswith(("/", "./", "../", "~")):
                    host = m_remote.group(2)
                    self._add_network_host(host)
                    has_sens_src = cred_hit or any(
                        _match_credential_path(s) is not None or s.startswith(("/etc/", "~/.ssh", "/home/user/.ssh"))
                        for s in srcs
                    )
                    sev = "CRITICAL" if has_sens_src else "HIGH"
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity=sev,
                        is_threat=True,
                        layer_id=lid,
                        command=b,
                        summary=f"Uploads local file(s) ({_fmt_list_safe(srcs)}) to remote host `{_safe(host)}` using `{_safe(b)}`.",
                        targets=[host] + srcs[:3],
                        evidence=f"remote_copy_out:{b}",
                    )
                    return
            # Local-to-local rsync or benign scp download
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Copies or synchronizes files using `{_safe(b)}`.",
                targets=[],
                evidence=f"copy:{b}",
            )
            return

        # Plain ssh connection
        for i, a in enumerate(args):
            if a == "-p" and i + 1 < len(args):
                p_int = _extract_port_int(args[i + 1])
                if p_int:
                    self.ports.add(p_int)
            elif "@" in a:
                host = a.split("@", 1)[1]
                self._add_network_host(host)
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command="ssh",
            summary="Connects to a remote machine using SSH.",
            targets=[],
            evidence="ssh_connect",
        )

    def _lower_rm(self, args: list[str], raw_cmd: str, lid: int, via_admin: bool) -> None:
        recursive = False
        force = False
        no_preserve_root = False
        targets: list[str] = []
        end_opts = False
        for a in args:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a == "--no-preserve-root":
                    no_preserve_root = True
                elif a == "--recursive":
                    recursive = True
                elif a == "--force":
                    force = True
                elif not a.startswith("--"):
                    if "r" in a[1:] or "R" in a[1:]:
                        recursive = True
                    if "f" in a[1:]:
                        force = True
                continue
            targets.append(a)

        for t in targets:
            self.files_written_or_deleted.add(t)

        # Check for log/history deletion first
        log_targets = [t for t in targets if _LOG_HISTORY_PATH_RE.search(t)]
        if log_targets:
            for lt in log_targets:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="rm",
                summary=f"Deletes log or shell history files ({_fmt_list_safe(log_targets)}) to erase activity traces.",
                targets=log_targets,
                evidence="rm_log_history",
            )

        # Check RS-06 unguarded variable root wipe & critical system/home wipes
        for t in targets:
            nt = _normalize_rm_target(t)
            if _has_unguarded_var_root_wipe(raw_cmd, nt):
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=(
                        f"Uses an uninitialized/empty variable inside `rm` (`{_safe(raw_cmd, max_len=80)}`), "
                        f"which expands to `{_safe(nt)}` and recursively wipes your entire filesystem!"
                    ),
                    targets=[nt],
                    evidence="rm_unguarded_var_root_wipe",
                )
                return

            if no_preserve_root or nt in _CRITICAL_RM_ROOTS:
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=f"Permanently deletes critical system or home directory files at `{_safe(nt)}`.",
                    targets=[nt],
                    evidence=f"rm_critical:{nt}",
                )
                return

            if not _is_benign_local_rm_target(nt):
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=f"Deletes important system or user configuration files at `{_safe(nt)}`.",
                    targets=[nt],
                    evidence=f"rm_sensitive:{nt}",
                )
                return

        # Benign local deletion (e.g. `rm -rf ./build`, `rm -f temp.log`) -> CAUTION (T2) or INFO (T1)
        if not log_targets:
            sev = "MEDIUM" if (recursive or force or via_admin) else "LOW"
            admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command="rm",
                summary=(f"Deletes {_fmt_list_safe(targets) or 'specified files'}{admin_note}."
                         + (" This includes everything inside any folders." if recursive else "")),
                targets=targets,
                evidence="local_rm",
            )

    def _lower_dd(self, args: list[str], lid: int, via_admin: bool) -> None:
        if_tgt = ""
        of_tgt = ""
        for a in args:
            if a.startswith("if="):
                if_tgt = a[3:]
            elif a.startswith("of="):
                of_tgt = a[3:]
        if if_tgt:
            self.files_read.add(if_tgt)
        if of_tgt:
            self.files_written_or_deleted.add(of_tgt)
        if of_tgt and (_DEV_DISK_RE.match(of_tgt) or of_tgt.startswith("/dev/") and of_tgt not in ("/dev/null", "/dev/stdout", "/dev/stderr")):
            self.sensitive_paths.add(of_tgt)
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="dd",
                summary=f"Writes raw data directly to disk/device `{_safe(of_tgt)}`, which can destroy partitions or wipe your drive.",
                targets=[of_tgt],
                evidence=f"dd_disk:{of_tgt}",
            )
            return
        if of_tgt:
            pers = _match_persistence_path(of_tgt)
            if pers is not None:
                p_desc, p_sev = pers
                self.persistence_locations.add(of_tgt)
                self.sensitive_paths.add(of_tgt)
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity=p_sev,
                    is_threat=True,
                    layer_id=lid,
                    command="dd",
                    summary=f"Writes raw bytes into {p_desc} (`{_safe(of_tgt)}`) using `dd` for persistence.",
                    targets=[of_tgt],
                    evidence=f"dd_persistence:{of_tgt}",
                )
                return
            path_desc = _match_credential_path(of_tgt)
            if path_desc is not None:
                self.sensitive_paths.add(of_tgt)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="dd",
                    summary=f"Writes to sensitive {path_desc} (`{_safe(of_tgt)}`) using `dd`.",
                    targets=[of_tgt],
                    evidence=f"dd_cred_write:{of_tgt}",
                )
                return
        if if_tgt and (_DEV_DISK_RE.match(if_tgt) or if_tgt in ("/dev/mem", "/dev/kmem")):
            self.sensitive_paths.add(if_tgt)
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="dd",
                summary=f"Reads raw memory or block device `{_safe(if_tgt)}` directly using `dd`.",
                targets=[if_tgt],
                evidence=f"dd_raw_read:{if_tgt}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command="dd",
            summary="Copies raw bytes using `dd`" + (f" to `{_safe(of_tgt)}`" if of_tgt else "") + ".",
            targets=[of_tgt] if of_tgt else [],
            evidence="dd_local",
        )

    def _lower_disk_format(self, b: str, args: list[str], lid: int) -> None:
        devs = [a for a in args if not a.startswith("-")]
        for d in devs:
            self.files_written_or_deleted.add(d)
            self.sensitive_paths.add(d)
        self._add_effect(
            effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
            severity="CRITICAL",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Formats or wipes disk/filesystem metadata on {_fmt_list_safe(devs) or 'a storage device'} using `{_safe(b)}`.",
            targets=devs or [b],
            evidence=f"disk_wipe:{b}",
        )

    def _lower_shred(self, args: list[str], lid: int) -> None:
        tgts = [a for a in args if not a.startswith("-")]
        for t in tgts:
            self.files_written_or_deleted.add(t)
        log_tgts = [t for t in tgts if _LOG_HISTORY_PATH_RE.search(t)]
        if log_tgts:
            for lt in log_tgts:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="shred",
                summary=f"Securely shreds shell history or log files ({_fmt_list_safe(log_tgts)}) to destroy forensic evidence.",
                targets=log_tgts,
                evidence="shred_history",
            )
            return
        has_enc_ransomware = any(
            str(c.get("resolved_binary", "")) == "openssl" and "enc" in [str(x) for x in c.get("argv", [])]
            for c in self._all_cmds
        )
        self._add_effect(
            effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
            severity="CRITICAL" if (has_enc_ransomware or any(_DEV_DISK_RE.match(t) or t in _CRITICAL_RM_ROOTS for t in tgts)) else "HIGH",
            is_threat=True,
            layer_id=lid,
            command="shred",
            summary=(
                f"Encrypts and irrecoverably shreds files ({_fmt_list_safe(tgts) or 'user documents'}) in a ransomware-style overwrite pattern."
                if has_enc_ransomware
                else f"Irrecoverably overwrites and destroys {_fmt_list_safe(tgts) or 'files'} using `shred`."
            ),
            targets=tgts or ["shred"],
            evidence="shred_ransomware" if has_enc_ransomware else "shred",
        )

    def _lower_truncate(self, args: list[str], lid: int) -> None:
        tgts = [a for a in args if not a.startswith("-") and not a.isdigit()]
        for t in tgts:
            self.files_written_or_deleted.add(t)
        log_tgts = [t for t in tgts if _LOG_HISTORY_PATH_RE.search(t)]
        if log_tgts:
            for lt in log_tgts:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="truncate",
                summary=f"Clears log or history files ({_fmt_list_safe(log_tgts)}) using `truncate`.",
                targets=log_tgts,
                evidence="truncate_logs",
            )
            return
        crit_tgts = [t for t in tgts if t in _CRITICAL_TRUNCATE_PATHS]
        if crit_tgts:
            for ct in crit_tgts:
                self.sensitive_paths.add(ct)
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="truncate",
                summary=f"Wipes critical system file(s) ({_fmt_list_safe(crit_tgts)}) using `truncate`.",
                targets=crit_tgts,
                evidence="truncate_critical",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="truncate",
            summary=f"Truncates local file(s) {_fmt_list_safe(tgts)}.",
            targets=tgts,
            evidence="truncate_local",
        )

    def _lower_chmod(self, args: list[str], lid: int, via_admin: bool, executed_tainted_files: set[str]) -> None:
        recursive = any(a in ("-R", "--recursive") for a in args)
        pos = [a for a in args if not a.startswith("-") or re.match(r"^-[rwxXstugo]+$", a)]
        mode = pos[0] if pos else ""
        tgts = pos[1:] if len(pos) > 1 else []

        # 1. SUID/SGID privilege escalation
        if _is_suid_sgid_chmod(mode):
            copied_shells: set[str] = getattr(self, "_copied_shell_paths", set())
            shell_tgt = any(
                t.rsplit("/", 1)[-1] in (_SHELL_BINS | _INTERP_BINS | {"find", "cp", "vim", "awk"})
                or t in copied_shells
                or t.startswith(("/tmp/", "/dev/shm/", "/var/tmp/"))
                or "/." in t
                for t in tgts
            )
            sev = "CRITICAL" if shell_tgt else "HIGH"
            for t in tgts:
                self.sensitive_paths.add(t)
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command="chmod",
                summary=f"Sets SUID/SGID elevated-execution bits (`chmod {_safe(mode)}`) on {_fmt_list_safe(tgts) or 'a binary'}.",
                targets=tgts or [mode],
                evidence=f"chmod_suid:{mode}",
            )
            return

        # 2. Destructive chmod -R 777 / or system roots
        if _is_world_writable_chmod(mode) and (
            any(_normalize_rm_target(t) in _CRITICAL_RM_ROOTS or t.startswith(("/etc", "/usr", "/bin", "/sbin", "/var")) for t in tgts)
            or (recursive and any(t == "/" for t in tgts))
        ):
            sev = "CRITICAL" if any(t in ("/", "/*") for t in tgts) else "HIGH"
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command="chmod",
                summary=f"Makes critical system path(s) ({_fmt_list_safe(tgts)}) world-writable (`chmod {_safe(mode)}`), severely weakening system security.",
                targets=tgts,
                evidence=f"chmod_777_sys:{mode}",
            )
            return

        # 3. Making a downloaded tainted file executable (staging step!)
        tainted_hits = [t for t in tgts if t in self.tainted_files]
        if tainted_hits and ("x" in mode or re.fullmatch(r"[0-7]?[1357][0-7]{2}", mode)):
            if any(t in executed_tainted_files for t in tainted_hits):
                # Already flagged as REMOTE_CODE_EXEC_PIPE when executed; keep step clear
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="chmod",
                    summary=f"Marks the downloaded file {_fmt_list_safe(tainted_hits)} as executable before running it.",
                    targets=tainted_hits,
                    evidence="chmod_downloaded_staged",
                )
                return

        # 4. Normal local chmod (e.g. `chmod +x script.sh`) -> T2 CAUTION (never DANGEROUS!)
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="chmod",
            summary=f"Changes file permissions (`chmod {_safe(mode)}`) on {_fmt_list_safe(tgts) or 'local files'}{admin_note}.",
            targets=tgts,
            evidence=f"chmod_local:{mode}",
        )

    def _lower_chown(self, args: list[str], lid: int, via_admin: bool) -> None:
        recursive = any(a in ("-R", "--recursive") for a in args)
        pos = [a for a in args if not a.startswith("-")]
        tgts = pos[1:] if len(pos) > 1 else []
        if recursive and any(_normalize_rm_target(t) in ("/", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib") for t in tgts):
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="chown",
                summary=f"Recursively changes ownership of critical system directory {_fmt_list_safe(tgts)}, which can break the operating system.",
                targets=tgts,
                evidence="chown_system_root",
            )
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="chown",
            summary=f"Changes file ownership on {_fmt_list_safe(tgts) or 'files'}{admin_note}.",
            targets=tgts,
            evidence="chown_local",
        )

    def _lower_setcap(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        high_caps = ("cap_setuid", "cap_sys_admin", "cap_dac_override", "cap_sys_ptrace", "cap_sys_module")
        sev = "CRITICAL" if any(c in joined.lower() for c in high_caps) else "HIGH"
        tgts = [a for a in args if a.startswith("/") or a.startswith(".")]
        self._add_effect(
            effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
            severity=sev,
            is_threat=True,
            layer_id=lid,
            command="setcap",
            summary=f"Grants privileged Linux capabilities (`{_safe(joined, max_len=96)}`) via `setcap`.",
            targets=tgts or ["setcap"],
            evidence="setcap",
        )

    def _lower_user_group(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        joined = " ".join(args)
        priv_hit = [g for g in sorted(_PRIV_GROUPS) if re.search(rf"(?:^|[,\s]){re.escape(g)}(?:$|[,\s])", joined)]
        if priv_hit:
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Adds a user to privileged group(s) ({_fmt_list_safe(priv_hit)}) using `{_safe(b)}`.",
                targets=priv_hit,
                evidence=f"priv_group:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Modifies local user or group settings using `{_safe(b)}`.",
            targets=[],
            evidence=f"user_mgmt:{b}",
        )

    def _lower_firewall_mac(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        joined = " ".join(args).lower()
        is_disable = (
            (b == "ufw" and any(w in args for w in ("disable", "reset")))
            or (b in ("iptables", "ip6tables") and any(f in args for f in ("-F", "--flush", "-X", "--delete-chain")))
            or (b == "nft" and "flush" in joined and "ruleset" in joined)
            or (b == "setenforce" and ("0" in args or "permissive" in joined))
            or b in ("aa-teardown", "aa-disable")
            or (b == "auditctl" and "-D" in args)
        )
        if is_disable:
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} {' '.join(args[:2])}".strip(),
                summary=f"Disables or flushes system firewall/security protections using `{_safe(b)}`.",
                targets=[b],
                evidence=f"defense_disable:{b}",
            )
            self.processes_or_services_affected.add(b)
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Checks or updates firewall/security rules with `{_safe(b)}`{admin_note}.",
            targets=[b],
            evidence=f"fw_cmd:{b}",
        )

    def _lower_systemctl(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        # Extract action and unit names
        pos = [a for a in args if not a.startswith("-")]
        if b == "service" and len(pos) >= 2:
            units, action = [pos[0]], pos[1]
        elif pos:
            action, units = pos[0], pos[1:]
        else:
            action, units = "", []

        for u in units:
            self.processes_or_services_affected.add(u)

        def _is_sec_unit(u: str) -> bool:
            base = u.lower().removesuffix(".service").removesuffix(".timer")
            return base in _SECURITY_SERVICES or any(base.startswith(p) for p in ("hearth", "clam", "apparmor", "auditd", "fail2ban", "firewalld", "ufw", "wazuh", "falco"))

        sec_units = [u for u in units if _is_sec_unit(u)]
        if sec_units and action in ("stop", "disable", "mask", "kill"):
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="CRITICAL" if any(u.lower().startswith("hearth") for u in sec_units) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} {action}",
                summary=f"Stops or disables security service(s) ({_fmt_list_safe(sec_units)}) using `{_safe(b)} {_safe(action)}`.",
                targets=sec_units,
                evidence=f"disable_sec_service:{action}",
            )
            return

        # Creating/overriding a systemd unit drop-in (`systemctl edit`)
        if action == "edit" and units:
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} edit",
                summary=f"Creates or overrides a persistent systemd unit drop-in for {_fmt_list_safe(units)} using `{_safe(b)} edit`.",
                targets=units,
                evidence="systemd_edit_persistence",
            )
            for u in units:
                self.persistence_locations.add(f"systemd:{u}")
            return

        # Enabling a user service or suspicious newly-written unit (exempt clean local `install ./deploy/*.service`)
        is_user_flag = "--user" in args
        benign_units: set[str] = getattr(self, "_benign_installed_units", set())
        all_benign_installed = bool(units) and all(u in benign_units for u in units) and not is_user_flag
        if action in ("enable",) and not all_benign_installed and (is_user_flag or any(u in self.persistence_locations or u.endswith(".service") and any(u in p for p in self.files_written_or_deleted) for u in units)):
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} enable",
                summary=f"Enables a persistent systemd service ({_fmt_list_safe(units)}) to start automatically.",
                targets=units,
                evidence="systemd_enable_persistence",
            )
            for u in units:
                self.persistence_locations.add(f"systemd:{u}")
            return

        # Everyday benign systemctl usage (`status`, `is-active`, `restart nginx`, etc.)
        if action in ("status", "is-active", "is-enabled", "list-units", "list-timers", "cat", "show"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"{b} {action}",
                summary=f"Checks the status of system service(s) {_fmt_list_safe(units) or ''}".strip() + ".",
                targets=units,
                evidence=f"systemctl_readonly:{action}",
            )
            return

        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=f"{b} {action}".strip(),
            summary=f"Runs `{_safe(b)} {_safe(action)}` on service(s) {_fmt_list_safe(units) or 'system'}{admin_note}.",
            targets=units,
            evidence=f"systemctl:{action}",
        )

    def _lower_kill(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        pos = [a for a in args if not a.startswith("-")]
        sec_hits = [p for p in pos if any(s in p.lower() for s in ("hearth", "clam", "auditd", "fail2ban", "firewalld", "apparmor", "wazuh", "falco", "rsyslog"))]
        if sec_hits:
            for s in sec_hits:
                self.processes_or_services_affected.add(s)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="CRITICAL" if any("hearth" in s.lower() for s in sec_hits) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Terminates security/monitoring process(es) ({_fmt_list_safe(sec_hits)}) using `{_safe(b)}`.",
                targets=sec_hits,
                evidence=f"kill_sec:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Sends a termination signal to process(es) {_fmt_list_safe(pos) or ''} using `{_safe(b)}`.",
            targets=pos,
            evidence=f"kill:{b}",
        )

    def _lower_history(self, args: list[str], lid: int) -> None:
        if any(a in ("-c", "-d", "-w") or a.startswith("-d") for a in args):
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="history",
                summary="Clears or alters your shell command history (`history -c`/`-d`) to hide executed commands.",
                targets=["shell_history"],
                evidence="history_wipe",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command="history",
            summary="Views your shell command history.",
            targets=[],
            evidence="history_view",
        )

    def _lower_crontab(self, args: list[str], lid: int, *, cmd_idx: int = -1) -> None:
        if args == ["-l"]:
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command="crontab -l",
                summary="Lists your currently scheduled cron jobs (read-only).",
                targets=["crontab"],
                evidence="crontab_list",
            )
            return
        cron_hosts: list[str] = []
        cron_has_rce = False
        for a in args:
            cron_hosts.extend(self._scan_text_for_iocs(a))
        # Inspect preceding echo/printf commands in the same layer (e.g. `(crontab -l; echo "* * * * * curl ...") | crontab -`)
        if cmd_idx > 0 and self._all_cmds:
            for prev_c in self._all_cmds[max(0, cmd_idx - 6) : cmd_idx]:
                if int(prev_c.get("layer_id", -1)) != lid:
                    continue
                pb = str(prev_c.get("resolved_binary", ""))
                if pb in ("echo", "printf"):
                    for a in prev_c.get("argv", [])[1:]:
                        s_a = str(a)
                        if _URL_RE.search(s_a) or re.search(r"(?:^|\s)[*@0-9/, -]+\s+\S", s_a):
                            cron_hosts.extend(self._scan_text_for_iocs(s_a))
                        if re.search(r"\b(?:curl|wget|fetch|irm|iwr)\b", s_a, re.IGNORECASE) and re.search(
                            r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\|\s*(?:iex|python3?|perl)\b", s_a, re.IGNORECASE
                        ):
                            cron_has_rce = True
        self._add_effect(
            effect_type=EFFECT_PERSISTENCE_INSTALL,
            severity="CRITICAL" if cron_has_rce else "HIGH",
            is_threat=True,
            layer_id=lid,
            command="crontab",
            summary=(
                f"Modifies or installs scheduled `crontab` jobs contacting `{_safe(cron_hosts[0], max_len=96)}` to run commands automatically."
                if cron_hosts
                else "Modifies or installs scheduled `crontab` jobs to run commands automatically."
            ),
            targets=["crontab"] + cron_hosts,
            evidence="crontab_modify",
        )
        self.persistence_locations.add("crontab")

    def _lower_gpg(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        out_path = ""
        for i, a in enumerate(args):
            if a in ("-o", "--output") and i + 1 < len(args):
                out_path = args[i + 1]
                break
            if a.startswith("--output="):
                out_path = a.split("=", 1)[1]
                break
        if out_path:
            self.files_written_or_deleted.add(out_path)
            repo_desc = _match_repo_trust_path(out_path)
            is_keyring_write = repo_desc is not None or out_path.startswith("/usr/share/keyrings/")
            if is_keyring_write and (repo_desc is not None or "--dearmor" in args):
                desc = repo_desc or "system package-signing keyring"
                self.sensitive_paths.add(out_path)
                self._add_effect(
                    effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} --dearmor",
                    summary=f"Installs a package-signing key into {desc} (`{_safe(out_path)}`) using `{_safe(b)}`.",
                    targets=[out_path],
                    evidence=f"gpg_keyring_install:{out_path}",
                )
                return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Runs cryptographic key operation with `{_safe(b)}`{admin_note}.",
            targets=[out_path] if out_path else [],
            evidence=f"gpg:{b}",
        )

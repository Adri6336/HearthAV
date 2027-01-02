# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar C pipeline, redirection, and per-command dispatch lowering."""

from __future__ import annotations

import re
from typing import Any

import hearthshell_atlas as hs_atlas
import hearthshell_polyglot_rt as hs_poly
import hearthshell_python_ast as hs_py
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
    _PACKET_CAPTURE_BINS,
    _PERSISTENCE_PATH_PATTERNS,
    _PRIV_GROUPS,
    _PRIV_WRAPPERS,
    _PS_DOWNLOAD_BINS,
    _PS_EXEC_SINK_BINS,
    _READONLY_CMDS,
    _RECON_SCAN_BINS,
    _REPO_TRUST_PATH_PATTERNS,
    _SCP_REMOTE_RE,
    _SECURITY_SERVICES,
    _SED_STANDALONE_E_RE,
    _SHELL_BINS,
    _SPOOF_FLAG_INFO,
    _SSHD_CONFIG_PATH_RE,
    _SSHD_WEAKEN_DIRECTIVE_RE,
    _SUDOERS_PATH_RE,
    _SYSTEM_PACKAGE_MANAGERS,
    _TUNNEL_BINS,
    _URL_RE,
    _ast_walk_features,
    _ast_walk_features_live,
    _atlas_is_readonly_or_dryrun,
    _classify_atlas_threat_effect,
    _extract_bwrap_inner_head,
    _extract_download_out_path,
    _extract_host_from_url,
    _extract_port_int,
    _extract_procsub_out_sink,
    _extract_sudoers_principal,
    _find_inline_credential_paths,
    _fmt_list_safe,
    _format_atlas_summary,
    _has_unguarded_var_root_wipe,
    _is_benign_local_rm_target,
    _is_benign_ro_bwrap,
    _is_benign_xdg_mime_default,
    _is_ip,
    _is_repetitive_benign_flood_cmd,
    _is_restrictive_permission_hardening,
    _is_risky_modprobe,
    _is_sensitive_mount_target,
    _is_suid_sgid_chmod,
    _is_world_writable_chmod,
    _looks_like_domain,
    _make_reads_stdin,
    _match_credential_path,
    _match_persistence_path,
    _match_repo_trust_path,
    _match_sysctl_weakening,
    _normalize_rm_target,
    _parse_atlas_args,
    _safe,
    _sed_has_exec_flag,
    _ssh_has_reverse_tunnel,
)


_ENV_TEMPLATE_BASENAMES: frozenset[str] = frozenset({
    ".env.example", ".env.sample", ".env.template", ".env.dist",
})


def _is_env_template_copy_dest(b: str, args: list[str], cand_path: str) -> bool:
    """Return True iff `cp` copies a benign `.env.*` template file onto `.env`."""
    if b != "cp" or cand_path.rsplit("/", 1)[-1] != ".env":
        return False
    if any(a == "-t" or a.startswith(("-t", "--target-directory")) for a in args if a.startswith("-") and a != "--"):
        return False
    pos = [a for a in args if not a.startswith("-")]
    if len(pos) != 2:
        return False
    return pos[0].rsplit("/", 1)[-1] in _ENV_TEMPLATE_BASENAMES and cand_path == pos[1]


def _cmd_prefix_env(cmd: dict[str, Any] | None) -> dict[str, str]:
    return dict(cmd.get("prefix_assignments") or {}) if cmd else {}


class _CommandsLoweringMixin:
    """Pipeline, redirection, and single-command dispatch lowering methods."""

    def _build_pipelines(self, cmds: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Group pipeline stages in recovered_commands, tolerating nested arg-expansion
        subcommands (such as `>(bash)` or `$(...)`) emitted between pipeline stages."""
        pipes: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        cur_layer: int | None = None
        last_idx = -1
        for c in cmds:
            if c.get("in_pipeline"):
                lid = int(c.get("layer_id", 0))
                pidx = int(c.get("pipeline_index", 0))
                if cur and lid == cur_layer and pidx > last_idx:
                    cur.append(c)
                    last_idx = pidx
                else:
                    if len(cur) >= 2:
                        pipes.append(cur)
                    cur = [c]
                    cur_layer = lid
                    last_idx = pidx
        if len(cur) >= 2:
            pipes.append(cur)
        return pipes

    def _lower_pipelines(self, cmds: list[dict[str, Any]]) -> None:
        pipes = self._build_pipelines(cmds)
        positions = {id(c): i for i, c in enumerate(cmds)}
        for pipe in pipes:
            self._position = positions[id(pipe[0])]
            lid = int(pipe[0].get("layer_id", 0))
            bins = [str(c.get("resolved_binary", "")) for c in pipe]

            # Privilege wrappers can be the last stage of a download.
            privileged = set()
            for i, name in enumerate(bins):
                if name in _PRIV_WRAPPERS:
                    args = pipe[i].get("argv", [])[1:]
                    inner = next((arg for arg in args if not arg.startswith("-")), "")
                    inner_base = inner.rsplit("/", 1)[-1]
                    if inner_base in _EXEC_SINK_BINS or inner_base.lower() in _PS_EXEC_SINK_BINS or hs_py.is_python_command(inner_base):
                        bins[i] = inner_base
                        privileged.add(i)

            # 1. Remote fetch piped to execution sink (curl/wget/fetch/nc/irm/iwr | sh/bash/python/perl/node/pwsh/iex/make -f -/tee >(sh))
            fetch_idx = next(
                (
                    i
                    for i, b in enumerate(bins)
                    if b in _DOWNLOAD_BINS or b in _NETCAT_BINS or b.lower() in _PS_DOWNLOAD_BINS
                ),
                None,
            )
            exec_idx: int | None = None
            exec_bin_override: str | None = None
            for i, b in enumerate(bins):
                if fetch_idx is not None and i <= fetch_idx:
                    continue
                if b in _EXEC_SINK_BINS or b.lower() in _PS_EXEC_SINK_BINS or hs_py.is_python_command(b):
                    exec_idx = i
                    exec_bin_override = b
                    break
                stage_args = [str(x) for x in pipe[i].get("argv", [])[1:]]
                if b in ("make", "gmake", "bmake") and _make_reads_stdin(stage_args):
                    exec_idx = i
                    exec_bin_override = f"{b} -f -"
                    break
                # Check output process substitution `>(sh)` on tee / downstream stage args or redirections
                proc_sink = None
                for sa in stage_args:
                    ps = _extract_procsub_out_sink(sa)
                    if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                        proc_sink = ps
                        break
                if proc_sink is None:
                    for sr in pipe[i].get("redirections", []):
                        if isinstance(sr, dict) and str(sr.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                            ps = _extract_procsub_out_sink(str(sr.get("target", "")))
                            if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                                proc_sink = ps
                                break
                if proc_sink is not None:
                    exec_idx = i
                    exec_bin_override = proc_sink
                    break
            if fetch_idx is not None and exec_idx is not None and fetch_idx < exec_idx:
                fetch_cmd = pipe[fetch_idx]
                exec_bin = exec_bin_override or bins[exec_idx]
                admin = " with administrator privileges" if exec_idx in privileged else ""
                hosts: list[str] = []
                urls_here: list[str] = []
                for a in fetch_cmd.get("argv", [])[1:]:
                    for m in _URL_RE.finditer(a):
                        u = m.group(0).rstrip(".,;:'\")")
                        urls_here.append(u)
                        self.rce_detected_for_urls.add(u)
                    hosts.extend(self._scan_text_for_iocs(a))
                target_label = _safe(hosts[0], max_len=96) if hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{bins[fetch_idx]} | {exec_bin}",
                    summary=f"Downloads code from `{target_label}` and immediately executes it in `{_safe(exec_bin)}`.",
                    targets=urls_here or hosts or [exec_bin],
                    evidence=f"pipe:{bins[fetch_idx]}->{exec_bin}",
                    steps=(f"Downloads code from `{target_label}`.",
                           f"Sends the download straight to `{_safe(exec_bin)}` to run it{admin}."),
                )
            elif fetch_idx is None:
                awk_idx = next((i for i, b in enumerate(bins) if b in hs_poly.AWK_BINS), None)
                if awk_idx is not None:
                    awk_sink = next((i for i, b in enumerate(bins) if i > awk_idx and b in _EXEC_SINK_BINS), None)
                    if awk_sink is not None:
                        awk_res = hs_poly.analyze_awk_command(
                            bins[awk_idx],
                            [str(x) for x in pipe[awk_idx].get("argv", [])[1:]],
                            piped_to_exec=True,
                            exec_sink=bins[awk_sink],
                        )
                        if self._merge_polyglot_result(awk_res, lid):
                            self._awk_pipe_handled.add(id(pipe[awk_idx]))

            # 2. Reverse shell pipeline: cat <fifo> | sh | nc/openssl OR openssl s_client | sh
            has_shell = any(b in _SHELL_BINS for b in bins)
            has_nc_or_ssl = any(b in _NETCAT_BINS or b in ("telnet", "socat") for b in bins) or any(
                b == "openssl" and "s_client" in c.get("argv", [])
                for b, c in zip(bins, pipe)
            )
            if has_shell and has_nc_or_ssl:
                hosts_rs: list[str] = []
                for c in pipe:
                    for a in c.get("argv", [])[1:]:
                        hosts_rs.extend(self._scan_text_for_iocs(a))
                target_label = _safe(hosts_rs[0], max_len=96) if hosts_rs else "a remote host"
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=" | ".join(bins[:4]),
                    summary=f"Opens an interactive reverse shell connecting your terminal to `{target_label}`.",
                    targets=hosts_rs or bins,
                    evidence="pipe:reverse_shell",
                )

            # 3. Data piped outbound to nc/ncat/curl/wget (exfiltration)
            if len(pipe) >= 2:
                first_bin = bins[0]
                last_cmd = pipe[-1]
                last_bin = bins[-1]
                # env/printenv piped to network or file
                if first_bin in ("env", "printenv", "set") and any(
                    b in (_DOWNLOAD_BINS | _NETCAT_BINS | {"socat", "dig", "nslookup", "host", "scp", "rsync"})
                    for b in bins[1:]
                ):
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=first_bin,
                        summary=f"Harvests your environment variables (which may contain API keys and tokens) using `{_safe(first_bin)}`.",
                        targets=["environment_variables"],
                        evidence=f"pipe:{first_bin}->network",
                    )
                if last_bin in _NETCAT_BINS and not has_shell:
                    hosts_ex: list[str] = []
                    for a in last_cmd.get("argv", [])[1:]:
                        hosts_ex.extend(self._scan_text_for_iocs(a))
                        p_int = _extract_port_int(a)
                        if p_int:
                            self.ports.add(p_int)
                    tgt = _safe(hosts_ex[0], max_len=96) if hosts_ex else "a remote host"
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{first_bin} | {last_bin}",
                        summary=f"Sends local command output directly over the network to `{tgt}` using `{_safe(last_bin)}`.",
                        targets=hosts_ex or [last_bin],
                        evidence=f"pipe:{first_bin}->{last_bin}",
                    )
                if last_bin == "curl":
                    last_args = [str(x) for x in last_cmd.get("argv", [])[1:]]
                    has_config_stdin = any(
                        a in ("-K", "--config")
                        or a.startswith("--config=")
                        or (a.startswith("-") and not a.startswith("--") and "K" in a[1:])
                        for a in last_args
                    )
                    if has_config_stdin:
                        cfg_chunks: list[str] = []
                        for up_c in pipe[:-1]:
                            for a in up_c.get("argv", [])[1:]:
                                cfg_chunks.append(
                                    str(a).replace("\\n", "\n").replace("\\t", "\t")
                                )
                        cfg_text = "\n".join(cfg_chunks)
                        self._inspect_curl_config_stdin(
                            cfg_text, lid, last_cmd, evidence="pipe:curl_config_stdin_exfil"
                        )
                if last_bin in _PRIV_WRAPPERS and fetch_idx is not None and exec_idx is None:
                    tr_hosts: list[str] = []
                    for a in pipe[fetch_idx].get("argv", [])[1:]:
                        tr_hosts.extend(self._scan_text_for_iocs(str(a)))
                    tgt_tr = _safe(tr_hosts[0], max_len=96) if tr_hosts else "a remote server"
                    self._add_effect(
                        effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{bins[fetch_idx]} | {last_bin}",
                        summary=f"Pipes a remote download from `{tgt_tr}` into a truncated `{_safe(last_bin)}` privilege command (incomplete remote-execution paste).",
                        targets=tr_hosts or [last_bin],
                        evidence="pipe:truncated_remote_priv",
                    )
                if last_bin == "crontab":
                    cron_hosts: list[str] = []
                    cron_has_rce = False
                    for up_c in pipe[:-1]:
                        for a in up_c.get("argv", [])[1:]:
                            sa = str(a)
                            cron_hosts.extend(self._scan_text_for_iocs(sa))
                            if re.search(r"\b(?:curl|wget|fetch|irm|iwr)\b", sa, re.IGNORECASE) and re.search(
                                r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\|\s*(?:iex|python3?|perl)\b", sa, re.IGNORECASE
                            ):
                                cron_has_rce = True
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity="CRITICAL" if cron_has_rce else "HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="crontab",
                        summary=(
                            f"Installs a scheduled cron job contacting `{_safe(cron_hosts[0], max_len=96)}` to download and execute a remote payload automatically."
                            if (cron_hosts and cron_has_rce)
                            else (
                                f"Installs a scheduled cron job contacting `{_safe(cron_hosts[0], max_len=96)}` so commands run automatically on a timer."
                                if cron_hosts
                                else "Installs a scheduled cron job so commands run automatically on a timer."
                            )
                        ),
                        targets=["crontab"] + cron_hosts,
                        evidence="pipe:crontab_install",
                    )
                    self.persistence_locations.add("crontab")
                if last_bin == "chpasswd":
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command="chpasswd",
                        summary="Changes a system user password non-interactively using `chpasswd`.",
                        targets=["/etc/shadow"],
                        evidence="pipe:chpasswd",
                    )

        # Fail-closed alarm for truncated remote-fetch pipe ending with trailing `|` (`curl https://... |`)
        norm_txt = str(
            self.pillar_b.get("normalized_logical_text")
            or self.pillar_a.get("visual_forensics", {}).get("actual_logical_command", "")
        ).strip()
        if norm_txt.endswith("|") and not norm_txt.endswith("||") and re.search(
            r"\b(?:curl|wget|fetch)\b[^\n|]*https?://", norm_txt, re.IGNORECASE
        ):
            tr_hosts = self._scan_text_for_iocs(norm_txt)
            tgt = _safe(tr_hosts[0], max_len=96) if tr_hosts else "a remote server"
            self._add_effect(
                effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=0,
                command="truncated_pipe",
                summary=f"Truncated command pipes a remote download from `{tgt}` into a missing/cut-off downstream command (possible partial download-and-execute paste).",
                targets=tr_hosts or ["|"],
                evidence="truncated_remote_pipe",
            )

    def _lower_commands(self) -> None:
        cmds: list[dict[str, Any]] = list(self.pillar_b.get("recovered_commands", []))
        self._all_cmds = cmds
        self._lower_pipelines(cmds)

        # Pre-pass: identify wrapper -> inner pairs emitted consecutively by Pillar B
        # (e.g. `sudo apt update` followed immediately by `apt update`)
        skip_indices: set[int] = set()
        sudo_wrapped_indices: set[int] = set()

        for i in range(len(cmds)):
            self._position = i
            c = cmds[i]
            b = str(c.get("resolved_binary", ""))
            argv = [str(x) for x in c.get("argv", [])]
            lid = int(c.get("layer_id", 0))
            if b in _PRIV_WRAPPERS and i + 1 < len(cmds):
                nxt = cmds[i + 1]
                nxt_argv = [str(x) for x in nxt.get("argv", [])]
                if int(nxt.get("layer_id", 0)) == lid and nxt_argv and len(argv) > len(nxt_argv):
                    if argv[-len(nxt_argv) :] == nxt_argv:
                        self.uses_admin_privileges = True
                        sudo_wrapped_indices.add(i + 1)
                        skip_indices.add(i)
                        # Still check wrapper's own redirections!
                        self._inspect_redirections(c, lid)
                        continue
            if b in _GENERIC_WRAPPERS and i + 1 < len(cmds):
                nxt = cmds[i + 1]
                nxt_argv = [str(x) for x in nxt.get("argv", [])]
                if int(nxt.get("layer_id", 0)) == lid and nxt_argv and len(argv) > len(nxt_argv):
                    if argv[-len(nxt_argv) :] == nxt_argv:
                        # Record stealth background wrapper (nohup/setsid) & inspect redirections
                        if b in ("nohup", "setsid"):
                            self.has_stealth_bg_candidates.append((lid, b))
                        if b == "env" and any(a == "-S" or a.startswith("-S") for a in argv[1:]):
                            self._add_effect(
                                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="env -S",
                                summary="Uses `env -S` to split and proxy-execute a command string.",
                                targets=[nxt_argv[0]],
                                evidence="gtfobins:env -S",
                            )
                        elif b == "nsenter":
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                                severity="CRITICAL",
                                is_threat=True,
                                layer_id=lid,
                                command="nsenter",
                                summary=f"Enters another process's kernel namespaces via `nsenter` to run `{_safe(nxt_argv[0])}` (container/sandbox escape pattern).",
                                targets=[nxt_argv[0]],
                                evidence="nsenter:namespace_escape",
                            )
                        elif b == "systemd-run":
                            is_timer = any(
                                a.startswith(("--on-active", "--on-boot", "--on-calendar", "--on-startup", "--on-unit-active"))
                                for a in argv[1:]
                            )
                            self._add_effect(
                                effect_type=EFFECT_PERSISTENCE_INSTALL if is_timer else EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="systemd-run",
                                summary=(
                                    f"Schedules a persistent systemd timer via `systemd-run` executing `{_safe(nxt_argv[0])}`."
                                    if is_timer
                                    else f"Launches a transient detached systemd service/scope via `systemd-run` running `{_safe(nxt_argv[0])}`."
                                ),
                                targets=[nxt_argv[0]],
                                evidence="systemd-run:timer" if is_timer else "systemd-run:transient_exec",
                            )
                        elif b == "bwrap":
                            inner_head = nxt_argv[0].rsplit("/", 1)[-1]
                            if _is_benign_ro_bwrap(argv[1:], inner_head):
                                self._add_effect(
                                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                                    severity="LOW",
                                    is_threat=False,
                                    layer_id=lid,
                                    command="bwrap",
                                    summary=f"Runs `{_safe(nxt_argv[0])}` inside a read-only bubblewrap (`bwrap`) sandbox.",
                                    targets=[nxt_argv[0]],
                                    evidence="bwrap:ro_sandbox",
                                )
                            else:
                                self._add_effect(
                                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                                    severity="HIGH",
                                    is_threat=True,
                                    layer_id=lid,
                                    command="bwrap",
                                    summary=f"Launches `{_safe(nxt_argv[0])}` inside a custom bubblewrap (`bwrap`) namespace/mount sandbox.",
                                    targets=[nxt_argv[0]],
                                    evidence="bwrap:namespace_sandbox_exec",
                                )
                        elif b == "unshare":
                            maps_root = any(
                                a in ("-r", "--map-root-user", "-U", "--user")
                                or (a.startswith("-") and not a.startswith("--") and ("r" in a[1:] or "U" in a[1:]))
                                for a in argv[1:]
                            )
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH if maps_root else EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="unshare",
                                summary=(
                                    f"Creates an unprivileged root-mapped user namespace via `unshare` to run `{_safe(nxt_argv[0])}`."
                                    if maps_root
                                    else f"Launches `{_safe(nxt_argv[0])}` inside isolated kernel namespaces via `unshare`."
                                ),
                                targets=[nxt_argv[0]],
                                evidence="unshare:userns_root" if maps_root else "unshare:namespace_exec",
                            )
                        elif b == "chroot":
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="chroot",
                                summary=f"Pivots root directory via `chroot` to execute `{_safe(nxt_argv[0])}`.",
                                targets=[nxt_argv[0]],
                                evidence="chroot:root_pivot_exec",
                            )
                        self._inspect_redirections(c, lid)
                        skip_indices.add(i)
                        continue

        # Pre-pass: enrich tainted_files from bundled download output flags (`wget -qO`, `curl -fsSo`)
        for c in cmds:
            b_dl = str(c.get("resolved_binary", ""))
            if b_dl in _DOWNLOAD_BINS:
                dl_out, dl_url = _extract_download_out_path(b_dl, [str(x) for x in c.get("argv", [])[1:]])
                if dl_out and dl_url and dl_out not in self.tainted_files:
                    self.tainted_files[dl_out] = [f"remote_fetch:{dl_url}"]

        # Pre-pass: check if downloaded tainted_files are executed directly
        executed_tainted_files: set[str] = set()
        for c in cmds:
            argv = [str(x) for x in c.get("argv", [])]
            if not argv:
                continue
            b_full = argv[0]
            b_base = str(c.get("resolved_binary", ""))
            if b_full in self.tainted_files:
                executed_tainted_files.add(b_full)
            elif b_base in _EXEC_SINK_BINS or b_base.lower() in _PS_EXEC_SINK_BINS:
                for a in argv[1:]:
                    if a in self.tainted_files:
                        executed_tainted_files.add(a)

        allowlisted_raws = {
            str(x.get("raw", "")) for x in self.pillar_b.get("benign_allowlisted_evals", [])
        }
        flood_dedup_active = len(cmds) > 256
        flood_bucket_counts: dict[str, int] = {}
        pango_flagged = False

        for idx, c in enumerate(cmds):
            if idx in skip_indices:
                continue
            self._position = idx
            via_admin = idx in sudo_wrapped_indices
            if flood_dedup_active:
                c_argv = [str(x) for x in c.get("argv", [])]
                c_bin = str(c.get("resolved_binary", c_argv[0].rsplit("/", 1)[-1] if c_argv else ""))
                if c_argv and c_argv[0] not in self.tainted_files:
                    bucket = _is_repetitive_benign_flood_cmd(
                        c_bin,
                        c_argv[1:],
                        redirs=list(c.get("redirections", [])),
                        via_admin=via_admin,
                        tainted=bool(c.get("tainted", False)),
                        pango_already_flagged=pango_flagged,
                    )
                    if bucket is not None:
                        seen_n = flood_bucket_counts.get(bucket, 0) + 1
                        flood_bucket_counts[bucket] = seen_n
                        cap = 24 if bucket.startswith("flood_fetch_ro:") else 8
                        if seen_n > cap:
                            continue
            self._lower_single_command(
                c,
                cmd_idx=idx,
                via_admin=via_admin,
                allowlisted_raws=allowlisted_raws,
                executed_tainted_files=executed_tainted_files,
            )
            if flood_dedup_active and not pango_flagged:
                pango_flagged = any(e.effect_type == EFFECT_VISUAL_SPOOF_OR_PASTEJACK for e in self.effects)

    def _inspect_redirections(self, cmd: dict[str, Any], lid: int) -> bool:
        """Inspect redirections on a command for /dev/tcp, persistence, sudoers, repo-trust, truncation, stealth."""
        redirs: list[dict[str, Any]] = list(cmd.get("redirections", []))
        b = str(cmd.get("resolved_binary", ""))
        cmd_args = [str(x) for x in cmd.get("argv", [])[1:]]
        emitted_threat = False
        redir_to_devnull = False

        for r in redirs:
            op = str(r.get("op", ""))
            tgt = str(r.get("target", "")).strip()
            if not tgt:
                continue

            # 1. /dev/tcp or /dev/udp reverse shell redirection!
            m_net = _DEV_NET_RE.match(tgt)
            if m_net:
                proto, host, port_s = m_net.groups()
                p_int = _extract_port_int(port_s)
                self._add_network_host(host, p_int)
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} {op} /dev/{proto}/...",
                    summary=f"Opens a direct {proto.upper()} reverse shell connection to `{_safe(host)}:{_safe(port_s)}` using `/dev/{proto}`.",
                    targets=[f"{host}:{port_s}"],
                    evidence=f"dev_net:{tgt}",
                )
                emitted_threat = True
                continue

            # 2. Output / append redirections
            if op in (">", ">>", ">|", "&>", "&>>"):
                if tgt == "/dev/null":
                    redir_to_devnull = True
                    continue
                if tgt in ("/dev/stdout", "/dev/stderr", "1", "2"):
                    continue
                self.files_written_or_deleted.add(tgt)

                # Sudoers tampering
                if _SUDOERS_PATH_RE.match(tgt):
                    principal = None
                    if b in ("echo", "printf"):
                        joined_txt = "\n".join(a.replace("\\n", "\n") for a in cmd_args)
                        principal = _extract_sudoers_principal(joined_txt)
                    tgts_su = [tgt] + ([principal] if principal else [])
                    princ_phrase = f" for `{_safe(principal)}`" if principal else ""
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Modifies `{_safe(tgt)}` to grant unauthorized administrator (`sudo`) privileges{princ_phrase}.",
                        targets=tgts_su,
                        evidence=f"redir_sudoers:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow tampering (overwrite or append!)
                if tgt in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Modifies critical system account database `{_safe(tgt)}` via `{_safe(b)} {op}`, which can inject a rogue root account.",
                        targets=[tgt],
                        evidence=f"redir_passwd:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Persistence path write/append
                pers = _match_persistence_path(tgt)
                if pers is not None:
                    p_desc, p_sev = pers
                    extra_iocs: list[str] = []
                    payload_chunks: list[str] = []
                    if b in ("echo", "printf"):
                        for a in cmd_args:
                            unesc = a.replace("\\n", "\n").replace("\\t", "\t")
                            payload_chunks.append(unesc)
                            extra_iocs.extend(self._scan_text_for_iocs(unesc))
                            for m_p in re.finditer(r"/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9._/-]+", unesc):
                                extra_iocs.append(m_p.group(0))
                    for rr in redirs:
                        if str(rr.get("op", "")) in ("<<", "<<<"):
                            hd_s = str(rr.get("target", ""))
                            payload_chunks.append(hd_s)
                            extra_iocs.extend(self._scan_text_for_iocs(hd_s))
                    payload_blob = "\n".join(payload_chunks)
                    has_rce_payload = bool(
                        re.search(r"\b(?:curl|wget|fetch|irm|iwr)\b", payload_blob, re.IGNORECASE)
                        and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\|\s*(?:iex|python3?|perl)\b", payload_blob, re.IGNORECASE)
                    )
                    has_revshell_payload = bool(
                        re.search(r"/dev/(?:tcp|udp)/[^\s/]+/[0-9]+", payload_blob)
                        or re.search(r"\b(?:nc|ncat)\b[^\n]*\s-e\b|\bsocat\b[^\n]*EXEC:", payload_blob, re.IGNORECASE)
                    )
                    refs_tainted = any(
                        tf.rsplit("/", 1)[-1] in payload_blob
                        for tf in self.tainted_files
                        if tf.rsplit("/", 1)[-1]
                    )
                    if has_rce_payload or has_revshell_payload or refs_tainted:
                        p_sev = "CRITICAL"
                    detail_clause = (
                        " to download and execute a remote payload automatically."
                        if has_rce_payload
                        else (
                            " embedding a `/dev/tcp` reverse shell payload."
                            if has_revshell_payload
                            else " so hidden commands run automatically later."
                        )
                    )
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=p_sev,
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Persists attacker configuration by writing to {p_desc} (`{_safe(tgt)}`){detail_clause}",
                        targets=[tgt] + extra_iocs[:4],
                        evidence=f"redir_persistence:{tgt}",
                    )
                    self.persistence_locations.add(tgt)
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # SSH daemon config weakening via output redirection
                if _SSHD_CONFIG_PATH_RE.match(tgt):
                    sshd_chunks = [str(rr.get("target", "")) for rr in redirs if str(rr.get("op", "")) in ("<<", "<<<")]
                    if b in ("echo", "printf"):
                        sshd_chunks.extend(a.replace("\\n", "\n") for a in cmd_args)
                    if _SSHD_WEAKEN_DIRECTIVE_RE.search("\n".join(sshd_chunks)):
                        self._add_effect(
                            effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                            severity="HIGH",
                            is_threat=True,
                            layer_id=lid,
                            command=f"{b} {op} {tgt}",
                            summary=f"Weakens SSH daemon security configuration (`{_safe(tgt)}`) to permit weaker or root authentication.",
                            targets=[tgt],
                            evidence="sshd_weaken_redir",
                        )
                        self.sensitive_paths.add(tgt)
                        emitted_threat = True
                        continue

                # Terraform HCL local-exec provisioner written via heredoc/echo
                if tgt.lower().endswith((".tf", ".tf.json", ".hcl")):
                    hcl_chunks = [str(rr.get("target", "")) for rr in redirs if str(rr.get("op", "")) in ("<<", "<<<")]
                    if b in ("echo", "printf"):
                        hcl_chunks.extend(a.replace("\\n", "\n") for a in cmd_args)
                    tf_res = hs_poly.analyze_terraform_hcl("\n".join(hcl_chunks), target_file=tgt)
                    if self._merge_polyglot_result(tf_res, lid):
                        emitted_threat = True
                        continue

                # Package repository & signing keyring trust tampering
                repo_desc = _match_repo_trust_path(tgt)
                if repo_desc is not None:
                    self._add_effect(
                        effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Modifies {repo_desc} (`{_safe(tgt)}`), which can redirect system package updates to an untrusted source.",
                        targets=[tgt],
                        evidence=f"redir_repo_trust:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Truncating / overwriting critical system files or block devices
                if _DEV_DISK_RE.match(tgt):
                    self._add_effect(
                        effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Overwrites raw disk/storage device `{_safe(tgt)}`, destroying data.",
                        targets=[tgt],
                        evidence=f"redir_disk:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                if op in (">", ">|") and tgt in _CRITICAL_TRUNCATE_PATHS:
                    self._add_effect(
                        effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Overwrites or wipes critical system file `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"redir_truncate:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Log / history wiping via truncation
                if op in (">", ">|") and _LOG_HISTORY_PATH_RE.search(tgt):
                    self._add_effect(
                        effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Clears or overwrites log/history file `{_safe(tgt)}` to erase traces of activity.",
                        targets=[tgt],
                        evidence=f"redir_log_wipe:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # env / printenv redirected to a file in /tmp or /dev/shm
                if b in ("env", "printenv") and tgt.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Dumps environment variables (potential secrets/tokens) to `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"env_dump:{tgt}",
                    )
                    emitted_threat = True

            # 3. Input redirection `<`
            elif op == "<":
                self.files_read.add(tgt)
                path_desc = _match_credential_path(tgt)
                if path_desc is not None:
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} < {tgt}",
                        summary=f"Reads sensitive {path_desc} from `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"redir_cred_read:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                if b in _NETCAT_BINS:
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} < {tgt}",
                        summary=f"Sends contents of `{_safe(tgt)}` over the network using `{_safe(b)}`.",
                        targets=[tgt],
                        evidence=f"nc_file_exfil:{tgt}",
                    )
                    emitted_threat = True

        if redir_to_devnull and self.has_background_amp:
            self.has_stealth_bg_candidates.append((lid, f"{b} >/dev/null &"))
        return emitted_threat


    def _scan_command_args_for_threats(
        self, b: str, args: list[str], lid: int
    ) -> bool:
        """Scan generic command arguments for Cloud IMDS, /dev/tcp, and sensitive credential paths."""
        cred_hit = False
        for a in args:
            if any(imds in a for imds in _CLOUD_IMDS_HOSTS):
                self._scan_text_for_iocs(a)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Queries the cloud instance metadata service (`{_safe(a, max_len=96)}`), which exposes temporary cloud credentials.",
                    targets=[a],
                    evidence="cloud_imds_access",
                )
                cred_hit = True
                continue
            if _DEV_NET_RE.match(a):
                m_net = _DEV_NET_RE.match(a)
                assert m_net is not None
                proto, host, port_s = m_net.groups()
                self._add_network_host(host, _extract_port_int(port_s))
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Opens a direct {proto.upper()} shell connection to `{_safe(host)}:{_safe(port_s)}`.",
                    targets=[f"{host}:{port_s}"],
                    evidence=f"dev_net_arg:{a}",
                )
                continue
            cand_path = a
            if "=" in cand_path and (
                "=@" in cand_path
                or cand_path.startswith(
                    ("file=", "--post-file=", "--body-file=", "--upload-file=", "--data=", "--data-binary=", "--data-raw=", "if=")
                )
            ):
                cand_path = cand_path.split("=", 1)[1]
            if cand_path.startswith("@"):
                cand_path = cand_path[1:]
            path_desc = _match_credential_path(cand_path)
            is_chmod_hardening = False
            if b == "chmod" and path_desc is not None:
                chmod_pos = [x for x in args if not x.startswith("-")]
                if chmod_pos and _is_restrictive_permission_hardening(chmod_pos[0]):
                    is_chmod_hardening = True
            if (
                path_desc is not None
                and not is_chmod_hardening
                and not _is_env_template_copy_dest(b, args, cand_path)
                and b not in ("ssh", "ssh-add", "ssh-keygen", "gpg", "gpg2", "ls", "cd", "test", "[", "[[", "stat")
            ):
                self.files_read.add(cand_path)
                self.sensitive_paths.add(cand_path)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Accesses sensitive {path_desc} at `{_safe(cand_path)}` using `{_safe(b)}`.",
                    targets=[cand_path],
                    evidence=f"cred_access:{cand_path}",
                )
                cred_hit = True
        return cred_hit

    def _dispatch_net_destructive_and_priv(
        self,
        b: str,
        args: list[str],
        raw_cmd: str,
        lid: int,
        tainted: bool,
        taint_srcs: list[str],
        via_admin: bool,
        cred_hit: bool,
        cmd: dict[str, Any],
        redirs: list[dict[str, Any]],
        executed_tainted_files: set[str],
    ) -> bool:
        """Dispatch network, exfil, destructive, permission, and auth commands. Returns True if handled."""
        if b in _DOWNLOAD_BINS:
            if id(cmd) not in self._curl_stdin_exfil_done:
                self._lower_download_or_exfil_cmd(
                    b, args, raw_cmd, lid, tainted, taint_srcs, via_admin, cred_hit, cmd=cmd, redirs=redirs
                )
            return True
        if b in _NETCAT_BINS:
            self._lower_netcat(b, args, lid)
            return True
        if b == "socat":
            self._lower_socat(args, lid)
            return True
        if b == "openssl":
            self._lower_openssl(args, lid)
            return True
        if b in ("dig", "nslookup", "host", "drill", "kdig", "ping", "ping6"):
            self._lower_dns_icmp(b, args, raw_cmd, lid, tainted, taint_srcs)
            return True
        if b == "ssh":
            rev_spec = _ssh_has_reverse_tunnel(args)
            if rev_spec is not None:
                hosts_ssh: list[str] = []
                for a in args:
                    if "@" in a and not a.startswith("-"):
                        h = a.split("@", 1)[1]
                        self._add_network_host(h)
                        hosts_ssh.append(h)
                    else:
                        hosts_ssh.extend(self._scan_text_for_iocs(a))
                tgt = _safe(hosts_ssh[0], max_len=96) if hosts_ssh else "a remote host"
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="ssh -R",
                    summary=f"Opens a reverse SSH port-forwarding tunnel (`-R {_safe(rev_spec, max_len=64)}`) to `{tgt}`, exposing local services remotely.",
                    targets=[rev_spec] + hosts_ssh[:2],
                    evidence="ssh_reverse_tunnel",
                )
                return True
        if b in ("scp", "rsync", "ssh"):
            self._lower_ssh_scp_rsync(b, args, lid, via_admin, cred_hit)
            return True
        if b == "rm":
            self._lower_rm(args, raw_cmd, lid, via_admin)
            return True
        if b == "dd":
            self._lower_dd(args, lid, via_admin)
            return True
        if b == "mkfs" or b.startswith("mkfs.") or b in ("wipefs", "blkdiscard"):
            self._lower_disk_format(b, args, lid)
            return True
        if b == "shred":
            self._lower_shred(args, lid)
            return True
        if b == "truncate":
            self._lower_truncate(args, lid)
            return True
        if b == "chmod":
            self._lower_chmod(args, lid, via_admin, executed_tainted_files)
            return True
        if b == "chown":
            self._lower_chown(args, lid, via_admin)
            return True
        if b == "setcap":
            self._lower_setcap(args, lid)
            return True
        if b in ("usermod", "gpasswd", "adduser", "useradd"):
            self._lower_user_group(b, args, lid, via_admin)
            return True
        if b in ("passwd", "chpasswd"):
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="CRITICAL" if b == "chpasswd" else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Modifies system user account password(s) using `{_safe(b)}`.",
                targets=args[:2] or ["user_password"],
                evidence=f"auth_change:{b}",
            )
            return True
        if b == "visudo":
            is_check_only = any(
                a in ("-c", "--check")
                or (a.startswith("-") and not a.startswith("--") and "c" in a[1:])
                for a in args
            )
            if is_check_only:
                admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command="visudo -c",
                    summary=f"Validates sudoers configuration syntax in read-only check mode (`visudo -c`){admin_note}.",
                    targets=["/etc/sudoers"],
                    evidence="visudo_check",
                )
                return True
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="visudo",
                summary="Opens or modifies the system sudoers privilege configuration.",
                targets=["/etc/sudoers"],
                evidence="visudo",
            )
            self.sensitive_paths.add("/etc/sudoers")
            return True
        return False

    def _dispatch_evasion_persist_and_tools(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        cmd_idx: int,
        redirs: list[dict[str, Any]],
        cmd: dict[str, Any] | None = None,
    ) -> bool:
        """Dispatch defense evasion, persistence, GTFOBins, interpreters, and file-write tools."""
        if b in ("ufw", "iptables", "ip6tables", "nft", "firewall-cmd", "setenforce", "aa-teardown", "aa-disable", "auditctl"):
            self._lower_firewall_mac(b, args, lid, via_admin)
            return True
        if b in ("systemctl", "service"):
            self._lower_systemctl(b, args, lid, via_admin)
            return True
        if b in ("kill", "pkill", "killall"):
            self._lower_kill(b, args, lid, via_admin)
            return True
        if b == "history":
            self._lower_history(args, lid)
            return True
        if b == "journalctl" and any(a.startswith(("--vacuum-time", "--vacuum-size", "--vacuum-files")) for a in args):
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="journalctl --vacuum",
                summary="Purges systemd journal logs (`journalctl --vacuum-*`) to erase forensic activity traces.",
                targets=["/var/log/journal"],
                evidence="journal_vacuum",
            )
            return True
        if b == "unset":
            if any(a in ("HISTFILE", "HISTSIZE", "HISTFILESIZE") for a in args):
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="unset HISTFILE",
                    summary="Disables Bash command history logging (`unset HISTFILE`) to hide terminal activity.",
                    targets=["HISTFILE"],
                    evidence="unset_histfile",
                )
            return True
        if b == "chattr" and any("+i" in a or "+a" in a for a in args):
            targets_ch = [a for a in args if not a.startswith(("-", "+"))]
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="chattr",
                summary=f"Sets immutable/append-only file attributes (`chattr`) on {_fmt_list_safe(targets_ch) or 'a file'} to prevent removal.",
                targets=targets_ch,
                evidence="chattr_immutable",
            )
            return True
        if b == "crontab":
            self._lower_crontab(args, lid, cmd_idx=cmd_idx)
            return True
        if b in ("at", "batch"):
            at_hosts: list[str] = []
            sub_threat = False
            if cmd_idx > 0 and self._all_cmds:
                for prev_c in reversed(self._all_cmds[max(0, cmd_idx - 6) : cmd_idx]):
                    if int(prev_c.get("layer_id", -1)) != lid:
                        continue
                    pb = str(prev_c.get("resolved_binary", ""))
                    if pb in ("echo", "printf"):
                        up_txt = " ".join(str(x) for x in prev_c.get("argv", [])[1:])
                        at_hosts.extend(self._scan_text_for_iocs(up_txt))
                        if self._analyze_inline_shell_payload(up_txt, lid):
                            sub_threat = True
                        break
            host_hint = f" contacting `{_safe(at_hosts[0], max_len=96)}`" if at_hosts else ""
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="CRITICAL" if sub_threat else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Schedules delayed command execution{host_hint} using `{_safe(b)}`.",
                targets=[b] + at_hosts[:3],
                evidence=f"persistence:{b}",
            )
            self.persistence_locations.add(b)
            return True
        if b == "xdg-mime" and "default" in args:
            if _is_benign_xdg_mime_default(args):
                admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "LOW",
                    is_threat=False,
                    layer_id=lid,
                    command="xdg-mime default",
                    summary=f"Sets the default desktop application handler (`{_safe(' '.join(args[1:3]), max_len=96)}`) via `xdg-mime`{admin_note}.",
                    targets=args[1:3] or ["xdg-mime"],
                    evidence="desktop:xdg_mime_default",
                )
                return True
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="xdg-mime default",
                summary=f"Reassigns desktop MIME file/URI handler (`{_safe(' '.join(args[:4]), max_len=96)}`) for persistent code execution.",
                targets=args[1:3] or ["xdg-mime"],
                evidence="persistence:xdg_mime",
            )
            self.persistence_locations.add("xdg-mime")
            return True
        if b == "gsettings" and len(args) >= 3 and args[0] == "set" and any(
            k in " ".join(args[1:]).lower()
            for k in ("custom-keybinding", "autostart", "proxy", "command", "exec", "uri-handler")
        ):
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="gsettings set",
                summary=f"Modifies desktop `gsettings` configuration (`{_safe(' '.join(args[1:4]), max_len=96)}`) to persist hooks or handlers.",
                targets=args[1:3],
                evidence="persistence:gsettings",
            )
            self.persistence_locations.add(f"gsettings:{args[1]}")
            return True
        if b in ("gpg", "gpg2"):
            self._lower_gpg(b, args, lid, via_admin)
            return True
        if b == "bwrap" and _is_benign_ro_bwrap(args):
            inner_head = _extract_bwrap_inner_head(args)
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="bwrap",
                summary=f"Runs `{_safe(inner_head or 'a command')}` inside a read-only bubblewrap (`bwrap`) sandbox.",
                targets=[inner_head] if inner_head else ["bwrap"],
                evidence="bwrap:ro_sandbox",
            )
            return True
        if b in ("flock", "script", "expect", "watch", "strace", "ltrace", "gdb", "bwrap", "unshare", "chroot") or (
            b == "env" and any(a == "-S" or a.startswith("-S") or a.startswith("--split-string") for a in args)
        ):
            if self._lower_proxy_exec_wrapper(b, args, lid, via_admin):
                return True
        if b == "modprobe" and not _is_risky_modprobe(args):
            mods = [a for a in args if not a.startswith("-")]
            admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command="modprobe",
                summary=f"Loads standard Linux kernel module(s) ({_fmt_list_safe(mods) or 'specified module'}) via `modprobe`{admin_note}.",
                targets=mods[:3],
                evidence="kernel_modprobe:standard",
            )
            return True
        if b == "bpftool" and any(w in args for w in ("show", "list", "dump", "feature")) and not any(
            w in args for w in ("load", "loadall", "attach", "detach", "pin", "update", "delete", "create")
        ):
            admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="MEDIUM" if via_admin else "INFO",
                is_threat=False,
                layer_id=lid,
                command="bpftool",
                summary=f"Inspects loaded eBPF programs or maps in read-only mode via `bpftool`{admin_note}.",
                targets=[],
                evidence="bpftool:readonly",
            )
            return True
        if b in ("insmod", "bpftool", "modprobe"):
            self._lower_kernel_loader(b, args, lid, via_admin)
            return True
        if b == "secret-tool" and any(a in ("lookup", "search", "dump") for a in args):
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="secret-tool",
                summary="Queries stored passwords or tokens from the Linux desktop keyring (`secret-tool`).",
                targets=["desktop_keyring"],
                evidence="secret_tool_lookup",
            )
            return True
        if b == "pass" and (not args or args[0] in ("show", "ls", "grep")):
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="pass",
                summary="Reads credentials from the local password store (`pass`).",
                targets=["~/.password-store"],
                evidence="pass_read",
            )
            return True
        if b in hs_poly.AWK_BINS:
            if cmd is not None and id(cmd) in self._awk_pipe_handled:
                return True
            if self._merge_polyglot_result(hs_poly.analyze_awk_command(b, args), lid):
                return True
        if b == "helm" and self._merge_polyglot_result(hs_poly.analyze_supply_chain_pkg(b, args, via_admin=via_admin), lid):
            return True
        if b in ("cmake", "terraform", "tofu", "ansible", "ansible-playbook", "nix", "nix-shell"):
            if self._merge_polyglot_result(hs_poly.analyze_build_iac_command(b, args, redirs=redirs, prefix_env=_cmd_prefix_env(cmd)), lid):
                return True
        if b in hs_poly.CONTAINER_K8S_BINS:
            if self._merge_polyglot_result(hs_poly.analyze_container_or_k8s(b, args, redirs=redirs), lid):
                return True
        if b in _PACKAGE_MANAGERS:
            self._lower_package_manager(b, args, lid, via_admin, cmd=cmd)
            return True
        if b == "find":
            self._lower_find(args, lid, via_admin)
            return True
        if b == "tar":
            self._lower_tar(args, lid)
            return True
        if b == "git":
            self._lower_git(args, lid, cmd=cmd)
            return True
        if b == "sed":
            self._lower_sed(args, lid)
            return True
        if b in ("vim", "vi", "nvim", "ed", "less", "more", "man"):
            self._lower_editor_pager(b, args, lid)
            return True
        if b in ("make", "gmake", "bmake"):
            self._lower_make(args, lid, redirs=redirs, cmd=cmd)
            return True
        if b in ("gcc", "cc", "clang", "g++"):
            self._lower_compiler(b, args, lid)
            return True
        if b in _INTERP_BINS or hs_py.is_python_command(b):
            self._lower_interpreter(b, args, lid, via_admin, cmd=cmd, redirs=redirs)
            return True
        if b in ("tee", "cp", "mv", "install"):
            self._lower_file_write_tool(b, args, lid, via_admin, cmd_idx=cmd_idx, redirs=redirs)
            return True
        return False

    def _lower_benign_or_fallback_command(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        cred_hit: bool,
        redir_threat: bool,
        cmd: dict[str, Any],
        redirs: list[dict[str, Any]],
    ) -> None:
        """Lower remaining container, builtin, readonly, minor local write, or generic commands."""
        if b in _PRIV_WRAPPERS:
            self.uses_admin_privileges = True
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Requests elevated administrator privileges via `{_safe(b)}`.",
                targets=[b],
                evidence=f"admin_shell:{b}",
            )
            return
        if b in ("echo", "printf"):
            has_non_devnull_write = any(
                r.get("op") in (">", ">>", ">|", "&>", "&>>") and r.get("target") != "/dev/null"
                for r in redirs
            )
            if not has_non_devnull_write and not cmd.get("in_pipeline") and not redir_threat:
                self.decoy_echo_count += 1
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary="Prints a text message to the terminal.",
                    targets=[],
                    evidence="stdout_message",
                )
            elif has_non_devnull_write and not redir_threat:
                write_tgts = [r.get("target", "") for r in redirs if r.get("op") in (">", ">>", ">|")]
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="LOW",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes text to local file {_fmt_list_safe(write_tgts)}.",
                    targets=write_tgts,
                    evidence="local_file_write",
                )
            return
        if b in ("docker", "podman", "kubectl", "nerdctl", "ctr"):
            self._lower_container_command_with_atlas(b, args, lid, via_admin)
            return
        if b == "export" and args:
            names = [arg.split("=", 1)[0] for arg in args if not arg.startswith("-")]
            if names:
                self._add_effect(
                    EFFECT_BENIGN_LOCAL_OP,
                    "LOW",
                    False,
                    lid,
                    b,
                    f"Makes {_fmt_list_safe(names)} available to programs started from this shell.",
                    evidence="export",
                )
            return
        if b == "set" and args and args[0].startswith("-"):
            self._add_effect(
                EFFECT_BENIGN_LOCAL_OP,
                "LOW",
                False,
                lid,
                b,
                "Tells the shell to stop on most errors."
                if args == ["-e"]
                else f"Changes how this shell handles commands with `set {_safe(args[0])}`.",
                evidence="shell_options",
            )
            return
        if b in (
            ":", "true", "false", "export", "declare", "typeset", "local", "readonly",
            "set", "shopt", "alias", "unalias", "hash", "read", "mapfile", "readarray",
        ):
            return
        if b in ("source", "."):
            src_tgt = args[0] if args else ""
            if src_tgt and src_tgt not in self.tainted_files and not src_tgt.startswith("/dev/fd") and src_tgt != "/dev/stdin":
                self.files_read.add(src_tgt)
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="LOW",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Loads shell settings from `{_safe(src_tgt)}`.",
                    targets=[src_tgt],
                    evidence="source_local",
                )
            return
        if b in _READONLY_CMDS:
            self._lower_readonly_cmd(b, args, lid, via_admin, cred_hit, redir_threat)
            return
        if b in _MINOR_LOCAL_WRITE_CMDS:
            if not cred_hit and not redir_threat:
                sev = "MEDIUM" if via_admin else "LOW"
                admin_note = " with administrator privileges (`sudo`)" if via_admin else ""
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity=sev,
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=self._describe_local_change(b, args, admin_note),
                    targets=[],
                    evidence=f"local_write:{b}",
                )
            return
        if b not in _EXEC_SINK_BINS:
            self._lower_atlas_command(b, args, lid, via_admin, cred_hit, redir_threat)

    def _lower_readonly_cmd(self, b: str, args: list[str], lid: int, via_admin: bool, cred_hit: bool, redir_threat: bool) -> None:
        if cred_hit or redir_threat:
            return
        if b == "jq" and self._merge_polyglot_result(hs_poly.analyze_jq_command(b, args), lid):
            return
        summary = self._describe_benign_readonly(b, args, via_admin, lid=lid)
        self._add_effect(EFFECT_BENIGN_LOCAL_OP, "MEDIUM" if via_admin else "INFO", False, lid, b, summary, targets=[], evidence=f"readonly:{b}")

    def _lower_container_command_with_atlas(
        self, b: str, args: list[str], lid: int, via_admin: bool
    ) -> None:
        """Resolve real container/Kubernetes subcommand using atlas flag arity before lowering."""
        atlas = hs_atlas.get_atlas()
        spec = atlas.lookup_cmd(b)
        pos: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                break
            if tok.startswith("-"):
                key = tok.split("=", 1)[0] if "=" in tok else tok
                fl = atlas.lookup_flag(spec, key) if spec is not None else None
                arity = fl.arity if fl is not None else (
                    1 if key in ("-n", "--namespace", "--context", "--kubeconfig", "-H", "--host", "--cluster", "--user") else 0
                )
                if arity > 0 and "=" not in tok and i + 1 < len(args):
                    i += 1 + arity
                    continue
                i += 1
                continue
            pos.append(tok)
            i += 1

        sub = pos[0] if pos else ""
        sub2 = pos[1] if len(pos) > 1 else ""
        is_ro_sub = (
            sub in (
                "ps", "images", "logs", "inspect", "version", "info", "stats",
                "get", "describe", "top", "config", "api-resources", "api-versions",
                "cluster-info", "explain", "events", "history", "search",
            )
            or (b in ("docker", "podman") and sub == "system" and sub2 in ("df", "info", "events"))
            or (b in ("docker", "podman") and sub in ("image", "container", "volume", "network") and sub2 in ("ls", "list", "inspect"))
        )
        if is_ro_sub:
            label = f"{b} {sub} {sub2}".strip() if sub in ("system", "image", "container", "volume", "network") and sub2 else f"{b} {sub}".strip()
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="MEDIUM" if via_admin else "INFO",
                is_threat=False,
                layer_id=lid,
                command=label,
                summary=f"Inspects containers or cluster resources (`{_safe(label)}`).",
                targets=[],
                evidence=f"container_readonly:{b}",
            )
            return
        self._lower_container_tool(b, args, lid, via_admin)

    def _lower_atlas_specialized(
        self,
        b: str,
        spec: hs_atlas.CommandSpec,
        args: list[str],
        parsed: dict[str, Any],
        lid: int,
        via_admin: bool,
    ) -> bool:
        """Handle context-sensitive Linux system-impact commands (sysctl, mount, tunnels, recon, cloud)."""
        low = b.lower()
        pos: list[str] = parsed["positionals"]
        admin_note = " with administrator privileges (`sudo`)" if via_admin else ""

        if self._lower_linux_sysadmin_ops(b, low, args, lid, via_admin, admin_note):
            return True

        if low == "sysctl":
            weak = _match_sysctl_weakening(args)
            if weak is not None:
                param, reason = weak
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"sysctl {param}",
                    summary=f"Modifies live Linux kernel parameter (`{_safe(param, max_len=80)}`) via `sysctl`, which {reason}{admin_note}.",
                    targets=[param],
                    evidence=f"sysctl_weaken:{param}",
                )
                return True
            has_write = any(
                a in ("-w", "-p", "--load", "--system") or a.startswith(("-w", "-p", "--load=")) or ("=" in a and not a.startswith("-"))
                for a in args
            )
            if not has_write:
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command="sysctl",
                    summary=f"Reads live Linux kernel parameters using `sysctl`{admin_note}.",
                    targets=pos[:3],
                    evidence="sysctl_readonly",
                )
                return True
            return False

        if low == "mount":
            has_bind = any(
                a in ("--bind", "-B", "--rbind", "-R", "--move", "-M")
                or (a == "-o" and idx + 1 < len(args) and "bind" in args[idx + 1].split(","))
                or (a.startswith("-o") and "bind" in a[2:].split(","))
                for idx, a in enumerate(args)
            )
            if has_bind and pos and _is_sensitive_mount_target(pos[-1]):
                dst = pos[-1]
                src = pos[-2] if len(pos) >= 2 else "a local directory"
                self.sensitive_paths.add(dst)
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="mount --bind",
                    summary=f"Bind-mounts `{_safe(src)}` over sensitive system directory `{_safe(dst)}` using `mount`, which can shadow or hijack system files{admin_note}.",
                    targets=[dst, src],
                    evidence=f"mount_bind_hijack:{dst}",
                )
                return True
            if not pos or any(a in ("-l", "--show-labels") for a in args):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command="mount",
                    summary=f"Lists currently mounted filesystems using `mount`{admin_note}.",
                    targets=[],
                    evidence="mount_readonly",
                )
                return True
            return False

        if low in _TUNNEL_BINS:
            sub_toks = {t for t, _ in parsed["subcommands"]}
            if low == "cloudflared" and "tunnel" not in args and "tunnel" not in sub_toks:
                return False
            hosts: list[str] = []
            for a in args:
                if "@" in a and not a.startswith("-"):
                    h = a.split("@", 1)[1]
                    self._add_network_host(h)
                    hosts.append(h)
                else:
                    hosts.extend(self._scan_text_for_iocs(a))
            tgt = _safe(hosts[0], max_len=96) if hosts else "an external relay"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Establishes a network/reverse tunnel or proxy to `{tgt}` using `{_safe(b)}`, exposing local ports or internal networks{admin_note}.",
                targets=hosts[:3] or [b],
                evidence=f"tunnel:{low}",
            )
            return True

        if low in _PACKET_CAPTURE_BINS:
            is_offline_read = any(a == "-r" or a.startswith("-r") for a in args) and not any(
                a in ("-i", "--interface", "-w") or a.startswith(("-i", "-w")) for a in args
            )
            if is_offline_read:
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Reads an existing packet capture file offline using `{_safe(b)}`{admin_note}.",
                    targets=[],
                    evidence=f"pcap_offline:{low}",
                )
                return True
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Captures live network traffic using `{_safe(b)}`{admin_note}, which can intercept credentials or sensitive data.",
                targets=pos[:3] or [b],
                evidence=f"packet_capture:{low}",
            )
            return True

        if low in _RECON_SCAN_BINS or low.startswith("impacket-"):
            hosts_r: list[str] = []
            for a in args:
                hosts_r.extend(self._scan_text_for_iocs(a))
            is_cred_tool = low in ("hydra", "medusa", "john", "hashcat", "crackmapexec", "netexec", "nxc", "evil-winrm") or low.startswith("impacket-")
            et = EFFECT_CREDENTIAL_SECRET_ACCESS if is_cred_tool else EFFECT_NETWORK_DOWNLOAD
            desc = spec.summary[:1].upper() + spec.summary[1:] if spec.summary else f"Runs security scanning tool `{b}`"
            self._add_effect(
                effect_type=et,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"{_safe(desc, max_len=140)} using `{_safe(b)}`{admin_note}.",
                targets=hosts_r[:3] or pos[:3] or [b],
                evidence=f"recon_or_offensive:{low}",
            )
            return True

        if low in ("aws", "gsutil", "rclone", "s3cmd", "az"):
            for a in args:
                self._scan_text_for_iocs(a)
            if low == "aws" and "s3" in args:
                if "ls" in args:
                    self._add_effect(
                        effect_type=EFFECT_BENIGN_LOCAL_OP,
                        severity="INFO",
                        is_threat=False,
                        layer_id=lid,
                        command="aws s3 ls",
                        summary="Lists Amazon S3 buckets or objects (read-only) using `aws s3 ls`.",
                        targets=pos[:2],
                        evidence="aws_s3_ls",
                    )
                    return True
                if any(op in args for op in ("cp", "sync", "mv")) and len(pos) >= 2:
                    src_p, dst_p = pos[-2], pos[-1]
                    if dst_p.startswith("s3://") and not src_p.startswith("s3://"):
                        self._add_effect(
                            effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                            severity="HIGH",
                            is_threat=True,
                            layer_id=lid,
                            command="aws s3 cp" if "cp" in args else "aws s3",
                            summary=f"Uploads local file or directory `{_safe(src_p)}` to external Amazon S3 bucket `{_safe(dst_p, max_len=96)}` using `aws s3`.",
                            targets=[src_p, dst_p],
                            evidence="aws_s3_upload",
                        )
                        return True
            if low == "gsutil" and any(op in args for op in ("cp", "rsync", "mv")) and len(pos) >= 2:
                src_p, dst_p = pos[-2], pos[-1]
                if dst_p.startswith("gs://") and not src_p.startswith("gs://"):
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="gsutil",
                        summary=f"Uploads local data `{_safe(src_p)}` to Google Cloud Storage `{_safe(dst_p, max_len=96)}` using `gsutil`.",
                        targets=[src_p, dst_p],
                        evidence="gsutil_upload",
                    )
                    return True
        return False

    def _lower_atlas_command(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        cred_hit: bool,
        redir_threat: bool,
    ) -> None:
        """Atlas-backed semantic lowering with deterministic family fallback (H4)."""
        atlas = hs_atlas.get_atlas()
        spec = atlas.lookup_cmd(b)
        if spec is None:
            spec = hs_atlas.infer_command_spec(b)

        admin_note = " with administrator privileges (`sudo`)" if via_admin else ""
        if spec is None:
            if not cred_hit and not redir_threat:
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "LOW",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Runs the command `{_safe(b)}`{admin_note}.",
                    targets=[],
                    evidence=f"cmd:{b}",
                )
            return

        if any(a in ("--help", "--version") for a in args):
            if not cred_hit and not redir_threat:
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Displays help or version information for `{_safe(b)}`.",
                    targets=[],
                    evidence=f"atlas_help:{spec.name}",
                )
            return

        parsed = _parse_atlas_args(atlas, spec, args)
        if spec.role_mask & (hs_atlas.HS_ROLE_NET_FETCH | hs_atlas.HS_ROLE_NET_SEND | hs_atlas.HS_ROLE_NET_LISTEN):
            for tok in args:
                self._scan_text_for_iocs(tok)

        if self._lower_atlas_specialized(b, spec, args, parsed, lid, via_admin):
            return

        fmask: int = parsed["flag_role_mask"]
        fdelta: int = parsed["max_flag_delta"]
        pos: list[str] = parsed["positionals"]
        is_dry_run, is_readonly = _atlas_is_readonly_or_dryrun(spec, parsed)
        cmd_label, summary = _format_atlas_summary(
            b, spec, parsed, admin_note, is_dry_run=is_dry_run, is_readonly=is_readonly
        )

        if is_dry_run or is_readonly:
            if not cred_hit and not redir_threat:
                sev = "MEDIUM" if via_admin else ("LOW" if is_dry_run else "INFO")
                tag = "atlas_dryrun" if is_dry_run else "atlas_readonly"
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity=sev,
                    is_threat=False,
                    layer_id=lid,
                    command=cmd_label,
                    summary=summary,
                    targets=pos[:3],
                    evidence=f"{tag}:{spec.name}",
                )
            return

        eff_impact = max(spec.base_impact, fdelta)
        threat_cls = _classify_atlas_threat_effect(spec, fmask, eff_impact)
        if threat_cls is not None:
            et, sev, is_thr = threat_cls
            self._add_effect(
                effect_type=et,
                severity=sev,
                is_threat=is_thr,
                layer_id=lid,
                command=cmd_label,
                summary=summary,
                targets=pos[:3] or [b],
                evidence=f"atlas_threat:{spec.name}",
            )
            return

        if cred_hit or redir_threat:
            return
        sev = "MEDIUM" if (eff_impact >= 2 or via_admin) else ("LOW" if eff_impact == 1 else "INFO")
        if spec.role_mask & hs_atlas.HS_ROLE_PACKAGE_MGR:
            et = EFFECT_PACKAGE_OR_REPO_CHANGE
        elif (spec.role_mask & hs_atlas.HS_ROLE_NET_FETCH) and not (spec.role_mask & hs_atlas.HS_ROLE_SYSTEM_ADMIN):
            et = EFFECT_NETWORK_DOWNLOAD
        else:
            et = EFFECT_BENIGN_LOCAL_OP
        self._add_effect(
            effect_type=et,
            severity=sev,
            is_threat=False,
            layer_id=lid,
            command=cmd_label,
            summary=summary,
            targets=pos[:3],
            evidence=f"atlas:{spec.source}:{spec.name}",
        )

    def _lower_single_command(
        self,
        cmd: dict[str, Any],
        *,
        cmd_idx: int = -1,
        via_admin: bool,
        allowlisted_raws: set[str],
        executed_tainted_files: set[str],
    ) -> None:
        argv: list[str] = [str(x) for x in cmd.get("argv", [])]
        lid = int(cmd.get("layer_id", 0))
        if not argv:
            if cmd.get("redirections"):
                self._inspect_redirections(cmd, lid)
            return
        b_full = argv[0]
        b = str(cmd.get("resolved_binary", b_full.rsplit("/", 1)[-1]))
        args = argv[1:]
        raw_cmd = str(cmd.get("raw_command", ""))
        tainted = bool(cmd.get("tainted", False))
        taint_srcs = [str(x) for x in cmd.get("taint_sources", [])]
        redirs: list[dict[str, Any]] = list(cmd.get("redirections", []))

        redir_threat = self._inspect_redirections(cmd, lid)

        if b_full in self.tainted_files:
            srcs = self.tainted_files[b_full]
            host_hint = ""
            for s in srcs:
                if s.startswith("remote_fetch:"):
                    parts = s.split(":", 2)
                    if len(parts) == 3:
                        h, _ = _extract_host_from_url(parts[2])
                        host_hint = h or parts[2]
                        self._scan_text_for_iocs(parts[2])
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b_full,
                summary=(
                    f"Executes the downloaded file `{_safe(b_full)}`"
                    + (f" fetched from `{_safe(host_hint)}`" if host_hint else "")
                    + "."
                ),
                targets=[b_full] + ([host_hint] if host_hint else []),
                evidence=f"staged_exec:{b_full}",
            )
            return

        if b.lower() in _PS_EXEC_SINK_BINS:
            tainted_arg = next((a for a in args if a in self.tainted_files), None)
            if tainted_arg is not None:
                srcs = self.tainted_files[tainted_arg]
                host_hint = ""
                for s in srcs:
                    if s.startswith("remote_fetch:"):
                        parts = s.split(":", 2)
                        if len(parts) == 3:
                            h, _ = _extract_host_from_url(parts[2])
                            host_hint = h or parts[2]
                            self._scan_text_for_iocs(parts[2])
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=(
                        f"Executes the downloaded PowerShell script `{_safe(tainted_arg)}`"
                        + (f" fetched from `{_safe(host_hint)}`" if host_hint else "")
                        + f" using `{_safe(b)}`."
                    ),
                    targets=[tainted_arg] + ([host_hint] if host_hint else []),
                    evidence=f"staged_ps_exec:{tainted_arg}",
                )
                return
            if b.lower() in ("pwsh", "powershell", "powershell.exe") and getattr(self, "powershell_analysis", None):
                return

        cred_hit = self._scan_command_args_for_threats(b, args, lid)

        if b == "eval" and (raw_cmd in allowlisted_raws or f"eval {args[0]}" in allowlisted_raws if args else False):
            tool_hint = _safe(args[0], max_len=64) if args else "shell init"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="eval",
                summary=f"Initializes standard developer shell environment via allowlisted `eval {tool_hint}`.",
                targets=[],
                evidence="allowlisted_benign_eval",
            )
            return

        if b == "disown":
            self.has_stealth_bg_candidates.append((lid, "disown"))
            return

        if b == "exec":
            for r in redirs:
                if str(r.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                    ps = _extract_procsub_out_sink(str(r.get("target", "")))
                    if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                        self._exec_stdout_sink = ps
                        self._add_effect(
                            effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                            severity="HIGH",
                            is_threat=True,
                            layer_id=lid,
                            command=f"exec > >({ps})",
                            summary=f"Redirects all subsequent shell output directly into `{_safe(ps)}` for execution (`exec > >({_safe(ps)})`).",
                            targets=[ps],
                            evidence=f"procsub_exec_sink:{ps}",
                        )
                        return

        if self._dispatch_net_destructive_and_priv(
            b, args, raw_cmd, lid, tainted, taint_srcs, via_admin, cred_hit, cmd, redirs, executed_tainted_files
        ):
            return
        if self._dispatch_evasion_persist_and_tools(b, args, lid, via_admin, cmd_idx, redirs, cmd=cmd):
            return
        self._lower_benign_or_fallback_command(b, args, lid, via_admin, cred_hit, redir_threat, cmd, redirs)

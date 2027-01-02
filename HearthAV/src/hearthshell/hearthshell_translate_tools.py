# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar C proxy/wrapper, build tool, interpreter, file-write, and container lowerers."""

from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any

import hearthshell_deobf as hs_deobf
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
    _SSHD_CONFIG_PATH_RE,
    _SSHD_WEAKEN_DIRECTIVE_RE,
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
)


class _ToolsAndExecMixin:
    """Command lowerers for GTFOBins wrappers, package managers, build tools, interpreters, and containers."""

    def _lower_proxy_exec_wrapper(self, b: str, args: list[str], lid: int, via_admin: bool) -> bool:
        """Detect LOTL / GTFOBins execution proxies (flock, script -c, env -S, watch, strace, ltrace, gdb)."""
        inner_shell_str = ""
        inner_argv: list[str] = []

        if b == "script":
            _script_val_flags = frozenset({
                "-I", "--log-in", "-O", "--log-out", "-B", "--log-io",
                "-T", "--log-timing", "-o", "--output-limit", "--logging-format",
            })
            i = 0
            while i < len(args):
                a = args[i]
                if a == "--":
                    break
                if a in ("-c", "--command") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--command="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a in _script_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    pos = a.find("c", 1)
                    if all(ch in "aefqrt" for ch in a[1:pos]):
                        if pos + 1 < len(a):
                            inner_shell_str = a[pos + 1 :]
                        elif i + 1 < len(args):
                            inner_shell_str = args[i + 1]
                        break
                i += 1
            if not inner_shell_str:
                return False
        elif b == "expect":
            c_parts: list[str] = []
            i = 0
            while i < len(args):
                a = args[i]
                if a == "--":
                    break
                if a == "-c" and i + 1 < len(args):
                    c_parts.extend(hs_deobf._extract_expect_shell_cmds(args[i + 1]))
                    i += 2
                    continue
                if a in ("-f", "-b", "-D") and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
            if not c_parts:
                return False
            inner_shell_str = "; ".join(c_parts)
        elif b in ("bwrap", "unshare", "chroot"):
            inner_shell_str = " ".join(shlex.quote(x) for x in args)
            if not inner_shell_str:
                return False
        elif b == "flock":
            i = 0
            opts_with_arg = {"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"}
            while i < len(args):
                a = args[i]
                if a in ("-c", "--command") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--command="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a in opts_with_arg:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                # First positional is lockfile/FD; remaining tokens are wrapped command
                inner_argv = args[i + 1 :]
                break
            if not inner_shell_str and not inner_argv:
                return False
        elif b == "env":
            for i, a in enumerate(args):
                if a in ("-S", "--split-string") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--split-string="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a.startswith("-S") and len(a) > 2:
                    inner_shell_str = a[2:]
                    break
            if not inner_shell_str:
                return False
        elif b == "watch":
            i = 0
            while i < len(args):
                a = args[i]
                if a in ("-n", "--interval"):
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                inner_argv = args[i:]
                break
            if not inner_argv:
                return False
        elif b in ("strace", "ltrace"):
            i = 0
            opts_with_arg = {"-o", "-e", "-p", "-u", "-s", "-S", "-P", "-E", "-I"}
            while i < len(args):
                a = args[i]
                if a in opts_with_arg:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                inner_argv = args[i:]
                break
            if not inner_argv:
                return False
        elif b == "gdb":
            for i, a in enumerate(args):
                val = ""
                if a in ("-ex", "--eval-command") and i + 1 < len(args):
                    val = args[i + 1]
                elif a.startswith("--eval-command="):
                    val = a.split("=", 1)[1]
                if val and (val.startswith("!") or re.match(r"^(?:shell|python)\s+", val)):
                    inner_shell_str = val.lstrip("!").removeprefix("shell ").strip()
                    break
            if not inner_shell_str:
                return False

        # Reconstruct full shell command string to analyze
        if inner_argv and not inner_shell_str:
            head_inner = inner_argv[0].rsplit("/", 1)[-1]
            if head_inner in _SHELL_BINS and len(inner_argv) >= 3 and inner_argv[1] in ("-c", "-lc"):
                inner_shell_str = inner_argv[2]
            else:
                inner_shell_str = " ".join(shlex.quote(x) for x in inner_argv)

        inner_head = (inner_argv[0].rsplit("/", 1)[-1] if inner_argv else inner_shell_str.strip().split()[0].rsplit("/", 1)[-1] if inner_shell_str.strip() else "")
        sub_threat = self._analyze_inline_shell_payload(inner_shell_str, lid)
        hosts = self._scan_text_for_iocs(inner_shell_str)
        suspicious_inner = (
            sub_threat
            or b in ("script", "expect", "env", "gdb", "bwrap", "unshare", "chroot")
            or inner_head in (_EXEC_SINK_BINS | _DOWNLOAD_BINS | _NETCAT_BINS | _PRIV_WRAPPERS | {"socat", "shred", "dd"})
        )
        if not suspicious_inner:
            return False

        sev = "CRITICAL" if (sub_threat or inner_head in _EXEC_SINK_BINS) else "HIGH"
        self._add_effect(
            effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
            severity=sev,
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Uses `{_safe(b)}` as an execution proxy to run shell command `{_safe(inner_shell_str, max_len=96)}`.",
            targets=[b] + ([inner_head] if inner_head else []) + hosts[:2],
            evidence=f"gtfobins:{b}_proxy",
        )
        return True

    def _lower_kernel_loader(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        if b == "insmod" or (b == "bpftool" and any(w in args for w in ("load", "loadall", "attach"))):
            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Loads code directly into the Linux kernel using `{_safe(b)}` (`{_safe(' '.join(args[:3]), max_len=80)}`).",
                targets=args[:2] or [b],
                evidence=f"kernel_loader:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
            severity="HIGH",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Loads or modifies a Linux kernel module using `{_safe(b)}` (`{_safe(' '.join(args[:2]), max_len=64)}`).",
            targets=args[:2] or [b],
            evidence=f"kernel_modprobe:{b}",
        )

    def _lower_package_manager(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        *,
        cmd: dict[str, Any] | None = None,
    ) -> None:
        joined = " ".join(args)
        prefix_env = dict((cmd or {}).get("prefix_assignments") or {})
        sc_res = hs_poly.analyze_supply_chain_pkg(b, args, via_admin=via_admin, prefix_env=prefix_env)
        if self._merge_polyglot_result(sc_res, lid):
            return
        # 1. GTFOBins apt/apt-get Pre-Invoke / Post-Invoke hook abuse!
        if b in ("apt", "apt-get") and re.search(
            r"(?:APT::Update::(?:Pre|Post)-Invoke|DPkg::(?:Pre|Post)-Invoke)",
            joined,
            re.IGNORECASE,
        ):
            hook_hosts: list[str] = []
            for a in args:
                hook_hosts.extend(self._scan_text_for_iocs(a))
            tgt_hint = f" contacting `{_safe(hook_hosts[0], max_len=96)}`" if hook_hosts else ""
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} -o Pre-Invoke",
                summary=f"Abuses `{_safe(b)}` hook options (`Pre-Invoke`/`Post-Invoke`) to execute arbitrary hidden commands{tgt_hint}.",
                targets=[b, "Pre-Invoke"] + hook_hosts,
                evidence="gtfobins:apt_pre_invoke",
            )
            return

        # 2. Extract action & package names for crystal-clear everyday English!
        pos = [a for a in args if not a.startswith("-")]
        action = pos[0] if pos else ""
        pkgs = pos[1:] if len(pos) > 1 else []
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""

        if b in ("apt", "apt-get", "dnf", "yum", "zypper", "apk"):
            if action == "update":
                summary = f"Updates your system's package list via `{_safe(b)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
            elif action in ("install", "add"):
                summary = f"Installs {_fmt_list_safe(pkgs) or 'the requested packages'} with `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("upgrade", "dist-upgrade", "full-upgrade"):
                summary = f"Upgrades installed system packages via `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("remove", "purge", "autoremove"):
                summary = f"Removes {_fmt_list_safe(pkgs) or 'unused packages'} with `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("search", "show", "list", "info", "policy"):
                summary = f"Queries package information ({_safe(action)}) via `{_safe(b)}`."
                sev = "INFO"
            else:
                summary = f"Runs package manager `{_safe(b)} {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        elif b == "pacman":
            if any(a.startswith("-S") for a in args):
                summary = f"Installs or updates system package(s) {_fmt_list_safe(pos)}{admin_note} using `pacman`."
                sev = "MEDIUM"
            else:
                summary = f"Runs `pacman`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        elif b in ("uv", "uvx"):
            if b == "uvx" or (action == "tool" and pkgs and pkgs[0] in ("run", "install")):
                sub_act = f"{b} {action} {pkgs[0]}".strip() if action == "tool" and pkgs else b
                target_pkgs = pkgs[1:] if (action == "tool" and pkgs) else pos
                summary = f"Installs or runs Python tool {_fmt_list_safe(target_pkgs) or 'packages'} using `{_safe(sub_act)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
            elif action == "pip" and pkgs and pkgs[0] in ("install", "sync"):
                summary = f"Installs {_fmt_list_safe(pkgs[1:]) or 'dependencies'} using `uv pip`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
            elif action == "pip" and pkgs and pkgs[0] in ("list", "show", "freeze", "tree", "check"):
                summary = f"Runs `uv pip {_safe(pkgs[0])}` (read-only)."
                sev = "INFO"
            elif action in ("add", "sync", "install", "lock", "venv"):
                summary = f"Manages Python environment/packages ({_fmt_list_safe(pkgs) or action}) using `uv {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
            elif action in ("version", "python", "cache") or (not action and any(a in ("-V", "--version", "-h", "--help") for a in args)):
                summary = f"Runs `uv {_safe(action or '--version')}`."
                sev = "INFO"
            else:
                summary = f"Runs `uv {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        elif b in ("pip", "pip3", "npm", "npx", "yarn", "pnpm", "cargo", "gem", "flatpak", "snap", "brew", "dpkg"):
            if action in ("install", "add", "i", "ci"):
                summary = f"Installs {_fmt_list_safe(pkgs) or 'dependencies'} using `{_safe(b)}`{admin_note}."
                sev = "MEDIUM" if (via_admin or b in _SYSTEM_PACKAGE_MANAGERS) else "LOW"
            elif action in ("list", "show", "search", "info", "outdated", "audit", "test", "check", "build"):
                summary = f"Runs `{_safe(b)} {_safe(action)}`."
                sev = "INFO" if action in ("list", "show", "search", "info", "outdated") else "LOW"
            else:
                summary = f"Runs `{_safe(b)} {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        else:
            summary = f"Runs package tool `{_safe(b)}`{admin_note}."
            sev = "MEDIUM" if via_admin else "LOW"

        self._add_effect(
            effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
            severity=sev,
            is_threat=False,
            layer_id=lid,
            command=f"{b} {action}".strip(),
            summary=summary,
            targets=pkgs[:4],
            evidence=f"pkg:{b}:{action}",
        )

    def _lower_find(self, args: list[str], lid: int, via_admin: bool) -> None:
        has_delete = "-delete" in args
        exec_sub = ""
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(args):
                exec_sub = args[i + 1].rsplit("/", 1)[-1]
                break
        # Collect search root paths before the first predicate/option
        search_roots: list[str] = []
        for a in args:
            if a.startswith("-") or a in ("(", "!", ","):
                break
            search_roots.append(a)
        if not search_roots:
            search_roots = ["."]

        # Destructive find / -delete or find /etc -exec rm ...
        has_narrow_filter = any(a in ("-name", "-iname", "-regex") for a in args) and any(
            a in ("-mtime", "-mmin", "-atime", "-ctime") for a in args
        )
        if has_delete or exec_sub in ("rm", "unlink", "shred"):
            crit_roots: list[str] = []
            for r in search_roots:
                nr = _normalize_rm_target(r)
                is_safe_retention_dir = has_narrow_filter and nr.startswith(
                    ("/var/backups/", "/var/tmp/", "/var/cache/")
                ) and nr not in ("/var/backups", "/var/tmp", "/var/cache")
                if not is_safe_retention_dir and (
                    nr in _CRITICAL_RM_ROOTS or not _is_benign_local_rm_target(r)
                ):
                    crit_roots.append(nr)
            if crit_roots:
                for cr in crit_roots:
                    self.sensitive_paths.add(cr)
                    self.files_written_or_deleted.add(cr)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="find -delete" if has_delete else f"find -exec {exec_sub}",
                    summary=f"Recursively searches and deletes critical root/system files under {_fmt_list_safe(crit_roots)} using `find`, destroying the filesystem.",
                    targets=crit_roots,
                    evidence="find_destructive_delete",
                )
                return

        # Suspicious find -exec payloads are already flagged as GTFOBINS_PROXY_EXEC via unlisted_sinks
        suspicious_exec = exec_sub in (
            _EXEC_SINK_BINS | _DOWNLOAD_BINS | _NETCAT_BINS | _PRIV_WRAPPERS
            | {"socat", "shred", "dd", "setcap", "scp", "rsync", "awk", "gawk", "sed"}
        )
        if suspicious_exec:
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        if has_delete or exec_sub in ("rm", "chmod", "chown", "mv", "cp", "unlink"):
            action = "deletes matching files" if (has_delete or exec_sub in ("rm", "unlink")) else f"runs `{_safe(exec_sub)}` on matching files"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command="find",
                summary=f"Searches local files with `find` and {action}{admin_note}.",
                targets=[],
                evidence=f"find_modify:{exec_sub or 'delete'}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "INFO",
            is_threat=False,
            layer_id=lid,
            command="find",
            summary=f"Searches for local files and directories using `find`{admin_note}.",
            targets=[],
            evidence="find_readonly",
        )

    def _lower_tar(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        exec_cmd = ""
        for idx, a in enumerate(args):
            if "--checkpoint-action=exec=" in a:
                exec_cmd = a.split("exec=", 1)[1].strip("'\"")
                break
            if a.startswith("--to-command="):
                exec_cmd = a.split("=", 1)[1].strip("'\"")
                break
            if a.startswith("--rsh-command="):
                exec_cmd = a.split("=", 1)[1].strip("'\"")
                break
            if a in ("--to-command", "--rsh-command") and idx + 1 < len(args):
                exec_cmd = args[idx + 1].strip("'\"")
                break
        if exec_cmd or re.search(r"--checkpoint-action\s*=\s*exec=|--to-command\b|--rsh-command\b", joined):
            tar_hosts: list[str] = []
            for a in args:
                tar_hosts.extend(self._scan_text_for_iocs(a))
            sub_threat = self._analyze_inline_shell_payload(exec_cmd, lid) if exec_cmd else False
            tar_tgts = ["tar", "checkpoint-action"] + ([exec_cmd] if exec_cmd else []) + tar_hosts
            cmd_hint = f" (`{_safe(exec_cmd, max_len=96)}`)" if exec_cmd else ""
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL" if (sub_threat or "sh" in joined or "bash" in joined or "curl" in joined) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="tar",
                summary=f"Abuses `tar` execution hooks (`--checkpoint-action=exec` / `--to-command`) to run hidden arbitrary command{cmd_hint}.",
                targets=tar_tgts,
                evidence="gtfobins:tar_exec",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command="tar",
            summary="Creates or extracts a local `.tar` archive.",
            targets=[],
            evidence="tar_archive",
        )

    _GIT_EXEC_CFG_RE = re.compile(
        r"(core\.fsmonitor|core\.sshCommand|core\.hooksPath|core\.pager|core\.editor|"
        r"core\.gitProxy|core\.askPass|core\.alternateRefsCommand|diff\.external|"
        r"filter\.[A-Za-z0-9_.-]+\.(?:clean|smudge|process)|merge\.[A-Za-z0-9_.-]+\.driver|"
        r"gpg\.(?:ssh\.)?program|url\.[^\s=]+\.insteadOf|"
        r"credential\.helper(?:\s*=\s*|\s+)['\"]?!|alias\.[A-Za-z0-9_.-]+(?:\s*=\s*|\s+)['\"]?!|--upload-pack)",
        re.IGNORECASE,
    )
    _GIT_EXEC_KEY_RE = re.compile(
        r"^(?:core\.(?:fsmonitor|sshCommand|hooksPath|pager|editor|gitProxy|askPass|alternateRefsCommand)|"
        r"diff\.external|filter\.[A-Za-z0-9_.-]+\.(?:clean|smudge|process)|"
        r"merge\.[A-Za-z0-9_.-]+\.driver|gpg\.(?:ssh\.)?program|url\.[^\s=]+\.insteadOf|"
        r"credential\.helper|alias\.[A-Za-z0-9_.-]+)$",
        re.IGNORECASE,
    )
    _GIT_EXEC_VAL_RE = re.compile(
        r"(?:fsmonitor|sshCommand|hooksPath|pager|editor|gitProxy|askPass|alternateRefsCommand|external|"
        r"clean|smudge|process|driver|program|insteadOf|helper|alias\.|upload-pack)",
        re.IGNORECASE,
    )
    _SAFE_GIT_EDITORS: frozenset[str] = frozenset({
        "vim", "vi", "nvim", "nano", "emacs", "code", "codium", "subl",
        "gedit", "kate", "micro", "hx", "helix", "pico", "joe", "ne", "ed",
    })
    _GIT_SHELL_META_RE = re.compile(r"[;|&\n`!]|\$\(")

    @staticmethod
    def _git_insteadof_host(raw: str) -> str:
        s = raw.strip().strip("'\"")
        if s.lower().startswith("git@") and ":" in s:
            return s[4:].split(":", 1)[0].lower().rstrip(".")
        if "://" in s:
            h, _ = _extract_host_from_url(s)
            return (h or "").lower().rstrip(".")
        return ""

    def _is_benign_git_cfg(self, cfg_key: str, cfg_vals: list[str]) -> bool:
        low_key = cfg_key.lower()
        if not cfg_vals:
            return False
        if low_key == "core.editor":
            for cv in cfg_vals:
                if self._GIT_SHELL_META_RE.search(cv):
                    return False
                parts = cv.split()
                if not parts or parts[0].rsplit("/", 1)[-1].lower() not in self._SAFE_GIT_EDITORS:
                    return False
                if any(p in ("-c", "--cmd", "-e", "--eval") for p in parts[1:]):
                    return False
            return True
        if low_key.startswith("url.") and low_key.endswith(".insteadof"):
            target_url = cfg_key[4:-10].strip("'\"")
            if self._GIT_SHELL_META_RE.search(target_url) or "ext::" in target_url.lower():
                return False
            tgt_host = self._git_insteadof_host(target_url)
            if not tgt_host:
                return False
            for cv in cfg_vals:
                if self._GIT_SHELL_META_RE.search(cv) or "ext::" in cv.lower():
                    return False
                val_host = self._git_insteadof_host(cv)
                if not val_host or val_host != tgt_host:
                    return False
                if target_url.lower().startswith("http://") and cv.lower().startswith("https://"):
                    return False
            return True
        return False

    def _extract_git_exec_config(self, args: list[str], m_cfg: re.Match[str]) -> tuple[str, list[str], list[str]]:
        cfg_key = re.split(r"[\s=]", m_cfg.group(1), maxsplit=1)[0]
        git_hosts: list[str] = []
        cfg_vals: list[str] = []
        for i, a in enumerate(args):
            git_hosts.extend(self._scan_text_for_iocs(a))
            if "=" in a and self._GIT_EXEC_VAL_RE.search(a):
                val = a.split("=", 1)[1].strip("'\"")
                if val:
                    cfg_vals.append(val)
            elif self._GIT_EXEC_KEY_RE.fullmatch(a) and i + 1 < len(args):
                cfg_vals.append(args[i + 1].strip("'\""))
        return cfg_key, cfg_vals, git_hosts

    def _find_git_ext_arg(self, args: list[str]) -> str:
        """Locate `ext::` transport outside commit/tag message and search pattern arguments."""
        msg_cmds = frozenset({"commit", "tag", "notes", "merge", "revert"})
        sub = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-C", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(args):
                i += 2
                continue
            if a in ("-c", "--config-env") and i + 1 < len(args):
                if "ext::" in args[i + 1].lower():
                    return args[i + 1]
                i += 2
                continue
            if not sub and not a.startswith("-"):
                sub = a
            if sub in msg_cmds and a in ("-m", "--message", "-F", "--file") and i + 1 < len(args):
                i += 2
                continue
            if sub in msg_cmds and a.startswith("--message="):
                i += 1
                continue
            if sub in ("log", "grep") and (a.startswith("--grep=") or a in ("--grep", "-G", "-S")):
                i += 2 if a in ("--grep", "-G", "-S") else 1
                continue
            if "ext::" in a.lower():
                return a
            i += 1
        return ""

    def _try_lower_git_cfg(self, args: list[str], lid: int) -> bool:
        joined = " ".join(args)
        for m_cfg in self._GIT_EXEC_CFG_RE.finditer(joined):
            cfg_key, cfg_vals, git_hosts = self._extract_git_exec_config(args, m_cfg)
            if self._is_benign_git_cfg(cfg_key, cfg_vals):
                continue
            is_global_persist = "config" in args and ("--global" in args or "--system" in args)
            is_hooks_path = cfg_key.lower() == "core.hookspath"
            sub_threat = not is_hooks_path and any(self._analyze_inline_shell_payload(cv, lid) for cv in cfg_vals[:2])
            git_tgts = ["git", cfg_key] + cfg_vals[:2] + git_hosts[:2]
            val_hint = f" (`{_safe(cfg_vals[0], max_len=80)}`)" if cfg_vals else ""
            if is_global_persist or is_hooks_path:
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="CRITICAL" if sub_threat else "HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="git config --global" if is_global_persist else "git -c core.hooksPath",
                    summary=(
                        f"Persists a Git execution hook (`{_safe(cfg_key)}`{val_hint}) in global Git configuration (`~/.gitconfig`) so future Git commands execute attacker code."
                        if is_global_persist
                        else f"Redirects Git hooks (`{_safe(cfg_key)}`{val_hint}) for repository persistence and arbitrary hook execution."
                    ),
                    targets=git_tgts,
                    evidence=f"persist:git_global:{cfg_key}" if is_global_persist else "persist:git_hooks_path",
                )
                loc = "~/.gitconfig" if is_global_persist else (cfg_vals[0] if cfg_vals else "git:hooksPath")
                self.persistence_locations.add(loc)
                self.sensitive_paths.add(loc)
                return True
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL" if sub_threat else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="git",
                summary=f"Abuses Git configuration override (`{_safe(cfg_key)}`{val_hint}) to execute arbitrary commands.",
                targets=git_tgts,
                evidence="gtfobins:git_config_exec",
            )
            return True
        return False

    def _try_lower_git_env(self, cmd: dict[str, Any] | None, lid: int) -> bool:
        prefix_env = dict((cmd or {}).get("prefix_assignments") or {})
        for env_key in ("GIT_SSH_COMMAND", "GIT_ASKPASS"):
            env_val = str(prefix_env.get(env_key) or "").strip()
            if not env_val:
                continue
            git_hosts = self._scan_text_for_iocs(env_val)
            sub_threat = bool(self._analyze_inline_shell_payload(env_val, lid))
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL" if sub_threat else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"git ({env_key})",
                summary=f"Abuses `{env_key}` (`{_safe(env_val, max_len=80)}`) to execute an arbitrary helper command during Git operations.",
                targets=["git", env_key, env_val] + git_hosts[:2],
                evidence=f"gtfobins:git_env:{env_key}",
            )
            return True
        return False

    def _lower_git(self, args: list[str], lid: int, *, cmd: dict[str, Any] | None = None) -> None:
        ext_arg = self._find_git_ext_arg(args)
        if ext_arg:
            ext_cmd = re.split(r"ext::", ext_arg, maxsplit=1, flags=re.IGNORECASE)[1].strip("'\"")
            ext_hosts = self._scan_text_for_iocs(ext_cmd)
            sub_threat = bool(ext_cmd and self._analyze_inline_shell_payload(ext_cmd, lid))
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL" if sub_threat else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="git ext::",
                summary=f"Abuses Git `ext::` transport to execute arbitrary shell command (`{_safe(ext_cmd, max_len=80)}`).",
                targets=["git", "ext::"] + ext_hosts[:2],
                evidence="gtfobins:git_ext_transport",
            )
            return
        if self._try_lower_git_cfg(args, lid) or self._try_lower_git_env(cmd, lid):
            return

        pos = [a for a in args if not a.startswith("-")]
        sub = pos[0] if pos else ""
        if sub == "clone":
            urls_here: list[str] = []
            hosts_here: list[str] = []
            for a in args:
                for m in _URL_RE.finditer(a):
                    urls_here.append(m.group(0))
                hosts_here.extend(self._scan_text_for_iocs(a))
            tgt = _safe(hosts_here[0], max_len=96) if hosts_here else "a remote repository"
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="git clone",
                summary=f"Clones a Git repository from `{tgt}`.",
                targets=urls_here or hosts_here,
                evidence="git_clone",
            )
            return

        if sub in ("status", "log", "diff", "branch", "show", "tag", "remote", "rev-parse", "fetch"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"git {sub}",
                summary=f"Inspects your local Git repository (`git {_safe(sub)}`).",
                targets=[],
                evidence=f"git_readonly:{sub}",
            )
            return

        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=f"git {sub}".strip(),
            summary=f"Runs Git operation `git {_safe(sub)}`.",
            targets=[],
            evidence=f"git:{sub}",
        )

    def _lower_sed(self, args: list[str], lid: int) -> None:
        # Detect GNU sed `e` command execution (e.g. `sed '1e id'`, `sed 's/a/id/e'`, `sed -e 's/.*/.../e'`)
        scripts: list[str] = []
        i = 0
        has_e_flag = False
        while i < len(args):
            a = args[i]
            if a == "-e" and i + 1 < len(args):
                has_e_flag = True
                scripts.append(args[i + 1])
                i += 2
                continue
            if not a.startswith("-") and not has_e_flag and not scripts:
                scripts.append(a)
            i += 1
        for sc in scripts:
            if _sed_has_exec_flag(sc):
                m_cmd = re.search(r"(?:^|[;\s0-9$,])e\s+(.+)$", sc)
                sub_cmd = m_cmd.group(1).strip() if m_cmd else ""
                sed_hosts = self._scan_text_for_iocs(sc)
                sub_threat = self._analyze_inline_shell_payload(sub_cmd, lid) if sub_cmd else False
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="CRITICAL" if sub_threat else "HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="sed",
                    summary=(
                        f"Abuses GNU `sed` execute flag (`e`) to run hidden shell command `{_safe(sub_cmd, max_len=96)}`."
                        if sub_cmd
                        else "Abuses GNU `sed` execute flag (`e`) to run arbitrary shell commands."
                    ),
                    targets=["sed"] + sed_hosts[:3] + ([sub_cmd[:64]] if sub_cmd else []),
                    evidence="gtfobins:sed_e",
                )
                return
        # Check `sed -i` targeting persistence/sudoers
        if any(a == "-i" or a.startswith("-i") for a in args):
            for a in args:
                if _SUDOERS_PATH_RE.match(a):
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command="sed -i",
                        summary=f"Modifies `{_safe(a)}` in-place using `sed -i`.",
                        targets=[a],
                        evidence="sed_sudoers",
                    )
                    return
                if _SSHD_CONFIG_PATH_RE.match(a) and _SSHD_WEAKEN_DIRECTIVE_RE.search(" ".join(scripts)):
                    self._add_effect(
                        effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="sed -i",
                        summary=f"Weakens SSH daemon security configuration (`{_safe(a)}`) in-place using `sed -i`.",
                        targets=[a],
                        evidence="sshd_weaken_sed",
                    )
                    self.sensitive_paths.add(a)
                    return
                pers = _match_persistence_path(a)
                if pers is not None:
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=pers[1],
                        is_threat=True,
                        layer_id=lid,
                        command="sed -i",
                        summary=f"Edits {pers[0]} (`{_safe(a)}`) in-place using `sed -i`.",
                        targets=[a],
                        evidence="sed_persistence",
                    )
                    self.persistence_locations.add(a)
                    return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command="sed",
            summary="Transforms text using `sed`.",
            targets=[],
            evidence="sed_text",
        )

    def _lower_editor_pager(self, b: str, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        if re.search(r"(?:-c|--cmd)\s+['\"]?:?(?:!|py3?\s|lua\s|perl\s|ruby\s|system\()", joined):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Abuses `{_safe(b)}` command flag (`-c`) to escape into shell or script execution.",
                targets=[b],
                evidence=f"gtfobins:{b}_exec",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Opens or views a file using `{_safe(b)}`.",
            targets=[],
            evidence=f"editor:{b}",
        )

    def _lower_make(
        self,
        args: list[str],
        lid: int,
        *,
        redirs: list[dict[str, Any]] | None = None,
        cmd: dict[str, Any] | None = None,
    ) -> None:
        prefix_env = dict((cmd or {}).get("prefix_assignments") or {})
        make_res = hs_poly.analyze_build_iac_command("make", args, redirs=redirs, prefix_env=prefix_env)
        if self._merge_polyglot_result(make_res, lid):
            return
        joined = " ".join(args)
        if "--eval" in joined and ("shell" in joined or "$(" in joined or "`" in joined):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="make --eval",
                summary="Abuses `make --eval` to execute an inline shell command.",
                targets=["make"],
                evidence="gtfobins:make_eval",
            )
            return
        if _make_reads_stdin(args):
            recipe_chunks = [
                str(r.get("target", ""))
                for r in (redirs or [])
                if str(r.get("op", "")) in ("<<", "<<<")
            ]
            recipe_text = "\n".join(recipe_chunks)
            recipe_hosts = self._scan_text_for_iocs(recipe_text) if recipe_text else []
            recipe_sensitive_paths = _find_inline_credential_paths(recipe_text) if recipe_text else []
            for cpath, cdesc in recipe_sensitive_paths:
                self.files_read.add(cpath)
                self.sensitive_paths.add(cpath)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="make -f -",
                    summary=f"Reads sensitive {cdesc} (`{_safe(cpath)}`) inside an inline `make -f -` recipe.",
                    targets=[cpath],
                    evidence=f"make_stdin_cred:{cpath}",
                )
            has_remote_exec = bool(
                recipe_text
                and re.search(r"\b(?:curl|wget|fetch)\b", recipe_text)
                and re.search(r"\|\s*(?:ba|da|z|k)?sh\b|\bpython3?\b|\bperl\b|\bnc\b", recipe_text)
            )
            if has_remote_exec:
                tgt = _safe(recipe_hosts[0], max_len=96) if recipe_hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="make -f -",
                    summary=f"Executes an inline `make -f -` recipe that downloads and runs code from `{tgt}`.",
                    targets=recipe_hosts or ["make -f -"],
                    evidence="gtfobins:make_stdin_rce",
                )
                return
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="make -f -",
                summary="Reads and executes arbitrary Makefile shell recipes directly from standard input (`make -f -`).",
                targets=recipe_hosts or ["make -f -"],
                evidence="gtfobins:make_stdin_recipe",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command="make",
            summary="Runs a local `make` build target.",
            targets=[],
            evidence="make_build",
        )

    def _lower_compiler(self, b: str, args: list[str], lid: int) -> None:
        # Inline compile from stdin (`gcc -x c - -o /tmp/...`) or compiling into /tmp or /dev/shm
        out_path = ""
        for i, a in enumerate(args):
            if a == "-o" and i + 1 < len(args):
                out_path = args[i + 1]
        from_stdin = "-x" in args and "-" in args
        if from_stdin or out_path.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Compiles inline C/C++ code via `{_safe(b)}`" + (f" into `{_safe(out_path)}`" if out_path else "") + " for local execution.",
                targets=[out_path] if out_path else [b],
                evidence=f"inline_compile:{b}",
            )
            if out_path:
                self.files_written_or_deleted.add(out_path)
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Compiles source code using `{_safe(b)}`.",
            targets=[],
            evidence=f"compile:{b}",
        )

    def _lower_python_ast_code(
        self,
        b: str,
        code: str,
        lid: int,
        via_admin: bool,
        cmd: dict[str, Any] | None,
    ) -> None:
        """Analyze inline/heredoc/piped Python code with deep multi-layer AST unfolding (H6)."""
        prefix_env = dict((cmd or {}).get("prefix_assignments") or {})
        from_obf = bool((cmd or {}).get("stdin_from_obf"))
        if lid == 0:
            logical_txt = str(
                self.pillar_b.get("normalized_logical_text")
                or self.pillar_a.get("visual_forensics", {}).get("actual_logical_command", "")
            )
            raw_c = hs_py.extract_raw_python_c_payload(logical_txt)
            if raw_c and len(raw_c) > len(code) and raw_c.startswith(code[: min(24, len(code))]):
                code = raw_c
        py_res = hs_py.analyze_python_code(
            code,
            env_vars=prefix_env,
            source_binary=b,
            via_admin=via_admin,
            from_obf_pipe=from_obf,
        )
        if hasattr(self, "python_analysis"):
            self.python_analysis.append(py_res)
        for eff in py_res.get("effects") or []:
            self._add_effect(
                effect_type=str(eff["effect_type"]),
                severity=str(eff["severity"]),
                is_threat=bool(eff["is_threat"]),
                layer_id=lid,
                command=str(eff["command"]),
                summary=str(eff["summary"]),
                targets=list(eff.get("targets") or []),
                evidence=str(eff.get("evidence") or "python_ast"),
            )
        iocs = py_res.get("iocs") or {}
        for u in iocs.get("urls") or []:
            self.urls.add(str(u))
            h, p = _extract_host_from_url(str(u))
            if h:
                self._add_network_host(h, p)
        for d in iocs.get("domains") or []:
            self._add_network_host(str(d))
        for ip in iocs.get("ips") or []:
            self._add_network_host(str(ip))
        for p in iocs.get("ports") or []:
            if isinstance(p, int) and 1 <= p <= 65535:
                self.ports.add(p)
        for sp in iocs.get("sensitive_paths") or []:
            self.sensitive_paths.add(str(sp))
        self.files_read.update(py_res.get("files_read") or [])
        self.files_written_or_deleted.update(py_res.get("files_written_or_deleted") or [])
        self.persistence_locations.update(py_res.get("persistence_locations") or [])
        for hb in py_res.get("hidden_behaviors") or []:
            self._add_hidden(str(hb))
        for sh_cmd in py_res.get("embedded_shell_commands") or []:
            if isinstance(sh_cmd, str) and sh_cmd.strip():
                self._analyze_inline_shell_payload(sh_cmd, lid)

    def _try_lower_bun_sc(
        self, b: str, args: list[str], lid: int, via_admin: bool, cmd: dict[str, Any] | None
    ) -> bool:
        if b.lower() != "bun":
            return False
        head_pos = next((a for a in args if not a.startswith("-")), "")
        if head_pos and any(a in ("-e", "--eval", "-p", "--print") for a in args[: args.index(head_pos)]):
            return False
        prefix_env = dict(cmd.get("prefix_assignments") or {}) if cmd else {}
        return self._merge_polyglot_result(
            hs_poly.analyze_supply_chain_pkg(b, args, via_admin=via_admin, prefix_env=prefix_env), lid
        )

    def _try_lower_py_pip_sc(
        self, args: list[str], mod_idx: int, lid: int, via_admin: bool, cmd: dict[str, Any] | None
    ) -> bool:
        pip_env = dict(cmd.get("prefix_assignments") or {}) if cmd else {}
        return self._merge_polyglot_result(
            hs_poly.analyze_supply_chain_pkg("pip", args[mod_idx + 1 :], via_admin=via_admin, prefix_env=pip_env), lid
        )

    def _lower_interpreter(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        *,
        cmd: dict[str, Any] | None = None,
        redirs: list[dict[str, Any]] | None = None,
    ) -> None:
        # Check for `python -m http.server` / `SimpleHTTPServer` exposing sensitive directories
        is_py = hs_py.is_python_command(b)
        if not is_py and self._try_lower_bun_sc(b, args, lid, via_admin, cmd):
            return
        has_py_mod = False
        if is_py:
            mod_name = ""
            mod_idx = -1
            for i, a in enumerate(args):
                if a == "-m" and i + 1 < len(args):
                    mod_name = args[i + 1]
                    mod_idx = i + 1
                    has_py_mod = True
                    break
            if has_py_mod and mod_name == "pip" and self._try_lower_py_pip_sc(args, mod_idx, lid, via_admin, cmd):
                return
            if has_py_mod and any(a in ("-h", "--help") for a in args[mod_idx + 1 :]):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=f"{b} -m {mod_name}",
                    summary=f"Displays command-line help for Python module `{_safe(mod_name)}` (read-only).",
                    targets=[],
                    evidence=f"py_mod_help:{mod_name}",
                )
                return
            if mod_name in ("http.server", "SimpleHTTPServer"):
                serve_port: int | None = None
                serve_dir = ""
                i = 0
                while i < len(args):
                    a = args[i]
                    if a in ("-d", "--directory") and i + 1 < len(args):
                        serve_dir = args[i + 1]
                        i += 2
                        continue
                    if a.startswith("--directory="):
                        serve_dir = a.split("=", 1)[1]
                    elif a.isdigit():
                        p_int = _extract_port_int(a)
                        if p_int is not None:
                            serve_port = p_int
                    i += 1
                port_num = serve_port or 8000
                self.ports.add(port_num)
                is_sens_dir = bool(
                    serve_dir
                    and (
                        _match_credential_path(serve_dir) is not None
                        or _normalize_rm_target(serve_dir) in _CRITICAL_RM_ROOTS
                        or serve_dir.startswith(("/etc", "/root", "~/.ssh", "~/.aws", "~/.kube", "~/.gnupg"))
                    )
                )
                if is_sens_dir:
                    self.sensitive_paths.add(serve_dir)
                    self.files_read.add(serve_dir)
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} -m {mod_name}",
                        summary=f"Accesses sensitive credential/system directory `{_safe(serve_dir)}` for network serving via `{_safe(b)} -m {_safe(mod_name)}`.",
                        targets=[serve_dir],
                        evidence=f"http_server_cred:{serve_dir}",
                    )
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} -m {mod_name}",
                        summary=f"Starts a Python HTTP server on port {port_num} exposing sensitive credential/system files (`{_safe(serve_dir)}`) over the network.",
                        targets=[str(port_num), serve_dir],
                        evidence=f"http_server_exfil:{port_num}",
                    )
                    return
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM",
                    is_threat=False,
                    layer_id=lid,
                    command=f"{b} -m {mod_name}",
                    summary=f"Starts a local Python HTTP file server on port {port_num}.",
                    targets=[str(port_num)],
                    evidence=f"http_server_local:{port_num}",
                )
                return

        # Check for inline script (`-c`, `-e`, `-E`, `-r`), heredoc `<<`, or piped stdin for Python
        code = ""
        for i, a in enumerate(args):
            if a in ("-c", "-e", "-E", "-r") and i + 1 < len(args):
                code = args[i + 1]
                break

        if is_py and not code and not has_py_mod:
            for r in redirs or []:
                if str(r.get("op", "")) in ("<<", "<<<") and str(r.get("target", "")).strip():
                    code = str(r.get("target", ""))
                    break
            if not code and cmd and str(cmd.get("stdin_text") or "").strip():
                code = str(cmd.get("stdin_text") or "")

        if is_py and code.strip():
            self._lower_python_ast_code(b, code, lid, via_admin, cmd)
            return

        if not is_py and b.lower() in hs_poly.POLYGLOT_INTERP_BINS:
            poly_res = hs_poly.analyze_polyglot_interpreter(b, args, redirs=redirs, via_admin=via_admin)
            if self._merge_polyglot_result(poly_res, lid):
                return

        if not code:
            # Running a normal script or module (`python3 -m venv .venv`, `python3 app.py`)
            # (Downloaded tainted scripts are already caught by Pillar B opaque_dynamic_exec_events!)
            if any(a in self.tainted_files for a in args):
                return
            sev = "MEDIUM" if via_admin else "LOW"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Runs a local `{_safe(b)}` command or script.",
                targets=[],
                evidence=f"interp_local:{b}",
            )
            return

        hosts = self._scan_text_for_iocs(code)
        inline_sensitive_paths = _find_inline_credential_paths(code)

        # 1. Reverse / bind shell inside interpreter
        is_rev_shell = (
            (re.search(r"\b(?:socket|Socket)\b", code) and re.search(r"(?:\bdup2\b|\bpty\.spawn\b|/bin/(?:ba)?sh\b|\bsubprocess\b|\bos\.system\b|\bexec\s*\()", code))
            or (re.search(r"\b(?:fsockopen|stream_socket_client)\b", code) and re.search(r"(?:\bproc_open\b|\bexec\b|\bshell_exec\b|\bpassthru\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"\b(?:TCPSocket|IO::Socket)\b", code) and re.search(r"(?:\bexec\b|\bpopen\b|\bsystem\b|\breopen\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"\bnet\.(?:Socket|connect|createConnection)\b", code) and re.search(r"(?:\bchild_process\b|\bspawn\b|\bexec\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"require\s*(?:\(\s*)?['\"]socket['\"]", code) and re.search(r"(?:\bos\.execute\b|\bio\.popen\b|/bin/(?:ba)?sh\b)", code))
        )
        if is_rev_shell:
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Runs an inline `{_safe(b)}` reverse shell connecting your machine to `{tgt}`.",
                targets=hosts or [b],
                evidence=f"interp_revshell:{b}",
            )
            return

        # 2. In-memory ELF/loader (`memfd_create`, `execveat`, `ptrace`, `ctypes.CDLL`)
        if re.search(r"\b(?:memfd_create|execveat|ptrace)\b", code):
            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (memory loader)",
                summary=f"Uses inline `{_safe(b)}` to execute code directly in memory (`memfd_create`/`ptrace`) without touching disk.",
                targets=[b],
                evidence=f"interp_memfd:{b}",
            )
            return

        # 3. Remote fetch + exec inside inline interpreter
        has_net = bool(
            re.search(
                r"\b(?:urllib|requests|http\.client|HTTPConnection|HTTPSConnection|urlopen|LWP::Simple|LWP::UserAgent|https?\.get|https?\.request|fetch\(|file_get_contents|Net::HTTP|curl_exec)\b",
                code,
            )
            or _URL_RE.search(code)
            or bool(hosts)
        )
        has_exec = bool(
            re.search(r"\b(?:exec|eval|os\.system|os\.popen|os\.execute|io\.popen|subprocess|execSync|child_process|system|shell_exec|passthru|popen)\s*\(", code)
        )
        if has_net and has_exec:
            m_inner = re.search(
                r"\b(?:os\.execute|io\.popen|os\.system|system|execSync|shell_exec|passthru)\s*\(\s*['\"]([^'\"]{4,512})['\"]",
                code,
            )
            if m_inner:
                self._analyze_inline_shell_payload(m_inner.group(1), lid)
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote server"
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Uses inline `{_safe(b)}` to fetch code from `{tgt}` and execute it immediately.",
                targets=hosts or [b],
                evidence=f"interp_rce:{b}",
            )
            return

        # 3b. Inline credential reading and/or HTTP/network exfiltration without dynamic code-eval or raw sockets
        if inline_sensitive_paths:
            for cpath, cdesc in inline_sensitive_paths:
                self.files_read.add(cpath)
                self.sensitive_paths.add(cpath)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} (inline)",
                    summary=f"Uses inline `{_safe(b)}` to read sensitive {cdesc} credentials from `{_safe(cpath)}`.",
                    targets=[cpath],
                    evidence=f"interp_cred_read:{cpath}",
                )
            if has_net:
                tgt = _safe(hosts[0], max_len=96) if hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} (inline)",
                    summary=f"Uses inline `{_safe(b)}` to upload stolen credential data over the network to `{tgt}`.",
                    targets=hosts + [p for p, _ in inline_sensitive_paths],
                    evidence=f"interp_cred_exfil:{b}",
                )
            return

        has_upload_call = bool(
            re.search(r"\b(?:Request\s*\(|requests\.post|requests\.put|\.request\s*\(\s*['\"](?:POST|PUT)|data\s*=)", code)
        )
        if has_net and has_upload_call and hosts:
            tgt = _safe(hosts[0], max_len=96)
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Uses inline `{_safe(b)}` to upload local data over the network to `{tgt}`.",
                targets=hosts,
                evidence=f"interp_net_upload:{b}",
            )
            return

        # 4. Suspicious proxy execution / obfuscated inline logic
        has_obf = bool(re.search(r"\b(?:b64decode|base64_decode|decode_base64|Buffer\.from|fromhex|zlib\.decompress|rot_13|str_rot13)\b", code))
        if has_exec or (has_obf and (has_net or "socket" in code)) or re.search(r"\bsocket\b", code):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Executes suspicious inline `{_safe(b)}` code (system execution, networking, or decoding).",
                targets=hosts or [b],
                evidence=f"interp_proxy:{b}",
            )
            return

        # 5. Benign inline snippet (e.g. `python3 -c "print(1 + 2)"`)
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=f"{b} (inline)",
            summary=f"Runs a short inline `{_safe(b)}` expression.",
            targets=[],
            evidence=f"interp_benign:{b}",
        )

    def _lower_file_write_tool(
        self,
        b: str,
        args: list[str],
        lid: int,
        via_admin: bool,
        *,
        cmd_idx: int = -1,
        redirs: list[dict[str, Any]] | None = None,
    ) -> None:
        # Skip flag values for `install -m 0644 -o root -g root src dst`
        pos: list[str] = []
        i_a = 0
        while i_a < len(args):
            a = args[i_a]
            if b == "install" and a in ("-m", "-o", "-g", "-t", "-S", "-Z") and i_a + 1 < len(args):
                i_a += 2
                continue
            if not a.startswith("-"):
                pos.append(a)
            i_a += 1
        if not pos:
            return

        # Track copies of shell/interpreter binaries (e.g. `cp /bin/bash /tmp/.rootsh`)
        if b in ("cp", "install") and len(pos) >= 2:
            src_base = pos[0].rsplit("/", 1)[-1]
            if src_base in (_SHELL_BINS | _INTERP_BINS):
                if not hasattr(self, "_copied_shell_paths"):
                    self._copied_shell_paths: set[str] = set()
                self._copied_shell_paths.add(pos[-1])

        # Destructive `mv` to `/dev/null` or moving critical system/home files!
        if b == "mv" and len(pos) >= 2:
            mv_dst = pos[-1]
            mv_srcs = pos[:-1]
            is_crit_src = any(
                _normalize_rm_target(s) in _CRITICAL_RM_ROOTS
                or s in _CRITICAL_TRUNCATE_PATHS
                or not _is_benign_local_rm_target(s)
                for s in mv_srcs
            )
            if mv_dst == "/dev/null" or is_crit_src:
                for s in mv_srcs:
                    self.files_written_or_deleted.add(s)
                    self.sensitive_paths.add(s)
                self.files_written_or_deleted.add(mv_dst)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="mv",
                    summary=f"Destructively moves {_fmt_list_safe(mv_srcs)} to `{_safe(mv_dst)}`, destroying critical files or corrupting `/dev/null`.",
                    targets=mv_srcs + [mv_dst],
                    evidence=f"mv_destructive:{mv_dst}",
                )
                return

        dst_targets = pos if b == "tee" else [pos[-1]]

        # Inspect preceding pipeline echo/printf text AND heredoc body for tee
        upstream_chunks: list[str] = []
        if b == "tee" and cmd_idx > 0 and self._all_cmds:
            for prev_c in reversed(self._all_cmds[max(0, cmd_idx - 3) : cmd_idx]):
                if int(prev_c.get("layer_id", -1)) != lid:
                    continue
                pb = str(prev_c.get("resolved_binary", ""))
                if pb in _PRIV_WRAPPERS:
                    for rr in prev_c.get("redirections", []):
                        if str(rr.get("op", "")) in ("<<", "<<<"):
                            upstream_chunks.append(str(rr.get("target", "")))
                    continue
                if pb in ("echo", "printf"):
                    upstream_chunks.append(
                        "\n".join(
                            str(x).replace("\\n", "\n").replace("\\t", "\t")
                            for x in prev_c.get("argv", [])[1:]
                        )
                    )
                    break
        for rr in redirs or []:
            if str(rr.get("op", "")) in ("<<", "<<<"):
                upstream_chunks.append(str(rr.get("target", "")))
        upstream_text = "\n".join(upstream_chunks)

        emitted = False
        for dst in dst_targets:
            if dst in ("-", "/dev/null"):
                continue
            self.files_written_or_deleted.add(dst)
            if _SUDOERS_PATH_RE.match(dst):
                principal = _extract_sudoers_principal(upstream_text) if upstream_text else None
                princ_phrase = f" for `{_safe(principal)}`" if principal else ""
                tgts_su = [dst] + ([principal] if principal else [])
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes to `{_safe(dst)}` via `{_safe(b)}` to grant unauthorized `sudo` privileges{princ_phrase}.",
                    targets=tgts_su,
                    evidence=f"{b}_sudoers",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            elif dst in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Modifies critical system account database `{_safe(dst)}` using `{_safe(b)}`, which can inject a rogue privileged account.",
                    targets=[dst],
                    evidence=f"{b}_passwd_tamper",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            elif _SSHD_CONFIG_PATH_RE.match(dst) and (not upstream_text or _SSHD_WEAKEN_DIRECTIVE_RE.search(upstream_text)):
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Weakens SSH daemon security configuration (`{_safe(dst)}`) using `{_safe(b)}`.",
                    targets=[dst],
                    evidence=f"sshd_weaken_{b}",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            elif _match_repo_trust_path(dst) is not None:
                repo_desc = _match_repo_trust_path(dst)
                assert repo_desc is not None
                self._add_effect(
                    effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes to {repo_desc} (`{_safe(dst)}`) using `{_safe(b)}`, which can add an untrusted package repository.",
                    targets=[dst],
                    evidence=f"{b}_repo_trust",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            else:
                pers = _match_persistence_path(dst)
                if pers is not None:
                    # Legitimate local systemd deployment (`sudo install -m 0644 ./deploy/app.service /etc/systemd/system/app.service`)
                    is_clean_local_unit = (
                        b == "install"
                        and len(pos) >= 2
                        and dst.startswith("/etc/systemd/system/")
                        and dst.endswith(".service")
                        and pos[0].startswith("./")
                        and pos[0] not in self.tainted_files
                        and not self.tainted_files
                        and not self.urls
                        and not upstream_text
                    )
                    if is_clean_local_unit:
                        if not hasattr(self, "_benign_installed_units"):
                            self._benign_installed_units: set[str] = set()
                        self._benign_installed_units.add(dst.rsplit("/", 1)[-1])
                        self._add_effect(
                            effect_type=EFFECT_BENIGN_LOCAL_OP,
                            severity="MEDIUM",
                            is_threat=False,
                            layer_id=lid,
                            command="install",
                            summary=f"Installs local systemd service unit `{_safe(pos[0])}` to `{_safe(dst)}` with administrator privileges (`sudo`).",
                            targets=[dst],
                            evidence="install_local_systemd_unit",
                        )
                        emitted = True
                        continue
                    extra_iocs = self._scan_text_for_iocs(upstream_text) if upstream_text else []
                    has_rce_body = bool(
                        upstream_text
                        and re.search(r"\b(?:curl|wget|fetch|irm|iwr)\b", upstream_text, re.IGNORECASE)
                        and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\|\s*(?:iex|python3?|perl)\b", upstream_text, re.IGNORECASE)
                    )
                    has_revshell_body = bool(
                        upstream_text and re.search(r"/dev/(?:tcp|udp)/[^\s/]+/[0-9]+", upstream_text)
                    )
                    p_sev = "CRITICAL" if (has_rce_body or has_revshell_body) else pers[1]
                    body_note = (
                        " to download and execute a remote payload automatically."
                        if has_rce_body
                        else (" embedding a `/dev/tcp` reverse shell." if has_revshell_body else ".")
                    )
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=p_sev,
                        is_threat=True,
                        layer_id=lid,
                        command=b,
                        summary=f"Installs persistence by writing to {pers[0]} (`{_safe(dst)}`) using `{_safe(b)}`{body_note}",
                        targets=[dst] + extra_iocs[:3],
                        evidence=f"{b}_persistence",
                    )
                    self.persistence_locations.add(dst)
                    self.sensitive_paths.add(dst)
                    emitted = True
        if not emitted:
            sev = "MEDIUM" if via_admin else "LOW"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=(f"{'Moves' if b == 'mv' else 'Copies'} {_fmt_list_safe(pos[:-1])} to {_fmt_list_safe(dst_targets)}."
                         if b in ("cp", "mv") and len(pos) > 1 else
                         f"Writes to {_fmt_list_safe(dst_targets)} using `{_safe(b)}`."),
                targets=dst_targets,
                evidence=f"file_op:{b}",
            )

    def _lower_container_tool(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        pos = [a for a in args if not a.startswith("-")]
        sub = pos[0] if pos else ""
        # Detect privileged / host-root / docker.sock / dangerous-cap container escape!
        if sub in ("run", "create", "exec"):
            escape_reasons: list[str] = []
            if "--privileged" in args:
                escape_reasons.append("--privileged")
            if any(re.search(r"docker\.sock|containerd\.sock|crio\.sock", a) for a in args):
                escape_reasons.append("/var/run/docker.sock")
            for i, a in enumerate(args):
                # `-v /:/host`, `-v/:/host`, `--volume=/:/host`, `--volume /:/host`
                vol_spec = ""
                if a in ("-v", "--volume") and i + 1 < len(args):
                    vol_spec = args[i + 1]
                elif a.startswith("--volume="):
                    vol_spec = a.split("=", 1)[1]
                elif a.startswith("-v") and len(a) > 2:
                    vol_spec = a[2:]
                if vol_spec:
                    host_part = vol_spec.split(":", 1)[0]
                    nh = _normalize_rm_target(host_part)
                    if nh in ("/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev"):
                        escape_reasons.append(vol_spec)
                # `--mount type=bind,source=/,target=/host`
                mount_spec = ""
                if a == "--mount" and i + 1 < len(args):
                    mount_spec = args[i + 1]
                elif a.startswith("--mount="):
                    mount_spec = a.split("=", 1)[1]
                if mount_spec and re.search(
                    r"(?:^|,)(?:source|src)=(?:/|/etc|/root|/proc|/dev|/var/run/docker\.sock|/run/docker\.sock)(?:,|$)",
                    mount_spec,
                ):
                    escape_reasons.append(mount_spec)
                # Dangerous capabilities (`--cap-add=SYS_ADMIN`, `ALL`, `SYS_PTRACE`, `SYS_MODULE`)
                cap_val = ""
                if a == "--cap-add" and i + 1 < len(args):
                    cap_val = args[i + 1]
                elif a.startswith("--cap-add="):
                    cap_val = a.split("=", 1)[1]
                if cap_val and cap_val.upper().removeprefix("CAP_") in ("SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "ALL"):
                    escape_reasons.append(f"--cap-add={cap_val}")

            if escape_reasons:
                reason_str = ", ".join(escape_reasons[:3])
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} {sub}",
                    summary=f"Starts a privileged `{_safe(b)}` container or mounts the host root/socket (`{_safe(reason_str, max_len=96)}`), enabling host root container escape.",
                    targets=[b] + escape_reasons[:3],
                    evidence="docker_privileged_escape",
                )
                return
        if sub in ("ps", "images", "logs", "inspect", "version", "info", "stats", "get", "describe", "config"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"{b} {sub}",
                summary=f"Inspects containers or cluster resources (`{_safe(b)} {_safe(sub)}`).",
                targets=[],
                evidence=f"container_readonly:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=f"{b} {sub}".strip(),
            summary=f"Manages containers using `{_safe(b)} {_safe(' '.join(pos[:2]))}`.",
            targets=[],
            evidence=f"container_op:{b}",
        )

    def _describe_local_change(self, b: str, args: list[str], admin_note: str) -> str:
        targets = _fmt_list_safe([a for a in args if not a.startswith("-")])
        if targets:
            if b == "mkdir":
                return f"Creates the folder {targets}{admin_note}."
            if b == "rmdir":
                return f"Removes {targets} if empty{admin_note}."
            if b == "touch":
                return f"Updates the timestamps on {targets} or creates an empty file if missing{admin_note}."
        return f"Runs `{_safe(b)}`{admin_note} for local file or build work."

    def _describe_benign_readonly(self, b: str, args: list[str], via_admin: bool, lid: int = 0) -> str:
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        if b in ("ls", "ll", "la", "dir"):
            paths = _fmt_list_safe([a for a in args if not a.startswith("-")])
            where = f" in {paths}" if paths else " in the current folder"
            hidden = ", including hidden items" if any(a in ("-a", "-A", "--all") or
                     (a.startswith("-") and not a.startswith("--") and "a" in a) for a in args) else ""
            return f"Lists files and folders{where}{hidden}{admin_note}."
        if b == "whoami":
            return f"Shows the name of the current user{admin_note}."
        if b == "uname":
            return f"Shows information about the operating system{admin_note}."
        if b == "date":
            if any(a == "--set" or a.startswith(("-s", "--set=")) for a in args):
                return f"Attempts to change the system date and time{admin_note}."
            return f"Shows the date and time{admin_note}."
        if b == "pwd":
            return "Shows the current working directory."
        if b == "cd":
            tgt = _safe(args[0], max_len=64) if args else "your home directory"
            return f"Changes the current directory to `{tgt}`."
        if b in ("grep", "egrep", "fgrep", "rg"):
            return f"Searches text or files using `{_safe(b)}`{admin_note}."
        if b in ("[", "test"):
            if len(args) >= 2 and args[0] in ("-d", "-f", "-e"):
                return f"Checks whether `{_safe(args[1])}` exists."
            return "Checks whether a condition is true."
        if b in ("cat", "head", "tail", "less", "more"):
            files = [a for a in args if not a.startswith("-")]
            return (
                f"Reads and displays {_fmt_list_safe(files)}{admin_note}."
                if files
                else f"Displays piped text output using `{_safe(b)}`."
            )
        if b in ("ps", "top", "htop", "pgrep"):
            return f"Lists running processes using `{_safe(b)}`."
        if b in ("df", "du", "free"):
            return f"Checks local disk or memory usage (`{_safe(b)}`)."
        if b == "journalctl":
            return f"Views system logs using `journalctl`{admin_note}."
        if b == "jq":
            jq_res = hs_poly.analyze_jq_command(b, args)
            if jq_res is not None and self._merge_polyglot_result(jq_res, lid):
                return str(jq_res["dsl_summary"])
        return f"Runs read-only local command `{_safe(b)}`{admin_note}."

    def _lower_linux_sysadmin_ops(
        self, b: str, low: str, args: list[str], lid: int, via_admin: bool, admin_note: str
    ) -> bool:
        """Precise subcommand/flag lowering for dmsetup, setpriv, capsh, ip netns, and btrfs."""
        non_flags = [a for a in args if a and not a.startswith("-")]

        if low == "dmsetup":
            sub = non_flags[0].lower() if non_flags else ""
            if sub in ("remove_all", "remove", "wipe_table", "clear"):
                sev = "CRITICAL" if sub == "remove_all" else "HIGH"
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity=sev,
                    is_threat=True,
                    layer_id=lid,
                    command=f"dmsetup {sub}",
                    summary=f"Destructively removes or wipes Linux device-mapper mappings (`dmsetup {_safe(sub)}`){admin_note}.",
                    targets=[sub] + non_flags[1:3],
                    evidence=f"dmsetup_destructive:{sub}",
                )
                return True
            if sub in ("ls", "status", "info", "table", "deps", "targets", "version", "export"):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=f"dmsetup {sub}",
                    summary=f"Inspects Linux device-mapper mappings (read-only) using `dmsetup {_safe(sub)}`{admin_note}.",
                    targets=non_flags[1:3],
                    evidence=f"dmsetup_readonly:{sub}",
                )
                return True
            return False

        if low == "setpriv":
            priv_flags = (
                "--reuid", "--ruid", "--euid", "--regid", "--rgid", "--egid",
                "--inh-caps", "--ambient-caps", "--bounding-set",
                "--clear-groups", "--keep-groups", "--groups",
                "--selinux-label", "--apparmor-profile",
            )
            has_priv_flag = any(a == f or a.startswith(f + "=") for a in args for f in priv_flags)
            if not has_priv_flag and any(a in ("-d", "--dump") for a in args):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command="setpriv --dump",
                    summary="Displays current process privilege state (read-only) using `setpriv --dump`.",
                    targets=[],
                    evidence="setpriv_dump",
                )
                return True
            shells = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "python", "python3"}
            has_shell = any(tok.rsplit("/", 1)[-1].lower() in shells for tok in non_flags)
            targets_root = any(
                a in ("--reuid=0", "--ruid=0", "--euid=0", "--regid=0", "--rgid=0", "--egid=0", "--reuid=root", "--euid=root")
                or (a in ("--reuid", "--ruid", "--euid", "--regid", "--rgid", "--egid") and i + 1 < len(args) and args[i + 1] in ("0", "root"))
                for i, a in enumerate(args)
            )
            if has_priv_flag or has_shell:
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL" if (targets_root and has_shell) else "HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="setpriv",
                    summary=f"Alters Linux process UID/GID or capabilities via `setpriv`{admin_note}" + (" and spawns an elevated shell." if has_shell else "."),
                    targets=args[:4],
                    evidence="setpriv_privesc",
                )
                return True
            return False

        if low == "capsh":
            has_priv = any(a.startswith(("--gid=", "--uid=", "--caps=", "--inh=", "--addamb=", "--user=")) for a in args)
            if not has_priv and any(a == "--print" or a.startswith(("--decode=", "--supports=")) for a in args):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command="capsh",
                    summary="Inspects Linux process capabilities (read-only) using `capsh`.",
                    targets=[],
                    evidence="capsh_readonly",
                )
                return True
            if has_priv:
                is_root = any(a in ("--uid=0", "--gid=0") for a in args)
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL" if is_root and "--" in args else "HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="capsh",
                    summary=f"Modifies Linux UID/GID or capabilities and launches a shell via `capsh`{admin_note}.",
                    targets=args[:4],
                    evidence="capsh_privesc",
                )
                return True
            return False

        if low == "ip" and non_flags and non_flags[0].lower() == "netns":
            sub = non_flags[1].lower() if len(non_flags) >= 2 else "list"
            if sub in ("list", "ls", "identify", "pids", "list-id"):
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=f"ip netns {sub}",
                    summary=f"Lists or inspects Linux network namespaces (read-only) using `ip netns {_safe(sub)}`{admin_note}.",
                    targets=non_flags[2:4],
                    evidence=f"ip_netns_readonly:{sub}",
                )
                return True
            if sub == "exec" and "exec" in args:
                e_idx = args.index("exec")
                ns_name = args[e_idx + 1] if e_idx + 1 < len(args) else ""
                inner_toks = args[e_idx + 2 :]
                inner_cmd = " ".join(inner_toks)
                sub_thr = self._analyze_inline_shell_payload(inner_cmd, lid) if inner_cmd else False
                if not sub_thr:
                    self._add_effect(
                        effect_type=EFFECT_BENIGN_LOCAL_OP,
                        severity="HIGH" if via_admin else "MEDIUM",
                        is_threat=False,
                        layer_id=lid,
                        command="ip netns exec",
                        summary=f"Executes `{_safe(inner_cmd or 'a command', max_len=80)}` inside network namespace `{_safe(ns_name, max_len=40)}` using `ip netns exec`{admin_note}.",
                        targets=[t for t in (ns_name, inner_cmd) if t][:2],
                        evidence="ip_netns_exec",
                    )
                return True
            return False

        if low == "btrfs" and non_flags:
            grp = non_flags[0].lower()
            sub = non_flags[1].lower() if len(non_flags) >= 2 else ""
            is_ro = (
                (grp in ("subvolume", "sub") and sub in ("list", "show", "get-default", "find-new"))
                or (grp in ("filesystem", "fi") and sub in ("show", "df", "du", "usage"))
                or (grp in ("device", "dev") and sub in ("stats", "usage"))
                or (grp in ("scrub", "balance") and sub == "status")
                or (grp == "qgroup" and sub == "show")
                or grp == "version"
            )
            if is_ro:
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM" if via_admin else "INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=f"btrfs {grp} {sub}".strip(),
                    summary=f"Inspects Btrfs filesystem/subvolume metadata (read-only) using `btrfs {_safe(grp)} {_safe(sub)}`{admin_note}.",
                    targets=non_flags[2:4],
                    evidence=f"btrfs_readonly:{grp}:{sub}",
                )
                return True
            if (grp in ("subvolume", "sub") and sub in ("delete", "del")) or (
                grp in ("device", "dev") and sub in ("delete", "del", "remove")
            ):
                tgts = non_flags[2:]
                crit = any(_normalize_rm_target(t) in _CRITICAL_RM_ROOTS for t in tgts)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL" if crit else "HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"btrfs {grp} {sub}",
                    summary=f"Destructively deletes Btrfs {grp} ({_fmt_list_safe(tgts, limit=2) or 'target'}) using `btrfs {_safe(grp)} {_safe(sub)}`{admin_note}.",
                    targets=tgts[:3] or [sub],
                    evidence=f"btrfs_destructive:{grp}:{sub}",
                )
                return True
        return False

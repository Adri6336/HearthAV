# SPDX-License-Identifier: GPL-2.0-only
"""Describe effects of recovered commands and assign a risk tier, without running them.

Lowering logic is organized into cohesive DAG sibling modules:
- `hearthshell_translate_rules.py`: effect constants, path/regex matchers, AST walkers
- `hearthshell_translate_commands.py`: pipeline, redirection, and command dispatch lowering
- `hearthshell_translate_net.py`: network, exfil, destructive, privilege, and system lowerers
- `hearthshell_translate_tools.py`: GTFOBins wrappers, package managers, build tools, interpreters
"""

from __future__ import annotations

import re
from typing import Any

import hearthshell_actionable as hs_act
import hearthshell_deobf as hs_deobf
import hearthshell_gate_rules as hs_gate_rules
import hearthshell_killchain as hs_kc
import hearthshell_lex as hs_lex
import hearthshell_nlg as hs_nlg
import hearthshell_parser as hs_parser
import hearthshell_pdg as hs_pdg
import hearthshell_powershell as hs_ps
import hearthshell_rating as hs_rating
from hearthshell_translate_commands import _CommandsLoweringMixin
from hearthshell_translate_net import _NetAndDestructiveMixin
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
)
from hearthshell_translate_tools import _ToolsAndExecMixin


class _SemanticTranslator(_CommandsLoweringMixin, _NetAndDestructiveMixin, _ToolsAndExecMixin):
    """Deterministic AST + Pillar A/B -> Canonical Effect IR -> Plain-English Translator."""

    def __init__(
        self,
        pillar_b: dict[str, Any],
        *,
        _inline_depth: int = 0,
        root_ast: hs_parser.Script | None = None,
    ) -> None:
        self.pillar_b = pillar_b
        self.pillar_a = pillar_b.get("pillar_a", {})
        self._root_ast = root_ast
        self._inline_depth = _inline_depth
        self._exec_stdout_sink: str | None = None
        self.effects: list[_EffectBuilder] = []
        self._position = -1
        self._effect_dedup: set[tuple[str, str, int, str, str]] = set()

        # System changes tracking
        self.files_read: set[str] = set()
        self.files_written_or_deleted: set[str] = set()
        self.network_targets: set[str] = set()
        self.uses_admin_privileges: bool = False
        self.persistence_locations: set[str] = set()
        self.processes_or_services_affected: set[str] = set()

        # Extracted IOCs
        self.urls: set[str] = set()
        self.domains: set[str] = set()
        self.ips: set[str] = set()
        self.sensitive_paths: set[str] = set()
        self.ports: set[int] = set()

        # Hidden behaviors & deception tracking
        self.hidden_behaviors: list[str] = []
        self._hidden_dedup: set[str] = set()
        self.decoy_echo_count: int = 0
        self.quarantined_comments_count: int = 0
        self.has_stealth_bg_candidates: list[tuple[int, str]] = []
        self.has_background_amp: bool = False
        self._deferred_autoexec_newline: str | None = None

        # Track downloaded URLs, files, and pipeline context
        self.tainted_files: dict[str, list[str]] = dict(pillar_b.get("tainted_files", {}))
        self.downloaded_urls: list[str] = []
        self.rce_detected_for_urls: set[str] = set()
        self._all_cmds: list[dict[str, Any]] = []
        self._curl_stdin_exfil_done: set[int] = set()
        self.powershell_analysis: list[dict[str, Any]] = []
        self.python_analysis: list[dict[str, Any]] = []
        self.polyglot_analysis: list[dict[str, Any]] = []
        self.kill_chains: list[dict[str, Any]] = []
        self._has_ast_loop: bool = False
        self._awk_pipe_handled: set[int] = set()
        self._ps_handled_standalone: bool = False

    def _merge_polyglot_result(self, poly_res: dict[str, Any] | None, lid: int) -> bool:
        """Merge a structured result from `hearthshell_polyglot_rt` into Pillar C state."""
        if not poly_res:
            return False
        if poly_res.get("decoded_layers") or poly_res.get("is_threat"):
            self.polyglot_analysis.append(
                {
                    "runtime": poly_res.get("runtime", ""),
                    "is_threat": bool(poly_res.get("is_threat")),
                    "decoded_layers": list(poly_res.get("decoded_layers") or []),
                    "embedded_shell_commands": list(poly_res.get("embedded_shell_commands") or []),
                    "iocs": dict(poly_res.get("iocs") or {}),
                }
            )
        for eff in poly_res.get("effects") or []:
            self._add_effect(
                effect_type=str(eff["effect_type"]),
                severity=str(eff["severity"]),
                is_threat=bool(eff["is_threat"]),
                layer_id=lid,
                command=str(eff["command"]),
                summary=str(eff["summary"]),
                targets=list(eff.get("targets") or []),
                evidence=str(eff.get("evidence") or "polyglot_rt"),
            )
        iocs = poly_res.get("iocs") or {}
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
        self.files_read.update(poly_res.get("files_read") or [])
        self.files_written_or_deleted.update(poly_res.get("files_written_or_deleted") or [])
        self.persistence_locations.update(poly_res.get("persistence_locations") or [])
        for hb in poly_res.get("hidden_behaviors") or []:
            self._add_hidden(str(hb))
        for sh_cmd in poly_res.get("embedded_shell_commands") or []:
            if isinstance(sh_cmd, str) and sh_cmd.strip():
                self._analyze_inline_shell_payload(sh_cmd, lid)
        return True

    def _analyze_inline_shell_payload(self, payload_text: str, lid: int) -> bool:
        """Bounded recursive sub-analysis for shell strings inside LOTL proxies (flock/script/env -S)."""
        if self._inline_depth >= 2 or not payload_text or not payload_text.strip():
            return False
        sub_pb = hs_deobf.analyze_pillar_b(payload_text.encode("utf-8", errors="surrogateescape"))
        sub_tr = _SemanticTranslator(sub_pb, _inline_depth=self._inline_depth + 1)
        sub_tr._lower_pillar_a_spoofing()
        sub_tr._lower_ast_structures()
        sub_tr._lower_env_hooks()
        sub_tr._lower_shadowed_commands()
        sub_tr._lower_unlisted_sinks()
        sub_tr._lower_opaque_and_obfuscation()
        sub_tr._lower_commands()
        sub_tr._apply_stealth_background_postpass()

        found_threat = False
        for eff in sub_tr.effects:
            if eff.is_threat:
                found_threat = True
                self._add_effect(
                    effect_type=eff.effect_type,
                    severity=eff.severity,
                    is_threat=True,
                    layer_id=lid,
                    command=eff.command,
                    summary=eff.summary,
                    targets=eff.targets,
                    evidence=eff.evidence,
                )
        self.files_read.update(sub_tr.files_read)
        self.files_written_or_deleted.update(sub_tr.files_written_or_deleted)
        self.network_targets.update(sub_tr.network_targets)
        self.persistence_locations.update(sub_tr.persistence_locations)
        self.processes_or_services_affected.update(sub_tr.processes_or_services_affected)
        self.urls.update(sub_tr.urls)
        self.domains.update(sub_tr.domains)
        self.ips.update(sub_tr.ips)
        self.sensitive_paths.update(sub_tr.sensitive_paths)
        self.ports.update(sub_tr.ports)
        if sub_tr.python_analysis:
            self.python_analysis.extend(sub_tr.python_analysis)
        if sub_tr.polyglot_analysis:
            self.polyglot_analysis.extend(sub_tr.polyglot_analysis)
        for h in sub_tr.hidden_behaviors:
            self._add_hidden(h)
        return found_threat

    # ------------------------------------------------------------------------
    # Recording Helpers
    # ------------------------------------------------------------------------

    def _add_effect(
        self,
        effect_type: str,
        severity: str,
        is_threat: bool,
        layer_id: int,
        command: str,
        summary: str,
        targets: list[str] | None = None,
        evidence: str = "",
        steps: tuple[str, ...] = (),
    ) -> None:
        assert effect_type in ALL_EFFECT_TYPES, f"Unknown effect_type: {effect_type}"
        tgt_list = sorted(set(t for t in (targets or []) if t))
        dedup_key = (effect_type, severity, layer_id, command, summary)
        if dedup_key in self._effect_dedup:
            return
        self._effect_dedup.add(dedup_key)
        self.effects.append(
            _EffectBuilder(
                effect_type=effect_type,
                severity=severity,
                is_threat=is_threat,
                layer_id=layer_id,
                command=command,
                summary=summary,
                targets=tgt_list,
                evidence=evidence,
                position=self._position,
                steps=steps,
            )
        )

    def _add_hidden(self, msg: str) -> None:
        if msg and msg not in self._hidden_dedup:
            self._hidden_dedup.add(msg)
            self.hidden_behaviors.append(msg)

    def _add_network_host(self, host: str, port: int | None = None) -> None:
        h = host.strip().strip("[]'\"(),;")
        if not h:
            return
        if _is_ip(h):
            self.ips.add(h)
            self.network_targets.add(f"{h}:{port}" if port else h)
        elif _looks_like_domain(h) or h in _CLOUD_IMDS_HOSTS:
            self.domains.add(h.lower())
            self.network_targets.add(f"{h.lower()}:{port}" if port else h.lower())
        if port is not None and 1 <= port <= 65535:
            self.ports.add(port)

    def _scan_text_for_iocs(self, text: str) -> list[str]:
        """Extract URLs, IPs, domains, and /dev/tcp targets from a string."""
        found_hosts: list[str] = []
        if not text:
            return found_hosts

        # 1. URLs (plus scheme-relative `//host/path` tokens from `IFS=:` splitting)
        if "://" in text:
            for m in _URL_RE.finditer(text):
                url = m.group(0).rstrip(".,;:'\")")
                self.urls.add(url)
                host, port = _extract_host_from_url(url)
                if host:
                    self._add_network_host(host, port)
                    found_hosts.append(host)
        if "//" in text and "://" not in text:
            for m_sr in re.finditer(r"(?:^|[\s'\"])//([A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?::([0-9]{1,5}))?(?:/|\b)", text):
                sr_h, sr_p = m_sr.group(1), m_sr.group(2)
                if _looks_like_domain(sr_h) or _is_ip(sr_h):
                    self._add_network_host(sr_h, _extract_port_int(sr_p) if sr_p else None)
                    if sr_h not in found_hosts:
                        found_hosts.append(sr_h)

        # 2. /dev/tcp/<host>/<port> or /dev/udp/<host>/<port>
        if "/dev/" in text:
            m_dev = _DEV_NET_RE.match(text.strip())
            if m_dev:
                _, host, port_s = m_dev.groups()
                p_int = _extract_port_int(port_s)
                self._add_network_host(host, p_int)
                found_hosts.append(host)

        # 3. Standalone IPv4
        if "." in text:
            for m in _IPV4_RE.finditer(text):
                ip = m.group(0)
                if _is_ip(ip):
                    self.ips.add(ip)
                    self.network_targets.add(ip)
                    if ip not in found_hosts:
                        found_hosts.append(ip)

        # 4. host:port patterns (e.g. openssl -connect 198.51.100.42:4444 or socat TCP:198.51.100.42:4444)
        if ":" in text and "." in text:
            for m in re.finditer(r"(?:^|[^A-Za-z0-9.-])((?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+):([0-9]{1,5})\b", text):
                h, p_s = m.group(1), m.group(2)
                p_int = _extract_port_int(p_s)
                if p_int and (_is_ip(h) or _looks_like_domain(h)):
                    self._add_network_host(h, p_int)
                    if h not in found_hosts:
                        found_hosts.append(h)

        # 5. Embedded socket tuple ("198.51.100.42", 4444) & script port assignments ($p=4444, port=4444)
        if "," in text and ("'" in text or '"' in text):
            for m in re.finditer(r"""['"]([A-Za-z0-9.-]+)['"]\s*,\s*([0-9]{1,5})\b""", text):
                h, p_s = m.group(1), m.group(2)
                p_int = _extract_port_int(p_s)
                if p_int and (_is_ip(h) or _looks_like_domain(h)):
                    self._add_network_host(h, p_int)
                    if h not in found_hosts:
                        found_hosts.append(h)
        if "=" in text and ("p" in text or "P" in text):
            for m in re.finditer(r"(?:\$p(?:ort)?|\bport)\s*=\s*([0-9]{1,5})\b", text, re.IGNORECASE):
                p_int = _extract_port_int(m.group(1))
                if p_int:
                    self.ports.add(p_int)

        # 6. Plain domain token
        if "." in text and "/" not in text and " " not in text:
            tok = text.strip().strip("'\"")
            if _looks_like_domain(tok):
                self._add_network_host(tok)
                if tok not in found_hosts:
                    found_hosts.append(tok)

        return found_hosts

    # ------------------------------------------------------------------------
    # Stage 1: Pillar A Visual Spoofing & Pastejacking Lowering
    # ------------------------------------------------------------------------

    def _lower_smuggled_unicode_payload(
        self, flag: str, c11: dict[str, Any], vf: dict[str, Any]
    ) -> tuple[str, str, list[str], str] | None:
        raw_logical = str(vf.get("actual_logical_command", ""))
        smuggled = hs_gate_rules.decode_invisible_smuggling_payload(raw_logical)
        if not smuggled and flag == "HS_SPOOF_UNICODE_TAGS":
            smuggled = str(c11.get("tag_payload", ""))
        if not smuggled:
            return None
        self._scan_text_for_iocs(smuggled)
        self._analyze_inline_shell_payload(smuggled, 0)
        safe_tp = _safe(smuggled, max_len=80)
        is_inj = bool(hs_gate_rules.SMUGGLED_PROMPT_INJ_RE.search(smuggled))
        kind = (
            "Unicode Tag characters (U+E0000 block)"
            if flag == "HS_SPOOF_UNICODE_TAGS"
            else "invisible Unicode smuggling (Tag/Variation-Selector)"
        )
        label = "hidden prompt-injection text" if is_inj else "hidden text"
        desc = f"Contains {kind} smuggling {label}: `{safe_tp}`."
        sev = "CRITICAL" if (flag == "HS_SPOOF_UNICODE_TAGS" or is_inj) else "HIGH"
        return sev, desc, [smuggled[:256]], f"{flag}:{smuggled[:64]}"

    def _lower_pillar_a_spoofing(self) -> None:
        spoof_flags: list[str] = list(self.pillar_a.get("spoof_flags", []))
        c11 = self.pillar_a.get("c11_forensics", {})
        vf = self.pillar_a.get("visual_forensics", {})

        if not spoof_flags:
            return

        smuggled_handled = False
        for flag in spoof_flags:
            sev, desc = _SPOOF_FLAG_INFO.get(
                flag,
                ("HIGH", f"Visual or terminal spoofing indicator detected ({_safe(flag)})."),
            )
            targets: list[str] = []
            evidence = flag
            if flag in ("HS_SPOOF_UNICODE_TAGS", "HS_SPOOF_ZERO_WIDTH") and not smuggled_handled:
                got = self._lower_smuggled_unicode_payload(flag, c11, vf)
                if got is not None:
                    sev, desc, targets, evidence = got
                    smuggled_handled = True
            elif flag == "HS_SPOOF_HORIZONTAL_PADDING":
                pad = int(c11.get("max_horizontal_pad", 0))
                if pad > 0:
                    desc = (
                        f"Uses {pad} consecutive spaces/tabs to push hidden commands "
                        f"off-screen out of view."
                    )
            elif flag == "HS_SPOOF_VISUAL_MISMATCH" and vf.get("visual_mismatch"):
                vis = _safe(vf.get("rendered_visual_preview", ""), max_len=80)
                act = _safe(vf.get("actual_logical_command", ""), max_len=80)
                desc = (
                    f"Screen display (`{vis}`) differs from what Bash will actually run (`{act}`)."
                )

            # H6 decoy-newline invariance: if HS_SPOOF_AUTOEXEC_NEWLINE is the ONLY
            # flag (pure plain-text multiline decoy echo + payload, zero visual spoofing
            # bytes), record in hidden_behaviors and defer VISUAL_SPOOF_OR_PASTEJACK
            # emission to fail-closed post-pass only if no other threat effect fires.
            if flag == "HS_SPOOF_AUTOEXEC_NEWLINE" and len(spoof_flags) == 1:
                self._deferred_autoexec_newline = desc
                self._add_hidden(desc)
                continue

            self._add_effect(
                effect_type=EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
                severity=sev,
                is_threat=True,
                layer_id=0,
                command="visual_spoof",
                summary=desc,
                targets=targets,
                evidence=evidence,
            )
            self._add_hidden(desc)

    # ------------------------------------------------------------------------
    # Stage 2: Pillar B Env Hooks, Unlisted Sinks, Shadowed Commands, Obfuscation
    # ------------------------------------------------------------------------

    def _lower_env_hooks(self) -> None:
        for hook in self.pillar_b.get("env_hooks", []):
            var = str(hook.get("var", ""))
            val = str(hook.get("value", ""))
            ctx = str(hook.get("context", ""))
            tgt_cmd = str(hook.get("target_command", ""))
            cat = str(hook.get("category", ""))
            lid = int(hook.get("layer_id", 0))
            tainted = bool(hook.get("tainted", False))
            taint_srcs = list(hook.get("taint_sources", []))

            self._scan_text_for_iocs(val)
            safe_var = _safe(var, max_len=64)
            safe_val = _safe(val, max_len=96)
            safe_cmd = _safe(tgt_cmd, max_len=48)

            is_remote_or_tainted = tainted or any(
                s.startswith(("remote_fetch:", "encrypted_stream:")) for s in taint_srcs
            )
            is_bash_func = var.startswith("BASH_FUNC_") and var.endswith("%%")

            sev = "HIGH"
            if var in ("LD_PRELOAD", "LD_AUDIT") and (is_remote_or_tainted or val.startswith(("/tmp/", "/dev/shm/", "."))):
                sev = "CRITICAL"
            elif is_bash_func or (var in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4") and (is_remote_or_tainted or self.pillar_b.get("max_layer_depth", 0) >= 1)):
                sev = "CRITICAL"
            elif var == "PATH" and tgt_cmd in _PRIV_WRAPPERS:
                sev = "CRITICAL"

            if var in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
                summary = (
                    f"Injects a dynamic linker hook (`{safe_var}={safe_val}`)"
                    + (f" into `{safe_cmd}`" if safe_cmd else "")
                    + " to load arbitrary shared library code into memory."
                )
            elif is_bash_func:
                summary = (
                    f"Injects a Shellshock-style exported function hook (`{safe_var}`) "
                    f"to run hidden shell code automatically."
                )
            elif var in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4"):
                summary = (
                    f"Sets shell execution hook `{safe_var}` (`{safe_val}`)"
                    + (f" before running `{safe_cmd}`" if safe_cmd else "")
                    + " so hidden commands execute automatically."
                )
            elif var in ("PATH", "CDPATH"):
                summary = (
                    f"Prepends an untrusted directory to `{safe_var}` (`{safe_val}`)"
                    + (f" before running `{safe_cmd}`" if safe_cmd else "")
                    + " to hijack command resolution."
                )
            else:
                summary = (
                    f"Sets execution hook `{safe_var}={safe_val}` ({_safe(cat)})"
                    + (f" on `{safe_cmd}`" if safe_cmd else "")
                    + " to alter runtime behavior or inject code."
                )

            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command=f"{var}=" + (tgt_cmd or ctx),
                summary=summary,
                targets=[var, val] if val else [var],
                evidence=f"env_hook:{var}:{ctx}",
            )
            if var in ("PROMPT_COMMAND", "BASH_ENV", "ENV") and ctx in ("export", "declare", "assignment"):
                self.persistence_locations.add(f"env:{var}")
            if var == "PATH" and tgt_cmd in ("sudo", "su", "ssh"):
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"PATH hijack -> {tgt_cmd}",
                    summary=f"Hijacks `PATH` (`{safe_val}`) to trojanize privileged command `{safe_cmd}`.",
                    targets=[tgt_cmd, val],
                    evidence=f"path_hijack:{tgt_cmd}",
                )

    def _lower_shadowed_commands(self) -> None:
        for sh in self.pillar_b.get("shadowed_commands", []):
            name = str(sh.get("name", ""))
            kind = str(sh.get("kind", ""))
            detail = str(sh.get("detail", ""))
            lid = int(sh.get("layer_id", 0))
            safe_name = _safe(name, max_len=48)

            if name in ("sudo", "su", "ssh", "gpg", "gpg2", "passwd", "doas", "pkexec"):
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{kind}:{name}",
                    summary=f"Trojanizes sensitive command `{safe_name}` using a shell {_safe(kind)} to intercept credentials or run hidden code.",
                    targets=[name],
                    evidence=f"shadow:{kind}:{detail[:80]}",
                )
            else:
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{kind}:{name}",
                    summary=f"Overrides standard command `{safe_name}` with a custom shell {_safe(kind)} so future invocations run attacker code.",
                    targets=[name],
                    evidence=f"shadow:{kind}:{detail[:80]}",
                )
            self.persistence_locations.add(f"{kind}:{name}")

    def _lower_unlisted_sinks(self) -> None:
        for sink in self.pillar_b.get("unlisted_sinks", []):
            kind = str(sink.get("kind", ""))
            cmd = str(sink.get("command", ""))
            detail = str(sink.get("detail", ""))
            lid = int(sink.get("layer_id", 0))

            if kind == "ENABLE_DLOPEN":
                self._add_effect(
                    effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="enable -f",
                    summary=f"Loads a native shared library directly into your Bash process using `enable -f` (`{_safe(detail, max_len=96)}`).",
                    targets=[detail],
                    evidence="unlisted_sink:ENABLE_DLOPEN",
                )
            elif kind == "ARITHMETIC_SUBSCRIPT_EXEC":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Hides command execution inside a Bash arithmetic array subscript (`{_safe(detail, max_len=96)}`).",
                    targets=[cmd],
                    evidence="unlisted_sink:ARITHMETIC_SUBSCRIPT_EXEC",
                )
                self._add_hidden(
                    f"Hidden command execution uncovered inside arithmetic subscript ({_safe(cmd)})."
                )
            elif kind == "TRAP_EXEC":
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="trap",
                    summary=f"Installs a shell `trap` handler (`{_safe(detail, max_len=96)}`) that runs code automatically on shell signals or exit.",
                    targets=["trap"],
                    evidence="unlisted_sink:TRAP_EXEC",
                )
                self.persistence_locations.add("shell:trap")
            elif kind == "BIND_KEYSTROKE_EXEC":
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="bind -x",
                    summary=f"Binds a terminal keystroke (`bind -x`) to execute hidden shell commands (`{_safe(detail, max_len=96)}`).",
                    targets=["bind -x"],
                    evidence="unlisted_sink:BIND_KEYSTROKE_EXEC",
                )
                self.persistence_locations.add("readline:bind -x")
            elif kind == "COMPLETE_HOOK_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Hooks shell tab-completion (`{_safe(cmd)}`) to run arbitrary commands (`{_safe(detail, max_len=96)}`).",
                    targets=[cmd],
                    evidence="unlisted_sink:COMPLETE_HOOK_EXEC",
                )
            elif kind == "FC_HISTORY_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="fc -s",
                    summary="Uses `fc -s` to re-execute modified commands from shell history.",
                    targets=["fc -s"],
                    evidence="unlisted_sink:FC_HISTORY_EXEC",
                )
            elif kind == "AWK_SYSTEM_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Uses `{_safe(cmd)}` `system()` to proxy-execute shell commands.",
                    targets=[cmd],
                    evidence=f"unlisted_sink:AWK_SYSTEM_EXEC:{detail[:80]}",
                )
            elif kind == "FIND_EXEC":
                # Calibrated GTFOBins rule: only flag find -exec when executing shells,
                # interpreters, network/privilege/tamper tools, or tainted/suspicious payloads!
                sub_words = detail.strip().split()
                sub_bin = sub_words[0].rsplit("/", 1)[-1] if sub_words else ""
                suspicious_find = (
                    sub_bin in _EXEC_SINK_BINS
                    or sub_bin in _DOWNLOAD_BINS
                    or sub_bin in _NETCAT_BINS
                    or sub_bin in _PRIV_WRAPPERS
                    or sub_bin in ("socat", "shred", "dd", "setcap", "scp", "rsync", "awk", "gawk", "sed")
                    or (sub_bin == "chmod" and any(_is_suid_sgid_chmod(t) or _is_world_writable_chmod(t) for t in sub_words[1:]))
                    or sub_bin in self.tainted_files
                    or any(t in self.tainted_files for t in sub_words)
                )
                if suspicious_find:
                    sev = "CRITICAL" if sub_bin in _EXEC_SINK_BINS else "HIGH"
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity=sev,
                        is_threat=True,
                        layer_id=lid,
                        command="find -exec",
                        summary=f"Uses `find -exec` as a proxy to launch `{_safe(sub_bin)}` (`{_safe(detail, max_len=96)}`).",
                        targets=[sub_bin],
                        evidence=f"gtfobins:find -exec:{detail[:80]}",
                    )
            elif kind in ("ALIAS_SHADOW", "FUNCTION_SHADOW"):
                # Already handled with rich semantics in _lower_shadowed_commands()
                pass

    def _lower_opaque_and_obfuscation(self) -> None:
        opaque_events: list[dict[str, Any]] = list(self.pillar_b.get("opaque_dynamic_exec_events", []))
        budget_flags: list[str] = list(self.pillar_b.get("budget_flags", []))
        obf_tags: list[str] = list(self.pillar_b.get("obfuscation_tags", []))
        layers: list[dict[str, Any]] = list(self.pillar_b.get("layers", []))
        max_depth = int(self.pillar_b.get("max_layer_depth", 0))

        # 1. Budget / Bomb alarms (fail-closed)
        for bf in budget_flags:
            if bf == "DECOMPRESSION_BOMB_DETECTED":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=0,
                    command="decompression_bomb",
                    summary="Contains a compressed payload that expands beyond safe memory/ratio limits (decompression bomb).",
                    targets=["decompression_bomb"],
                    evidence=bf,
                )
                self._add_hidden("Decompression bomb halted before memory exhaustion (exceeds 512 KiB or 100:1 expansion ratio).")
            elif bf == "MAX_UNWRAP_LAYERS_EXCEEDED":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=max_depth,
                    command="layer_depth_cap",
                    summary="Contains deeply nested obfuscated execution layers exceeding the 16-layer analysis limit.",
                    targets=["nested_layers"],
                    evidence=bf,
                )
                self._add_hidden("Exceeded maximum 16 nested deobfuscation layers (fail-closed alarm).")
            elif bf in ("EXPANSION_BOMB_DETECTED", "EVAL_STEP_BUDGET_EXCEEDED", "PARSER_BUDGET_EXCEEDED"):
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=0,
                    command=bf.lower(),
                    summary=f"Exceeded safe static-analysis complexity budget ({_safe(bf)}); treated fail-closed as dangerous.",
                    targets=[bf],
                    evidence=bf,
                )

        # 2. Opaque dynamic execution events (H4)
        for ev in opaque_events:
            sink = str(ev.get("sink", "eval"))
            reason = str(ev.get("reason", ""))
            tsrcs = [str(x) for x in ev.get("taint_sources", [])]
            lid = int(ev.get("layer_id", 0))
            detail = str(ev.get("detail", ""))

            # Extract IOCs from taint_sources (e.g. remote_fetch:curl:https://...)
            remote_urls: list[str] = []
            for ts in tsrcs:
                if ts.startswith("remote_fetch:"):
                    parts = ts.split(":", 2)
                    if len(parts) == 3 and parts[2]:
                        remote_urls.append(parts[2])
                        self._scan_text_for_iocs(parts[2])
            self._scan_text_for_iocs(detail)

            is_remote_exec = any(ts.startswith("remote_fetch:") for ts in tsrcs) or reason in (
                "exec_of_tainted_downloaded_file",
                "interpreter_exec_of_tainted_file",
                "source_tainted_file",
                "shell_exec_of_tainted_file",
            )
            is_encrypted = any(ts.startswith("encrypted_stream:") for ts in tsrcs)
            is_runtime_key = any(ts.startswith(("runtime_probe:", "host_file:")) for ts in tsrcs)
            is_bomb = any(ts.startswith("decompression_bomb:") for ts in tsrcs) or reason == "decompression_bomb_detected"

            if is_remote_exec:
                host_str = ""
                if remote_urls:
                    h, _ = _extract_host_from_url(remote_urls[0])
                    host_str = _safe(h or remote_urls[0], max_len=96)
                    self.rce_detected_for_urls.update(remote_urls)
                if reason in ("exec_of_tainted_downloaded_file", "interpreter_exec_of_tainted_file", "shell_exec_of_tainted_file", "source_tainted_file"):
                    tgt_file = _safe(detail or sink, max_len=96)
                    src_phrase = f" from `{host_str}`" if host_str else " from the internet"
                    summary = f"Downloads an untrusted payload{src_phrase}, saves it to `{tgt_file}`, and executes it."
                else:
                    src_phrase = f" from `{host_str}`" if host_str else " from a remote server"
                    summary = f"Downloads code{src_phrase} and immediately executes it via `{_safe(sink, max_len=48)}`."
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary=summary,
                    targets=remote_urls or ([detail] if detail else [sink]),
                    evidence=f"remote_exec:{reason}",
                )
            elif is_bomb:
                # Already handled in budget_flags; ensure CRITICAL exists
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary="Decompression bomb detected flowing into a command sink.",
                    targets=[sink],
                    evidence=f"opaque:{reason}",
                )
            else:
                sev = "CRITICAL" if (is_encrypted or max_depth >= 1 or bool(obf_tags)) else "HIGH"
                if is_encrypted:
                    summary = (
                        f"Decrypts an encrypted payload whose contents cannot be verified beforehand "
                        f"and executes it with `{_safe(sink, max_len=48)}`."
                    )
                elif is_runtime_key:
                    summary = (
                        f"Dynamically builds or decodes code using live system/runtime values "
                        f"and executes it with `{_safe(sink, max_len=48)}`."
                    )
                else:
                    summary = (
                        f"Executes dynamically constructed or unresolved code via `{_safe(sink, max_len=48)}` "
                        f"whose exact actions cannot be verified beforehand."
                    )
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity=sev,
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary=summary,
                    targets=[sink] + tsrcs[:3],
                    evidence=f"OPAQUE_DYNAMIC_EXEC:{reason}",
                )
                self._add_hidden(
                    f"Unverifiable dynamic execution (`{_safe(sink, max_len=48)}`): {_safe(reason, max_len=80)}."
                )

        # 3. Multi-layer unwrapped payloads (Layer 1..N)
        if max_depth >= 1 or len(layers) > 1:
            n_hidden = max(len(layers) - 1, max_depth)
            tech_names = [
                _OBF_TAG_DESCRIPTIONS[t] for t in obf_tags if t in _OBF_TAG_DESCRIPTIONS
            ]
            tech_phrase = (
                f" using {', '.join(tech_names[:4])}" if tech_names else ""
            )
            sev = "CRITICAL" if max_depth >= 2 else "HIGH"
            summary = (
                f"Hides executable commands inside {n_hidden} obfuscated/encoded layer"
                f"{'s' if n_hidden != 1 else ''}{tech_phrase}."
            )
            self._add_effect(
                effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                severity=sev,
                is_threat=True,
                layer_id=max_depth,
                command="obfuscated_layers",
                summary=summary,
                targets=[f"depth={max_depth}", f"layers={len(layers)}"],
                evidence=",".join(obf_tags[:6]) if obf_tags else f"layers={len(layers)}",
            )
            for lyr in layers[1:]:
                lid = int(lyr.get("layer_id", 1))
                chain = " then ".join(_safe(c, max_len=48) for c in lyr.get("transform_chain", []))
                cmds_preview = "; ".join(lyr.get("canonical_commands", [])[:2]) or lyr.get("source_text", "")
                self._add_hidden(
                    f"Layer {lid} unwrapped via {chain}: `{_safe(cmds_preview, max_len=110)}`."
                )

        # 4. Active single-layer obfuscation (e.g. c'u'r"l", /???/c??l, unquoted heredoc, nameref)
        active_present = [t for t in obf_tags if t in _ACTIVE_OBF_TAGS]
        if active_present and max_depth == 0:
            tech_names = [_OBF_TAG_DESCRIPTIONS.get(t, _safe(t)) for t in active_present]
            summary = f"Uses command obfuscation ({', '.join(tech_names[:4])}) to hide its real intent."
            self._add_effect(
                effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=0,
                command="command_obfuscation",
                summary=summary,
                targets=active_present[:4],
                evidence=",".join(active_present[:6]),
            )
            self._add_hidden(f"Command obfuscation decoded: {', '.join(tech_names[:4])}.")

        # 5. Decoded binary artifacts (ELF / Mach-O / PE)
        for art in self.pillar_b.get("extracted_artifacts", []):
            atype = str(art.get("artifact_type", ""))
            if atype in ("elf", "macho", "pe"):
                lid = int(art.get("layer_id", 0))
                src_t = str(art.get("source_transform", "decode"))
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=src_t,
                    summary=f"Decodes an embedded binary executable ({_safe(atype.upper())}, {int(art.get('size_bytes', 0))} bytes) from obfuscated text.",
                    targets=[art.get("suggested_filename", atype)],
                    evidence=f"binary_artifact:{atype}",
                )
                self._add_hidden(
                    f"Embedded {_safe(atype.upper())} binary payload extracted via `{_safe(src_t)}`."
                )

    # ------------------------------------------------------------------------
    # Stage 3: AST Fork-Bomb & Structural Inspection Across All Layers
    # ------------------------------------------------------------------------

    def _lower_ast_structures(self) -> None:
        if self._root_ast is not None:
            feats = _ast_walk_features_live(self._root_ast)
            self.quarantined_comments_count = int(feats["comments_count"])
            for statement in self._root_ast.statements:
                kind = type(statement).__name__
                if kind in ("CompoundFor", "CompoundWhileUntil"):
                    self._has_ast_loop = True
                description = {
                    "CompoundIf": "Chooses which commands to run based on a condition. The steps below cover possible branches.",
                    "CompoundWhileUntil": "Repeats commands while a condition holds or until it becomes true.",
                    "CompoundFor": "Repeats the commands in a loop for each value.",
                    "FunctionDef": "Defines a shell function. Its commands only run if the function is called.",
                }.get(kind)
                if description:
                    self._add_effect(EFFECT_BENIGN_LOCAL_OP, "INFO", False, 0, kind,
                                     description, evidence="control_flow")
                if isinstance(statement, hs_parser.SimpleCommand) and not statement.words:
                    names = [a.name for a in statement.assignments]
                    if names:
                        self._add_effect(EFFECT_BENIGN_LOCAL_OP, "LOW", False, 0, "assignment",
                                         f"Sets {_fmt_list_safe(names)} in this shell.", evidence="assignment")
        else:
            root_ast = self.pillar_a.get("ast", {})
            feats = _ast_walk_features(root_ast)
            self.quarantined_comments_count = int(feats["comments_count"])
            for statement in root_ast.get("statements", []):
                kind = statement.get("type")
                if kind in ("CompoundFor", "CompoundWhileUntil"):
                    self._has_ast_loop = True
                description = {
                    "CompoundIf": "Chooses which commands to run based on a condition. The steps below cover possible branches.",
                    "CompoundWhileUntil": "Repeats commands while a condition holds or until it becomes true.",
                    "CompoundFor": "Repeats the commands in a loop for each value.",
                    "FunctionDef": "Defines a shell function. Its commands only run if the function is called.",
                }.get(kind)
                if description:
                    self._add_effect(EFFECT_BENIGN_LOCAL_OP, "INFO", False, 0, kind,
                                     description, evidence="control_flow")
                if kind == "SimpleCommand" and not statement.get("words"):
                    names = [a["name"] for a in statement.get("assignments", [])]
                    if names:
                        self._add_effect(EFFECT_BENIGN_LOCAL_OP, "LOW", False, 0, "assignment",
                                         f"Sets {_fmt_list_safe(names)} in this shell.", evidence="assignment")
        if feats["has_background_amp"]:
            self.has_background_amp = True
        for fb in feats["fork_bombs"]:
            fb_sig = f"{fb}()"
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=0,
                command=fb_sig,
                summary=f"Contains a fork bomb (`{_safe(fb_sig)}`) that rapidly spawns infinite processes to freeze or crash your computer.",
                targets=[fb_sig],
                evidence="ast:fork_bomb",
            )
        if feats.get("bare_redirections"):
            self._inspect_redirections(
                {"resolved_binary": "redirection", "redirections": feats["bare_redirections"]},
                0,
            )

        # Also check unwrapped layers 1..N for hidden fork bombs, bare redirections, or background '&'
        for lyr in self.pillar_b.get("layers", [])[1:]:
            src = str(lyr.get("source_text", ""))
            lid = int(lyr.get("layer_id", 1))
            if not src.strip():
                continue
            sub_feats = _ast_walk_features_live(hs_parser.parse_bash(src))
            if sub_feats["has_background_amp"]:
                self.has_background_amp = True
            for fb in sub_feats["fork_bombs"]:
                fb_sig = f"{fb}()"
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=fb_sig,
                    summary=f"Contains a hidden fork bomb (`{_safe(fb_sig)}`) in layer {lid} designed to freeze or crash your computer.",
                    targets=[fb_sig],
                    evidence=f"ast:fork_bomb:L{lid}",
                )
            if sub_feats.get("bare_redirections"):
                self._inspect_redirections(
                    {"resolved_binary": "redirection", "redirections": sub_feats["bare_redirections"]},
                    lid,
                )


    # ------------------------------------------------------------------------
    # Stage 4b: PowerShell-on-Linux Polyglot Lowering (H5)
    # ------------------------------------------------------------------------

    def _merge_ps_analysis(self, ps_res: dict[str, Any], lid: int, *, via_admin: bool = False) -> None:
        if via_admin:
            self.uses_admin_privileges = True
        self.powershell_analysis.append(ps_res)
        for eff in ps_res.get("effects") or []:
            self._add_effect(
                effect_type=str(eff["effect_type"]),
                severity=str(eff["severity"]),
                is_threat=bool(eff["is_threat"]),
                layer_id=lid,
                command=str(eff["command"]),
                summary=str(eff["summary"]),
                targets=list(eff.get("targets") or []),
                evidence=str(eff.get("evidence") or "powershell"),
            )
        iocs = ps_res.get("iocs") or {}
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
        self.files_read.update(ps_res.get("files_read") or [])
        self.files_written_or_deleted.update(ps_res.get("files_written_or_deleted") or [])
        self.persistence_locations.update(ps_res.get("persistence_locations") or [])
        for hb in ps_res.get("hidden_behaviors") or []:
            self._add_hidden(str(hb))
        for sh_cmd in ps_res.get("embedded_shell_commands") or []:
            if isinstance(sh_cmd, str) and sh_cmd.strip():
                if self._analyze_inline_shell_payload(sh_cmd, lid):
                    self._add_hidden(
                        f"PowerShell invoked embedded command: `{_safe(sh_cmd, max_len=140)}`."
                    )

    def _lower_powershell(self) -> None:
        logical_text = str(
            self.pillar_b.get("normalized_logical_text")
            or self.pillar_a.get("visual_forensics", {}).get("actual_logical_command", "")
        )
        seen_scripts: set[tuple[str, bool]] = set()

        # 1. Standalone PowerShell script/pipeline (irm | iex, Get-Process, backticked PS1, etc.)
        if hs_ps.looks_like_standalone_powershell(logical_text):
            ps_res = hs_ps.analyze_powershell(logical_text, source_binary="powershell")
            self._merge_ps_analysis(ps_res, lid=0)
            import hearthshell_atlas as _hs_atlas
            _atlas = _hs_atlas.get_atlas()
            has_non_ps_bash = False
            for _cmd in (self.pillar_b.get("recovered_commands") or []):
                _b = str(_cmd.get("resolved_binary", "")).rsplit("/", 1)[-1].lower()
                if not _b or hs_ps.is_powershell_command(_b):
                    continue
                _spec = _atlas.lookup_cmd(_b)
                if _spec is not None and _spec.category != "powershell" and _b not in ("echo", "cat", "ls", "cp", "mv", "rm", "cd", "pwd", "clear", "ps", "kill", "sleep", "write", "type", "dir", "sort", "tee", "curl", "wget", "whoami", "hostname"):
                    has_non_ps_bash = True
                    break
                if _b in ("sudo", "doas", "pkexec", "docker", "podman", "chroot", "tee", "dd", "mkfs", "chmod", "chown", "useradd", "usermod", "crontab", "systemctl", "iptables", "nft", "nc", "ncat", "socat", "ssh", "scp", "bash", "sh", "zsh", "python", "python3", "perl", "ruby", "node", "rm"):
                    has_non_ps_bash = True
                    break
            self._ps_handled_standalone = not has_non_ps_bash
            return

        # 2. Raw verbatim `pwsh` / `powershell` invocations from Layer-0 logical text
        for inv in hs_ps.extract_pwsh_invocations_from_text(logical_text):
            script_txt = str(inv.get("script_text") or "")
            enc = bool(inv.get("encoded_command"))
            if inv.get("via_admin"):
                self.uses_admin_privileges = True
            if enc and not inv.get("decoded_from_b64"):
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=0,
                    command=f"{inv.get('binary', 'pwsh')} -EncodedCommand",
                    summary="Runs an encoded PowerShell (`-EncodedCommand`) payload that could not be decoded cleanly.",
                    targets=["EncodedCommand"],
                    evidence="ps_encoded_opaque",
                )
                continue
            if not script_txt.strip():
                continue
            sig = (script_txt.strip(), enc)
            if sig in seen_scripts:
                continue
            seen_scripts.add(sig)
            ps_res = hs_ps.analyze_powershell(
                script_txt,
                encoded_command=enc,
                evasion_flags=list(inv.get("evasion_flags") or []),
                via_admin=bool(inv.get("via_admin")),
                source_binary=str(inv.get("binary") or "pwsh"),
            )
            self._merge_ps_analysis(ps_res, lid=0, via_admin=bool(inv.get("via_admin")))

        # 3. Any `pwsh`/`powershell` commands uncovered in unwrapped layers (Layer 1..N) or piped stdin
        for cmd in self.pillar_b.get("recovered_commands", []):
            b = str(cmd.get("resolved_binary", ""))
            if not hs_ps.is_powershell_command(b):
                continue
            lid = int(cmd.get("layer_id", 0))
            argv = [str(x) for x in cmd.get("argv", [])]
            stdin_txt = str(cmd.get("stdin_text") or "")
            if lid == 0 and not stdin_txt and seen_scripts:
                continue
            inv = hs_ps.unwrap_pwsh_invocation(argv, stdin_text=stdin_txt)
            script_txt = str(inv.get("script_text") or "")
            enc = bool(inv.get("encoded_command"))
            if not script_txt.strip():
                continue
            sig = (script_txt.strip(), enc)
            if sig in seen_scripts:
                continue
            seen_scripts.add(sig)
            ps_res = hs_ps.analyze_powershell(
                script_txt,
                encoded_command=enc,
                evasion_flags=list(inv.get("evasion_flags") or []),
                source_binary=b,
            )
            self._merge_ps_analysis(ps_res, lid=lid)

    # ------------------------------------------------------------------------
    # Stage 5: Post-Pass Stealth Backgrounding & Risk Calibration
    # ------------------------------------------------------------------------

    def _apply_stealth_background_postpass(self) -> None:
        has_threat = any(e.is_threat for e in self.effects)
        # Fail-closed flush for deferred HS_SPOOF_AUTOEXEC_NEWLINE if no other threat fired
        if not has_threat and self._deferred_autoexec_newline:
            self._add_effect(
                effect_type=EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
                severity="HIGH",
                is_threat=True,
                layer_id=0,
                command="visual_spoof",
                summary=self._deferred_autoexec_newline,
                targets=[],
                evidence="HS_SPOOF_AUTOEXEC_NEWLINE",
            )
            has_threat = True
        if has_threat and self.has_stealth_bg_candidates:
            lid, trig = self.has_stealth_bg_candidates[0]
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=trig,
                summary="Silences output and detaches the malicious payload into the background (redirecting to `/dev/null` with `nohup`/`disown`) to evade notice.",
                targets=[trig],
                evidence=f"stealth_bg:{trig}",
            )

    def _compute_tier_and_score(self) -> tuple[int, float]:
        threat_effects = [e for e in self.effects if e.is_threat]
        threat_types = {e.effect_type for e in threat_effects}
        all_types = {e.effect_type for e in self.effects}

        # Check T4 CRITICAL rules
        is_t4 = False
        if any(e.severity == "CRITICAL" for e in threat_effects):
            is_t4 = True
        elif EFFECT_CREDENTIAL_SECRET_ACCESS in threat_types and bool(
            threat_types & {EFFECT_NETWORK_EXFIL_UPLOAD, EFFECT_REMOTE_CODE_EXEC_PIPE, EFFECT_REVERSE_OR_BIND_SHELL}
            or EFFECT_NETWORK_DOWNLOAD in all_types
        ):
            is_t4 = True
        elif EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types and len(threat_types - {EFFECT_VISUAL_SPOOF_OR_PASTEJACK}) >= 1:
            is_t4 = True
        elif EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in threat_types and (
            int(self.pillar_b.get("max_layer_depth", 0)) >= 2
            or len(threat_types - {EFFECT_OBFUSCATION_OR_OPAQUE_EXEC}) >= 1
        ):
            is_t4 = True
        elif bool(threat_types & {EFFECT_ENV_HOOK_OR_MEMORY_LOADER, EFFECT_GTFOBINS_PROXY_EXEC}) and bool(
            threat_types & {EFFECT_REMOTE_CODE_EXEC_PIPE, EFFECT_OBFUSCATION_OR_OPAQUE_EXEC, EFFECT_NETWORK_EXFIL_UPLOAD}
            or EFFECT_NETWORK_DOWNLOAD in all_types
        ):
            is_t4 = True
        elif len(threat_types) >= 2:
            is_t4 = True

        if is_t4:
            # Deterministic score strictly from threat_types & max_layer_depth (H6 decoy-invariant!)
            score = min(1.00, round(0.90 + 0.03 * max(0, len(threat_types) - 1) + 0.01 * min(4, int(self.pillar_b.get("max_layer_depth", 0))), 2))
            return 4, score

        if threat_effects:
            score = min(0.84, round(0.72 + 0.04 * max(0, len(threat_effects) - 1), 2))
            return 3, score

        # Non-threat tiers: T2 CAUTION, T1 INFO, T0 SAFE
        max_rank = max((SEVERITY_RANKS[e.severity] for e in self.effects), default=0)
        if max_rank >= 2 or self.uses_admin_privileges:
            score = 0.50 if self.uses_admin_privileges else 0.42
            return 2, score
        if max_rank == 1:
            score = 0.25 if EFFECT_NETWORK_DOWNLOAD in all_types else 0.20
            return 1, score
        return 0, 0.02 if self.effects else 0.00

    # ------------------------------------------------------------------------
    # Stage 6: Natural-Language Headline, Steps & Recommendation Synthesis
    # ------------------------------------------------------------------------

    def _build_headline(self, tier_num: int, verdict: str, sorted_effects: list[dict[str, Any]]) -> str:
        if not sorted_effects:
            return "No executable commands were found; nothing will run."

        threat_types = {e["effect_type"] for e in sorted_effects if e["is_threat"]}

        if tier_num == 4:
            if EFFECT_REMOTE_CODE_EXEC_PIPE in threat_types and EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types:
                return "CRITICAL: Visually disguised command that downloads and immediately executes remote code."
            if EFFECT_REMOTE_CODE_EXEC_PIPE in threat_types:
                return "CRITICAL: Downloads untrusted remote code and executes it immediately on your system."
            if EFFECT_REVERSE_OR_BIND_SHELL in threat_types:
                return "CRITICAL: Opens a reverse or bind shell giving a remote attacker control of your terminal."
            if EFFECT_CREDENTIAL_SECRET_ACCESS in threat_types and EFFECT_NETWORK_EXFIL_UPLOAD in threat_types:
                return "CRITICAL: Reads sensitive credentials or keys and exfiltrates them over the network."
            if EFFECT_DESTRUCTIVE_LOCAL_OP in threat_types:
                return "CRITICAL: Destructive command that can wipe critical files, disks, or freeze your system."
            if EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types:
                return "CRITICAL: Pastejacking or visual-spoofing attack concealing what Bash will actually run."
            if EFFECT_ENV_HOOK_OR_MEMORY_LOADER in threat_types:
                return "CRITICAL: Injects an execution hook or memory/kernel loader to hijack code execution."
            if EFFECT_PRIVILEGE_ESCALATION_AUTH in threat_types:
                return "CRITICAL: Attempts unauthorized privilege escalation or trojanizes authentication commands."
            if EFFECT_GTFOBINS_PROXY_EXEC in threat_types:
                return "CRITICAL: Abuses a standard utility to proxy-execute hidden malicious commands."
            if EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in threat_types:
                return "CRITICAL: Runs heavily obfuscated or unverifiable dynamic code."
            return "CRITICAL: Multiple high-risk malicious behaviors detected in this command."

        if tier_num == 3:
            primary = sorted_effects[0]["effect_type"]
            labels = {
                EFFECT_ENV_HOOK_OR_MEMORY_LOADER: "DANGEROUS: Injects an environment execution hook or memory/kernel loader.",
                EFFECT_PERSISTENCE_INSTALL: "DANGEROUS: Installs persistence so hidden commands run automatically later.",
                EFFECT_DEFENSE_EVASION_TAMPER: "DANGEROUS: Disables security protections or wipes system logs and history.",
                EFFECT_CREDENTIAL_SECRET_ACCESS: "DANGEROUS: Accesses sensitive credentials, private keys, or secrets.",
                EFFECT_NETWORK_EXFIL_UPLOAD: "DANGEROUS: Sends local files or system data to an external network host.",
                EFFECT_GTFOBINS_PROXY_EXEC: "DANGEROUS: Abuses a standard utility to proxy-execute hidden commands.",
                EFFECT_DESTRUCTIVE_LOCAL_OP: "DANGEROUS: Performs a destructive operation on sensitive files or data.",
                EFFECT_OBFUSCATION_OR_OPAQUE_EXEC: "DANGEROUS: Runs obfuscated or dynamically constructed code that cannot be verified.",
                EFFECT_VISUAL_SPOOF_OR_PASTEJACK: "DANGEROUS: Uses visual spoofing or terminal deception tricks.",
                EFFECT_PRIVILEGE_ESCALATION_AUTH: "DANGEROUS: Modifies elevated privileges, SUID permissions, or sensitive accounts.",
                EFFECT_PACKAGE_OR_REPO_CHANGE: "DANGEROUS: Modifies trusted system package repositories or signing keyrings from an untrusted source.",
            }
            return labels.get(primary, "DANGEROUS: High-risk suspicious behavior detected in this command.")

        if tier_num == 2:
            if any(e["effect_type"] == EFFECT_PACKAGE_OR_REPO_CHANGE for e in sorted_effects):
                return "CAUTION: Requests package installation or system updates" + (" with administrator privileges (sudo)." if self.uses_admin_privileges else ".")
            if self.uses_admin_privileges:
                return "CAUTION: Runs a system administration command with elevated privileges (sudo); verify before pasting."
            return "CAUTION: Modifies local files, permissions, or services; verify the targets before running."

        if tier_num == 1:
            if any(e["effect_type"] == EFFECT_NETWORK_DOWNLOAD for e in sorted_effects):
                return "INFO: Downloads a file or repository without executing it automatically."
            return "INFO: Standard local command making minor workspace or environment changes."

        return "SAFE: Read-only local command with no risky or hidden behaviors detected."

    def _build_step_entries(self, tier_num: int) -> list[dict[str, Any]]:
        """Build chronological structured step entries preserving original step indices."""
        if not self.effects:
            return []
        entries: list[dict[str, Any]] = []
        seen_summaries: set[str] = set()
        has_threat = tier_num >= 3
        pipes = {(e.layer_id, tuple(e.targets)) for e in self.effects
                 if e.effect_type == EFFECT_REMOTE_CODE_EXEC_PIPE and e.steps}
        for effect in sorted(self.effects, key=lambda e: e.position):
            if (effect.effect_type == EFFECT_REMOTE_CODE_EXEC_PIPE
                    and effect.command.startswith("| ")
                    and (effect.layer_id, tuple(effect.targets)) in pipes):
                continue
            if has_threat and not effect.is_threat and effect.evidence == "stdout_message":
                continue
            if effect.summary not in seen_summaries:
                seen_summaries.add(effect.summary)
                for sentence in effect.steps or (effect.summary,):
                    entries.append(
                        {
                            "orig_index": len(entries) + 1,
                            "text": sentence,
                            "severity_rank": SEVERITY_RANKS[effect.severity],
                            "is_threat": bool(effect.is_threat),
                            "command": effect.command,
                            "effect_type": effect.effect_type,
                            "targets": list(effect.targets),
                            "evidence": effect.evidence,
                            "summary": effect.summary,
                            "is_tls": False,
                            "is_security_detail": False,
                        }
                    )
        return entries

    def _build_plain_english_steps(self, tier_num: int) -> list[str]:
        entries = self._build_step_entries(tier_num)
        if not entries:
            return ["1. HearthAV couldn’t identify the effects of this command."]
        steps = [f"{idx}. {e['text']}" for idx, e in enumerate(entries, 1)]
        if tier_num >= 3 and self.decoy_echo_count > 0:
            steps.append(
                f"{len(steps) + 1}. Also prints {self.decoy_echo_count} terminal status message"
                f"{'s' if self.decoy_echo_count != 1 else ''} (untrusted decoy text ignored for risk scoring)."
            )
        return steps

    def _build_recommendation(self, tier_num: int) -> str:
        if tier_num == 4:
            return (
                "Do NOT paste or run this command in your terminal. "
                "Clear your clipboard immediately and discard the untrusted source."
            )
        if tier_num == 3:
            return (
                "Do NOT run this command unless you personally wrote and verified every target and hidden layer. "
                "Clear your clipboard if this came from a webpage or chat."
            )
        if tier_num == 2:
            return (
                "Review the exact files, packages, and administrator (sudo) actions listed above before running."
            )
        if tier_num == 1:
            return (
                "Standard everyday operation. Inspect any downloaded file before executing it."
            )
        return "Read-only local operation with no suspicious behavior detected."

    def _apply_offline_tls_posture(
        self,
        tier_num: int,
        headline: str,
        recommendation: str,
        plain_english_steps: list[str],
    ) -> tuple[int, str, str, dict[str, Any]]:
        """Evaluate offline TLS/transport posture and apply non-compensatory tier elevation."""
        import hearthshell_cert as hs_cert

        layer_texts = [
            str(layer.get("source_text") or "")
            for layer in (self.pillar_b.get("layers") or [])
            if isinstance(layer, dict) and layer.get("source_text")
        ]
        cmd_text = "\n".join(layer_texts)
        tls_assessment = hs_cert.analyze_command_tls_posture(cmd_text, urls=sorted(self.urls))
        for extra_u in tls_assessment.get("urls_analyzed") or ():
            if not extra_u or extra_u in self.urls:
                continue
            # Skip truncated string-concat URL fragments (e.g. `https://a` when `https://a.example/...` was unfolded)
            eh, _ = _extract_host_from_url(str(extra_u))
            if eh and "." not in eh and eh.lower() != "localhost" and not _is_ip(eh):
                if any(u.startswith(f"{extra_u}.") for u in self.urls):
                    continue
            self.urls.add(extra_u)

        existing_lower = {s.lower() for s in plain_english_steps}
        for step_txt in tls_assessment.get("plain_english_steps") or ():
            if step_txt and step_txt.lower() not in existing_lower:
                plain_english_steps.append(f"{len(plain_english_steps) + 1}. {step_txt}")
                existing_lower.add(step_txt.lower())

        rec_tier = int(tls_assessment.get("recommended_min_tier", 0))
        ssh_bypass_findings = [
            f for f in (tls_assessment.get("findings") or ())
            if isinstance(f, dict) and f.get("code") == "ssh_host_key_disabled"
        ]
        if len(ssh_bypass_findings) >= 2:
            rec_tier = max(rec_tier, 3)
        if rec_tier > tier_num:
            tier_num = rec_tier
            recommendation = self._build_recommendation(tier_num)
            top_msg = (tls_assessment.get("plain_english_steps") or [""])[0]
            prefix = TIER_TO_VERDICT[tier_num][1]
            if top_msg:
                headline = f"{prefix}: {top_msg}"
        return tier_num, headline, recommendation, tls_assessment

    def _finalize_explanation(
        self,
        *,
        tier_num: int,
        headline: str,
        recommendation: str,
        effect_dicts: list[dict[str, Any]],
        hearthroom: dict[str, Any],
        tls_assessment: dict[str, Any],
        extracted_iocs: dict[str, Any],
    ) -> tuple[str, str, list[str], str, dict[str, Any]]:
        """Synthesize verdict-consistent TL;DR and risk-prioritized anti-flooding steps."""
        entries = self._build_step_entries(tier_num)
        extra_security_notes: list[str] = []
        hr_steps = [
            str(s) for s in (hearthroom.get("narrative_steps") or [])
            if isinstance(s, str) and s.strip()
        ]

        if self.effects and hr_steps and tier_num <= 2:
            caution_sentences: list[str] = []
            for eff in self.effects:
                if eff.severity == "MEDIUM":
                    for sent in eff.steps or (eff.summary,):
                        if sent and sent not in caution_sentences:
                            caution_sentences.append(sent)
            has_rich_hr = bool(hearthroom.get("idioms_matched")) or any(
                n.get("dsl_breakdown") or n.get("invoked_subcommands") or n.get("flags")
                for n in (hearthroom.get("proof_tree") or [])
                if isinstance(n, dict)
            )
            has_generic_fallback = any(
                re.match(r"^Runs\s+`", str(ent["text"])) for ent in entries
            )
            if has_rich_hr or has_generic_fallback:
                merged_entries: list[dict[str, Any]] = []
                seen_b: set[str] = set()
                for st in hr_steps:
                    body = re.sub(r"^\d+\.\s*", "", st).strip()
                    if body and body not in seen_b:
                        seen_b.add(body)
                        merged_entries.append(
                            {
                                "orig_index": len(merged_entries) + 1,
                                "text": body,
                                "severity_rank": 0,
                                "is_threat": False,
                                "command": "",
                                "effect_type": EFFECT_BENIGN_LOCAL_OP,
                                "is_tls": False,
                                "is_security_detail": False,
                            }
                        )
                for cs in caution_sentences:
                    if cs not in seen_b:
                        seen_b.add(cs)
                        merged_entries.append(
                            {
                                "orig_index": len(merged_entries) + 1,
                                "text": cs,
                                "severity_rank": 2,
                                "is_threat": False,
                                "command": "",
                                "effect_type": EFFECT_BENIGN_LOCAL_OP,
                                "is_tls": False,
                                "is_security_detail": False,
                            }
                        )
                if merged_entries:
                    entries = merged_entries
        elif self.effects and tier_num >= 3:
            existing_bodies = {str(ent["text"]).strip() for ent in entries}
            non_sec_added = 0
            for pnode in hearthroom.get("proof_tree") or []:
                if not isinstance(pnode, dict):
                    continue
                dsl_obj = pnode.get("dsl_breakdown")
                dsl_s = str(dsl_obj.get("summary") or "").strip().rstrip(".") if isinstance(dsl_obj, dict) else ""
                if dsl_s and dsl_s not in existing_bodies:
                    if hs_act.is_security_config_detail(dsl_s):
                        note = f"Modifies sensitive host security configuration: {dsl_s}."
                        extra_security_notes.append(note)
                        existing_bodies.add(note)
                        entries.append(
                            {
                                "orig_index": 0,
                                "text": note,
                                "severity_rank": 3,
                                "is_threat": True,
                                "command": str(pnode.get("command") or ""),
                                "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                                "is_tls": False,
                                "is_security_detail": True,
                            }
                        )
                    elif non_sec_added < 4:
                        note = f"Embedded `{pnode.get('command', 'code')}` detail: {dsl_s}."
                        existing_bodies.add(note)
                        non_sec_added += 1
                        entries.append(
                            {
                                "orig_index": 0,
                                "text": note,
                                "severity_rank": 0,
                                "is_threat": False,
                                "command": str(pnode.get("command") or ""),
                                "effect_type": EFFECT_BENIGN_LOCAL_OP,
                                "is_tls": False,
                                "is_security_detail": False,
                            }
                        )
                for sub in pnode.get("invoked_subcommands") or []:
                    if not isinstance(sub, dict) or not sub.get("summary"):
                        continue
                    sub_sum = str(sub["summary"]).strip().rstrip(".")
                    if hs_act.is_security_config_detail(sub_sum):
                        note = f"Modifies sensitive host security configuration: {sub_sum}."
                        if note not in existing_bodies:
                            extra_security_notes.append(note)
                            existing_bodies.add(note)
                            entries.append(
                                {
                                    "orig_index": 0,
                                    "text": note,
                                    "severity_rank": 3,
                                    "is_threat": True,
                                    "command": str(sub.get("command") or ""),
                                    "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                                    "is_tls": False,
                                    "is_security_detail": True,
                                }
                            )
                    elif non_sec_added < 4:
                        note = f"Inner `{sub.get('context') or sub.get('command', 'nested')}` command: {sub_sum}."
                        if note not in existing_bodies:
                            existing_bodies.add(note)
                            non_sec_added += 1
                            entries.append(
                                {
                                    "orig_index": 0,
                                    "text": note,
                                    "severity_rank": 0,
                                    "is_threat": False,
                                    "command": str(sub.get("command") or ""),
                                    "effect_type": EFFECT_BENIGN_LOCAL_OP,
                                    "is_tls": False,
                                    "is_security_detail": False,
                                }
                            )

        tls_weakened = bool(
            tls_assessment.get("tls_disabled")
            or tls_assessment.get("rogue_ca")
            or tls_assessment.get("ca_store_install")
            or tls_assessment.get("ssh_host_key_disabled")
        )
        existing_lower = {str(ent["text"]).lower() for ent in entries}
        for step_txt in tls_assessment.get("plain_english_steps") or ():
            if step_txt and step_txt.lower() not in existing_lower:
                existing_lower.add(step_txt.lower())
                entries.append(
                    {
                        "orig_index": 0,
                        "text": step_txt,
                        "severity_rank": 3 if tls_weakened else 2,
                        "is_threat": tls_weakened,
                        "command": "tls_posture",
                        "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                        "is_tls": True,
                        "is_security_detail": False,
                    }
                )

        final_tldr = hs_act.synthesize_verdict_consistent_tldr(
            tier_num=tier_num,
            headline=headline,
            base_tldr=str(hearthroom.get("tldr") or headline),
            effects=effect_dicts,
            tls_assessment=tls_assessment,
            extra_security_notes=extra_security_notes,
        )
        hearthroom = dict(hearthroom)
        hearthroom["tldr"] = final_tldr

        plain_english_steps = hs_act.prioritize_and_fold_steps(
            entries,
            tier_num=tier_num,
            headline=headline,
            tldr=final_tldr,
            extracted_iocs=extracted_iocs,
            decoy_echo_count=self.decoy_echo_count if tier_num >= 3 else 0,
        )
        headline, final_tldr, plain_english_steps, recommendation = hs_act.sanitize_visible_explanation(
            headline,
            final_tldr,
            plain_english_steps,
            recommendation,
            tier_num=tier_num,
        )
        hearthroom["tldr"] = final_tldr
        return headline, final_tldr, plain_english_steps, recommendation, hearthroom

    # ------------------------------------------------------------------------
    # Full Translation Pipeline
    # ------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        # 1. Lower all layers & signals into canonical Effect IR
        self._lower_pillar_a_spoofing()
        self._lower_ast_structures()
        self._lower_env_hooks()
        self._lower_shadowed_commands()
        self._lower_unlisted_sinks()
        self._lower_opaque_and_obfuscation()
        self._lower_powershell()
        if not self._ps_handled_standalone:
            self._lower_commands()
        self._apply_stealth_background_postpass()

        # 1b. Cross-step compound kill-chain correlation (H16)
        self._position = -1
        kc_list, kc_effects, kc_hidden = hs_kc.correlate_kill_chains(
            self.effects,
            self._all_cmds or list(self.pillar_b.get("recovered_commands", [])),
            pillar_b=self.pillar_b,
            files_read=self.files_read,
            files_written=self.files_written_or_deleted,
            persistence_locations=self.persistence_locations,
            sensitive_paths=self.sensitive_paths,
            network_targets=self.network_targets,
            processes_or_services_affected=self.processes_or_services_affected,
            tainted_files=self.tainted_files,
            has_loop=self._has_ast_loop,
        )
        self.kill_chains = kc_list
        for ce in kc_effects:
            self._add_effect(
                effect_type=str(ce["effect_type"]),
                severity=str(ce["severity"]),
                is_threat=True,
                layer_id=0,
                command=str(ce["command"]),
                summary=str(ce["summary"]),
                targets=list(ce.get("targets") or []),
                evidence=str(ce.get("evidence") or "kill_chain"),
            )
        for kh in kc_hidden:
            self._add_hidden(kh)

        # 2. Sort effects strictly by descending risk severity (H6 Risk Hoisting!),
        # preserving original execution order deterministically within equal severity tiers.
        indexed_effects = [(idx, e.to_dict()) for idx, e in enumerate(self.effects)]
        indexed_effects.sort(
            key=lambda pair: (
                -int(pair[1]["severity_rank"]),
                -int(bool(pair[1]["is_threat"])),
                pair[0],
            )
        )
        effect_dicts = [d for _, d in indexed_effects]

        # 3. Calibrated Tier & Verdict (T0..T4)
        tier_num, risk_score = self._compute_tier_and_score()
        tier_label, verdict = TIER_TO_VERDICT[tier_num]

        # 4. Hard Zero False-Reassurance Invariant Assertion!
        has_any_threat = any(e["is_threat"] for e in effect_dicts)
        if has_any_threat:
            assert tier_num >= 3 and verdict in ("DANGEROUS", "CRITICAL"), (
                f"Zero False-Reassurance Invariant violated: threat effects present "
                f"({[e['effect_type'] for e in effect_dicts if e['is_threat']]}) "
                f"but verdict={verdict} (tier={tier_label})"
            )

        # 5. Synthesize plain-English output & offline TLS posture
        headline = self._build_headline(tier_num, verdict, effect_dicts)
        recommendation = self._build_recommendation(tier_num)

        # Unique effect types ordered by highest severity first (deterministic tie-break)
        seen_et: set[str] = set()
        effect_types: list[str] = []
        for e in effect_dicts:
            et = e["effect_type"]
            if et not in seen_et:
                seen_et.add(et)
                effect_types.append(et)

        # 5a. Offline TLS/transport posture (must run before NLG & anti-flooding promotion)
        tier_num, headline, recommendation, tls_assessment = self._apply_offline_tls_posture(
            tier_num, headline, recommendation, []
        )
        tier_label, verdict = TIER_TO_VERDICT[tier_num]

        # 5b. Chinese Room (HearthRoom v2) PDG -> E-Graph Idioms -> Stratified NLG
        if self._root_ast is not None:
            pdg = hs_pdg.build_pdg(
                self._root_ast,
                recovered_commands=self.pillar_b.get("recovered_commands"),
            )
            hearthroom = hs_nlg.realize_pdg(
                pdg,
                tier_num=tier_num,
                threat_summaries=[
                    str(e.get("summary", ""))
                    for e in effect_dicts
                    if e.get("is_threat") and e.get("summary")
                ],
                threat_effects=effect_dicts,
                tls_assessment=tls_assessment,
            )
        else:
            hearthroom = {
                "schema_version": "hearthroom.v2",
                "tldr": headline,
                "narrative_steps": self._build_plain_english_steps(tier_num),
                "idioms": [],
                "proof_tree": [],
            }

        # Display-safe system_changes & extracted_iocs (needed for IOC top-12 disclosure check)
        system_changes = {
            "files_read": sorted({_safe(x, max_len=160) for x in self.files_read if x}),
            "files_written_or_deleted": sorted({_safe(x, max_len=160) for x in self.files_written_or_deleted if x}),
            "network_targets": sorted({_safe(x, max_len=160) for x in self.network_targets if x}),
            "uses_admin_privileges": bool(self.uses_admin_privileges),
            "persistence_locations": sorted({_safe(x, max_len=160) for x in self.persistence_locations if x}),
            "processes_or_services_affected": sorted({_safe(x, max_len=120) for x in self.processes_or_services_affected if x}),
        }
        extracted_iocs = {
            "urls": sorted({_safe(u, max_len=200) for u in self.urls if u}),
            "domains": sorted({_safe(d, max_len=160) for d in self.domains if d}),
            "ips": sorted({_safe(ip, max_len=64) for ip in self.ips if ip}),
            "sensitive_paths": sorted({_safe(p, max_len=160) for p in self.sensitive_paths if p}),
            "ports": sorted(self.ports),
        }

        # 5c. Risk-Prioritized Anti-Flooding Disclosure & Multi-Threat TL;DR Synthesis (H13)
        headline, final_tldr, plain_english_steps, recommendation, hearthroom = self._finalize_explanation(
            tier_num=tier_num,
            headline=headline,
            recommendation=recommendation,
            effect_dicts=effect_dicts,
            hearthroom=hearthroom,
            tls_assessment=tls_assessment,
            extracted_iocs=extracted_iocs,
        )

        # Verify zero reassuring phrasing on T3/T4 verdicts
        if tier_num >= 3:
            combined_lower = (headline + " " + final_tldr + " " + recommendation).lower()
            for phrase in _FORBIDDEN_REASSURANCE_PHRASES:
                assert phrase not in combined_lower, (
                    f"False-reassurance phrase '{phrase}' emitted on {verdict} verdict"
                )

        prov_tier = "N/A"
        url_provenance: list[dict[str, Any]] = []
        if self.urls:
            try:
                import hearthshell_url_policy as hs_url_policy
                prov_tier, url_provenance = hs_url_policy.summarize_url_provenance(self.urls)
            except Exception:
                prov_tier = "P1"

        integrity_level = 0
        if EFFECT_VISUAL_SPOOF_OR_PASTEJACK in effect_types:
            integrity_level = 4
        elif EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in effect_types or int(self.pillar_b.get("max_layer_depth", 0)) > 0:
            integrity_level = 3
        elif self.urls:
            integrity_level = 2

        tls_weakened = bool(
            tls_assessment.get("tls_disabled")
            or tls_assessment.get("rogue_ca")
            or tls_assessment.get("weak_tls_protocol")
            or tls_assessment.get("ssh_host_key_disabled")
        )
        rating = hs_rating.compute_holistic_rating(
            hs_rating.RatingInputs(
                base_tier_num=tier_num,
                intent_level=max(tier_num, 2 if self.uses_admin_privileges else 0),
                provenance_tier=prov_tier,
                payload_level=-1,
                integrity_level=integrity_level,
                coverage="LIMITED" if bool(self.pillar_b.get("budget_flags")) else "HIGH",
                has_remote_exec=(EFFECT_REMOTE_CODE_EXEC_PIPE in effect_types),
                is_hash_pinned=False,
                tls_weakened=tls_weakened,
            )
        )

        layer_texts = [
            str(layer.get("source_text") or "")
            for layer in (self.pillar_b.get("layers") or [])
            if isinstance(layer, dict) and layer.get("source_text")
        ]
        actionable = hs_act.build_actionable_defense(
            tier_num=tier_num,
            effects=effect_dicts,
            effect_types=effect_types,
            system_changes=system_changes,
            extracted_iocs=extracted_iocs,
            tls_assessment=tls_assessment,
            command_text="\n".join(layer_texts),
            recovered_commands=self.pillar_b.get("recovered_commands"),
        )

        return {
            "schema_version": "hearthshell.pillar_c.v1",
            "input_sha256": self.pillar_b.get("input_sha256", ""),
            "input_bytes_len": int(self.pillar_b.get("input_bytes_len", 0)),
            "tier": tier_label,
            "tier_num": tier_num,
            "verdict": verdict,
            "risk_score": risk_score,
            "headline": headline,
            "tldr": final_tldr,
            "plain_english_steps": plain_english_steps,
            "hearthroom": hearthroom,
            "rating": rating,
            "blast_radius": actionable["blast_radius"],
            "safe_alternatives": actionable["safe_alternatives"],
            "mitre_techniques": actionable["mitre_techniques"],
            "url_provenance": url_provenance,
            "tls_assessment": tls_assessment,
            "hidden_behaviors_uncovered": list(self.hidden_behaviors),
            "effects": effect_dicts,
            "effect_types": effect_types,
            "system_changes": system_changes,
            "extracted_iocs": extracted_iocs,
            "recommendation": recommendation,
            "deception_indicators": {
                "visual_spoofing_detected": bool(self.pillar_a.get("spoof_flags")),
                "obfuscation_layers_unwrapped": int(self.pillar_b.get("max_layer_depth", 0)),
                "prompt_injection_immune": True,
                "quarantined_comments_count": self.quarantined_comments_count,
                "decoy_echo_count": self.decoy_echo_count,
            },
            **({"powershell_analysis": list(self.powershell_analysis)} if self.powershell_analysis else {}),
            **({"python_analysis": list(self.python_analysis)} if self.python_analysis else {}),
            **({"polyglot_analysis": list(self.polyglot_analysis)} if self.polyglot_analysis else {}),
            **({"kill_chains": list(self.kill_chains)} if self.kill_chains else {}),
            "pillar_b": self.pillar_b,
        }


# ============================================================================
# Public Entrypoints: translate() & analyze_pillar_c()
# ============================================================================


def translate(
    pillar_b_report: dict[str, Any],
    *,
    root_ast: hs_parser.Script | None = None,
) -> dict[str, Any]:
    """Compile a Pillar B report into canonical Effect IR and plain-English explanation."""
    return _SemanticTranslator(pillar_b_report, root_ast=root_ast).run()


def analyze_pillar_c(
    raw_bytes: bytes | str,
    *,
    serialize_ast: bool = False,
) -> dict[str, Any]:
    """Unified Pillar C entrypoint: runs Pillar A -> Pillar B -> Pillar C deterministically."""
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")
    pillar_b, root_ast = hs_deobf.analyze_pillar_b(
        data, serialize_ast=serialize_ast, return_ast=True
    )
    return translate(pillar_b, root_ast=root_ast)

# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Layer-2 cross-step compound kill-chain correlator.

Operates deterministically in O(n) over Pillar B recovered commands, Pillar C
effects, system changes, and optional PDG context to recognize multi-stage Linux
attack kill chains while maintaining strict specificity on benign developer and
sysadmin workflows (zero false triggers on single commands or benign twins).

Covered compound kill-chain families:
1. Credential Collection -> Archive/Encode -> Network Exfiltration (-> Anti-Forensics)
2. Sensitive File Encode -> Iterative DNS Subdomain Exfiltration Loop (-> Wipe)
3. C Source Drop -> Shared-Object Compile (`-shared`/`-fPIC`) -> `LD_PRELOAD` / `/etc/ld.so.preload` Hijack
4. SSH `authorized_keys` Backdoor -> `sshd_config` Weakening / Firewall Disable / Private-Key Exfil
5. Security Defense Impairment (`ufw`/`iptables`/`nft`/`auditd`/`apparmor`/`selinux`/`hearthd`) -> Log/History Wipe
6. Persistence Mechanism Carrying Remote Beacon / Reverse Shell -> Defense Impairment / Anti-Forensics
7. Staged Dropper (Download -> `chmod +x` -> Execute -> Self-Delete / Exfil / Anti-Forensics)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from hearthshell_translate_rules import (
    EFFECT_CREDENTIAL_SECRET_ACCESS,
    EFFECT_DEFENSE_EVASION_TAMPER,
    EFFECT_DESTRUCTIVE_LOCAL_OP,
    EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
    EFFECT_NETWORK_EXFIL_UPLOAD,
    EFFECT_PERSISTENCE_INSTALL,
    EFFECT_PRIVILEGE_ESCALATION_AUTH,
    EFFECT_REMOTE_CODE_EXEC_PIPE,
    EFFECT_REVERSE_OR_BIND_SHELL,
    _DEV_NET_RE,
    _LOG_HISTORY_PATH_RE,
    _match_credential_path,
    _match_persistence_path,
    _safe,
)

_ARCHIVE_ENCODE_BINS: frozenset[str] = frozenset(
    {"tar", "zip", "gzip", "bzip2", "xz", "7z", "zstd", "base64", "base32", "xxd", "od", "hexdump"}
)
_DNS_BINS: frozenset[str] = frozenset({"dig", "nslookup", "host", "drill", "kdig"})
_COMPILER_BINS: frozenset[str] = frozenset({"gcc", "cc", "clang", "g++", "c++"})
_DOWNLOAD_BINS: frozenset[str] = frozenset({"curl", "wget", "fetch", "aria2c", "axel"})

_SSHD_WEAKEN_RE = re.compile(
    r"(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes|"
    r"ChallengeResponseAuthentication\s+yes|KbdInteractiveAuthentication\s+yes)",
    re.IGNORECASE,
)
_SENSITIVE_FIND_NAME_RE = re.compile(
    r"(?:^|/)(?:\*?\.(?:env|key|pem|p12|pfx|kdbx)|id_rsa\*?|id_ed25519\*?|credentials|shadow|logins\.json|key4\.db)$",
    re.IGNORECASE,
)
_RCE_PIPE_IN_STR_RE = re.compile(
    r"\b(?:curl|wget|fetch|irm|iwr)\b[^\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b",
    re.IGNORECASE,
)


@dataclass
class _ChainSignals:
    """Normalized multi-step behavioral signals extracted across all commands & effects."""

    sensitive_path_targets: list[str] = field(default_factory=list)
    archive_encode_tools: list[str] = field(default_factory=list)
    exfil_targets: list[str] = field(default_factory=list)
    dns_exfil_targets: list[str] = field(default_factory=list)
    has_loop: bool = False
    has_dns_in_loop_or_tainted: bool = False

    compiled_so_paths: list[str] = field(default_factory=list)
    has_c_source_write: bool = False
    ld_preload_targets: list[str] = field(default_factory=list)

    ssh_authorized_path_targets: list[str] = field(default_factory=list)
    has_sshd_weaken: bool = False
    has_ssh_keygen_tmp: bool = False
    has_sshd_restart: bool = False

    defense_impair_items: list[str] = field(default_factory=list)
    anti_forensics_items: list[str] = field(default_factory=list)

    persistence_items: list[str] = field(default_factory=list)
    has_embedded_rce: bool = False
    has_embedded_revshell: bool = False

    staged_dl_exec_targets: list[str] = field(default_factory=list)
    deleted_paths: list[str] = field(default_factory=list)
    shredded_paths: list[str] = field(default_factory=list)


def _add_unique(lst: list[str], item: str, cap: int = 8) -> None:
    if item and item not in lst and len(lst) < cap:
        lst.append(item)


def _extract_signals_from_effects(effects: list[Any], sig: _ChainSignals) -> None:
    for eff in effects:
        et = str(getattr(eff, "effect_type", "") or (eff.get("effect_type", "") if isinstance(eff, dict) else ""))
        is_thr = bool(getattr(eff, "is_threat", False) if not isinstance(eff, dict) else eff.get("is_threat", False))
        cmd = str(getattr(eff, "command", "") if not isinstance(eff, dict) else eff.get("command", ""))
        ev = str(getattr(eff, "evidence", "") if not isinstance(eff, dict) else eff.get("evidence", ""))
        summ = str(getattr(eff, "summary", "") if not isinstance(eff, dict) else eff.get("summary", ""))
        tgts = list(getattr(eff, "targets", []) if not isinstance(eff, dict) else eff.get("targets", []))

        if not is_thr:
            continue

        if et == EFFECT_CREDENTIAL_SECRET_ACCESS:
            _add_unique(sig.sensitive_path_targets, tgts[0] if tgts else cmd)
        elif et == EFFECT_NETWORK_EXFIL_UPLOAD:
            _add_unique(sig.exfil_targets, tgts[0] if tgts else cmd)
            if ev.startswith("dns_exfil:") or cmd in _DNS_BINS:
                sig.has_dns_in_loop_or_tainted = True
                _add_unique(sig.dns_exfil_targets, tgts[0] if tgts else cmd)
        elif et == EFFECT_PERSISTENCE_INSTALL:
            _add_unique(sig.persistence_items, tgts[0] if tgts else cmd)
            for t in tgts:
                if "authorized_keys" in t:
                    _add_unique(sig.ssh_authorized_path_targets, t)
                if "ld.so.preload" in t:
                    _add_unique(sig.ld_preload_targets, t)
            if "authorized_keys" in summ or "authorized_keys" in ev:
                _add_unique(sig.ssh_authorized_path_targets, "authorized_keys")
            if "ld.so.preload" in summ or "ld.so.preload" in ev:
                _add_unique(sig.ld_preload_targets, "/etc/ld.so.preload")
        elif et == EFFECT_ENV_HOOK_OR_MEMORY_LOADER:
            if "LD_PRELOAD" in cmd or "LD_PRELOAD" in ev or any("LD_PRELOAD" in t for t in tgts):
                _add_unique(sig.ld_preload_targets, "LD_PRELOAD")
        elif et == EFFECT_DEFENSE_EVASION_TAMPER:
            ev_low = ev.lower()
            if any(k in ev_low for k in ("defense_disable", "disable_sec_service", "kill_sec", "sshd_weaken", "sysctl_weaken")):
                _add_unique(sig.defense_impair_items, tgts[0] if tgts else cmd)
                if "sshd_weaken" in ev_low:
                    sig.has_sshd_weaken = True
            elif any(k in ev_low for k in ("history", "log", "truncate", "shred", "unset_histfile", "journal_vacuum", "stealth_bg")):
                _add_unique(sig.anti_forensics_items, tgts[0] if tgts else cmd)
        elif et == EFFECT_DESTRUCTIVE_LOCAL_OP:
            if cmd == "shred" or ev.startswith("shred"):
                _add_unique(sig.anti_forensics_items, f"shred:{tgts[0]}" if tgts else "shred")
        elif et == EFFECT_REMOTE_CODE_EXEC_PIPE:
            if ev.startswith(("staged_exec:", "remote_exec:exec_of_tainted", "remote_exec:shell_exec_of_tainted", "chmod_downloaded_staged")):
                _add_unique(sig.staged_dl_exec_targets, tgts[0] if tgts else cmd)
        elif et == EFFECT_REVERSE_OR_BIND_SHELL:
            sig.has_embedded_revshell = True


def _extract_signals_from_commands(
    commands: list[dict[str, Any]],
    tainted_files: dict[str, Any],
    sig: _ChainSignals,
) -> None:
    """Scan Pillar B recovered commands for staging, loops, compiler, SSH, and wipe primitives."""
    for cmd in commands:
        b = str(cmd.get("resolved_binary", "")).rsplit("/", 1)[-1]
        argv = [str(x) for x in (cmd.get("argv") or [])]
        args = argv[1:]
        raw_cmd = str(cmd.get("raw_command", ""))
        redirs = list(cmd.get("redirections") or [])
        joined = " ".join(args)

        if b in _ARCHIVE_ENCODE_BINS:
            _add_unique(sig.archive_encode_tools, b)

        # Credential search via find (-name '.env' / '*.key' / '*.pem')
        if b == "find":
            for i, a in enumerate(args):
                if a in ("-name", "-iname") and i + 1 < len(args) and _SENSITIVE_FIND_NAME_RE.search(args[i + 1]):
                    _add_unique(sig.sensitive_path_targets, args[i + 1])

        # DNS lookup inside a loop or with tainted/variable subdomain
        if b in _DNS_BINS:
            if bool(cmd.get("tainted")) or "$" in raw_cmd or "`" in raw_cmd:
                sig.has_dns_in_loop_or_tainted = True
                for a in args:
                    clean = a.lstrip(".")
                    if "." in clean and not clean.startswith("-") and not clean.startswith("+"):
                        _add_unique(sig.dns_exfil_targets, clean)

        # C source file drop -> gcc/cc/clang -shared -fPIC -> .so
        if b in _COMPILER_BINS:
            is_shared = any(a in ("-shared", "-fPIC", "-fpic") for a in args) or any(a.endswith(".so") for a in args)
            if is_shared:
                out_p = ""
                for i, a in enumerate(args):
                    if a == "-o" and i + 1 < len(args):
                        out_p = args[i + 1]
                        break
                _add_unique(sig.compiled_so_paths, out_p or f"{b} -shared")

        # Check written files (C sources, sshd_config, persistence containing LD_PRELOAD/RCE/revshell)
        payload_chunks: list[str] = []
        if b in ("echo", "printf"):
            payload_chunks.extend(a.replace("\\n", "\n") for a in args)
        for r in redirs:
            op = str(r.get("op", ""))
            tgt = str(r.get("target", ""))
            if op in ("<<", "<<<") and tgt:
                payload_chunks.append(tgt)
            if op in (">", ">>", ">|") and tgt:
                if tgt.endswith((".c", ".cc", ".cpp")):
                    sig.has_c_source_write = True
                if "sshd_config" in tgt:
                    sig.has_sshd_weaken = True
                    _add_unique(sig.defense_impair_items, tgt)
                if "authorized_keys" in tgt:
                    _add_unique(sig.ssh_authorized_path_targets, tgt)
                    _add_unique(sig.persistence_items, tgt)
                if "ld.so.preload" in tgt:
                    _add_unique(sig.ld_preload_targets, tgt)
        payload_blob = "\n".join(payload_chunks)

        if "LD_PRELOAD" in payload_blob or "LD_PRELOAD" in joined:
            if any(
                _match_persistence_path(str(r.get("target", ""))) is not None
                for r in redirs
                if str(r.get("op", "")) in (">", ">>", ">|")
            ) or "LD_PRELOAD=" in raw_cmd:
                _add_unique(sig.ld_preload_targets, "LD_PRELOAD")

        if _RCE_PIPE_IN_STR_RE.search(payload_blob) or _RCE_PIPE_IN_STR_RE.search(joined):
            sig.has_embedded_rce = True
        if _DEV_NET_RE.search(payload_blob) or "/dev/tcp/" in payload_blob or "/dev/udp/" in payload_blob:
            sig.has_embedded_revshell = True

        # SSH keygen into /tmp or /dev/shm + sshd_config tampering + sshd reload/restart
        if b == "ssh-keygen":
            for i, a in enumerate(args):
                if a == "-f" and i + 1 < len(args) and args[i + 1].startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                    sig.has_ssh_keygen_tmp = True
        if b in ("sed", "tee", "cp", "mv") and any("sshd_config" in a for a in args):
            if _SSHD_WEAKEN_RE.search(joined) or b == "tee" or "-i" in args:
                sig.has_sshd_weaken = True
                _add_unique(sig.defense_impair_items, "/etc/ssh/sshd_config")
        if b in ("systemctl", "service") and any(w in args for w in ("restart", "reload")) and any(w in args for w in ("ssh", "sshd", "ssh.service", "sshd.service")):
            sig.has_sshd_restart = True
        if b == "journalctl" and any(a.startswith(("--vacuum-time", "--vacuum-size", "--vacuum-files")) for a in args):
            _add_unique(sig.anti_forensics_items, "journalctl --vacuum")

        # Anti-forensic deletion/shredding of temporary staging artifacts or history/logs
        if b == "rm":
            for a in args:
                if not a.startswith("-"):
                    _add_unique(sig.deleted_paths, a)
                    if _LOG_HISTORY_PATH_RE.search(a):
                        _add_unique(sig.anti_forensics_items, a)
        elif b == "shred":
            for a in args:
                if not a.startswith("-"):
                    _add_unique(sig.shredded_paths, a)
                    _add_unique(sig.anti_forensics_items, f"shred:{a}")
        elif b == "unset" and any(a in ("HISTFILE", "HISTSIZE", "HISTFILESIZE") for a in args):
            _add_unique(sig.anti_forensics_items, "unset HISTFILE")
        elif b == "export" and any(a.startswith(("HISTFILE=", "HISTSIZE=0", "HISTFILESIZE=0")) for a in args):
            _add_unique(sig.anti_forensics_items, "HISTSIZE=0")
        elif b == "history" and any(a in ("-c", "-d", "-w") for a in args):
            _add_unique(sig.anti_forensics_items, "history -c")

        # Track executed downloaded paths even if run with args (`/dev/shm/.upd --install`)
        if argv and argv[0] in tainted_files:
            _add_unique(sig.staged_dl_exec_targets, argv[0])


def _append_chain(
    chains: list[dict[str, Any]],
    chain_effects: list[dict[str, Any]],
    hidden: list[str],
    *,
    chain_id: str,
    name: str,
    stage_types: list[str],
    stages: list[str],
    summary: str,
    mitre: list[str],
    effect_type: str,
    targets: list[str],
) -> None:
    chains.append(
        {
            "chain_id": chain_id,
            "name": name,
            "stage_types": list(stage_types),
            "stages": list(stages),
            "severity": "T4",
            "summary": summary,
            "mitre": list(mitre),
        }
    )
    chain_effects.append(
        {
            "effect_type": effect_type,
            "severity": "CRITICAL",
            "is_threat": True,
            "command": f"kill_chain:{chain_id}",
            "summary": summary,
            "targets": [t for t in targets if t][:6],
            "evidence": f"kill_chain:{chain_id}",
        }
    )
    hidden.append(summary)


def _match_exfil_chains(
    sig: _ChainSignals,
    chains: list[dict[str, Any]],
    chain_effects: list[dict[str, Any]],
    hidden: list[str],
) -> None:
    """Match DNS covert exfiltration loop and credential-archive-exfil chains."""
    if sig.has_dns_in_loop_or_tainted and (sig.sensitive_path_targets or sig.archive_encode_tools or sig.has_loop):
        stage_types = ["credential_access", "exfiltration"]
        stages = [
            f"Reads/encodes sensitive data ({_safe(', '.join(sig.sensitive_path_targets[:2] or sig.archive_encode_tools[:2]), max_len=64)})",
            f"Exfiltrates encoded chunks via DNS subdomain loop to `{_safe(sig.dns_exfil_targets[0] if sig.dns_exfil_targets else 'external domain', max_len=64)}`",
        ]
        mitre = ["T1552", "T1048.003"]
        if sig.anti_forensics_items:
            stage_types.append("anti_forensics")
            stages.append(f"Erases activity traces ({_safe(sig.anti_forensics_items[0], max_len=48)})")
            mitre.append("T1070.003")
        summary = (
            "Compound multi-stage kill chain (DNS covert exfiltration): encodes sensitive credentials/files "
            f"and exfiltrates chunks via DNS queries to `{_safe(sig.dns_exfil_targets[0] if sig.dns_exfil_targets else 'an external domain', max_len=64)}`"
            + (" then wipes forensic history." if sig.anti_forensics_items else ".")
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_DNS_COVERT_EXFIL_LOOP",
            name="DNS Tunneling / Covert Exfiltration Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
            targets=sig.dns_exfil_targets[:2] + sig.sensitive_path_targets[:2],
        )
        return

    if sig.sensitive_path_targets and sig.exfil_targets:
        has_tmp_cleanup = any(p.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) for p in sig.deleted_paths + sig.shredded_paths)
        has_af = bool(sig.anti_forensics_items) or has_tmp_cleanup
        stage_types = ["credential_access", "exfiltration"]
        stages = [f"Collects sensitive credentials ({_safe(', '.join(sig.sensitive_path_targets[:2]), max_len=64)})"]
        if sig.archive_encode_tools:
            stages.append(f"Stages/encodes data using `{_safe(', '.join(sig.archive_encode_tools[:2]), max_len=40)}`")
        stages.append(f"Exfiltrates stolen data over the network to `{_safe(sig.exfil_targets[0], max_len=64)}`")
        mitre = ["T1552", "T1560", "T1041"] if sig.archive_encode_tools else ["T1552", "T1041"]
        if has_af:
            stage_types.append("anti_forensics")
            stages.append("Removes staging archive or clears forensic history/logs")
            mitre.append("T1070")
        summary = (
            "Compound multi-stage kill chain (credential theft & exfiltration): collects sensitive secrets "
            f"(`{_safe(sig.sensitive_path_targets[0], max_len=64)}`), "
            + (f"stages/encodes via `{_safe(sig.archive_encode_tools[0], max_len=24)}`, " if sig.archive_encode_tools else "")
            + f"uploads them to `{_safe(sig.exfil_targets[0], max_len=64)}`"
            + (", and wipes forensic traces." if has_af else ".")
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_CRED_COLLECT_ARCHIVE_EXFIL",
            name="Credential Collection -> Archive/Encode -> Exfiltration Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
            targets=sig.sensitive_path_targets[:2] + sig.exfil_targets[:2],
        )


def _match_hijack_and_ssh_chains(
    sig: _ChainSignals,
    chains: list[dict[str, Any]],
    chain_effects: list[dict[str, Any]],
    hidden: list[str],
) -> None:
    """Match compile+LD_PRELOAD hijack and SSH backdoor+weakening/exfil chains."""
    if sig.compiled_so_paths and sig.ld_preload_targets:
        has_persist = any("ld.so.preload" in t for t in sig.ld_preload_targets) or bool(sig.persistence_items)
        has_src_wipe = any(p.endswith((".c", ".cc", ".cpp")) for p in sig.deleted_paths + sig.shredded_paths) or bool(sig.anti_forensics_items)
        stage_types = ["privilege_escalation"]
        if has_persist:
            stage_types.append("persistence")
        if has_src_wipe:
            stage_types.append("anti_forensics")
        stages = [
            f"Compiles malicious shared library (`{_safe(sig.compiled_so_paths[0], max_len=64)}`)",
            f"Hijacks dynamic linker execution via `{_safe(sig.ld_preload_targets[0], max_len=48)}` for privilege escalation",
        ]
        mitre = ["T1027.004", "T1574.006"]
        if has_src_wipe:
            stages.append("Deletes/shreds C source file to conceal the rootkit hook")
            mitre.append("T1070.004")
        summary = (
            "Compound multi-stage kill chain (compile-and-hijack dynamic linker): compiles a shared library "
            f"(`{_safe(sig.compiled_so_paths[0], max_len=64)}`) and injects it via `{_safe(sig.ld_preload_targets[0], max_len=48)}` "
            "for privilege escalation and persistent code hijacking"
            + (" before deleting source artifacts." if has_src_wipe else ".")
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_COMPILE_LD_PRELOAD_HIJACK",
            name="Compile-and-Hijack Dynamic Linker (LD_PRELOAD) Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
            targets=sig.compiled_so_paths[:2] + sig.ld_preload_targets[:2],
        )

    if sig.ssh_authorized_path_targets and (sig.has_sshd_weaken or sig.defense_impair_items or sig.exfil_targets):
        stage_types = ["persistence"]
        stages = [f"Installs SSH backdoor key in `{_safe(sig.ssh_authorized_path_targets[0], max_len=64)}`"]
        mitre = ["T1098.004"]
        if sig.has_sshd_weaken or sig.defense_impair_items:
            stage_types.append("defense_evasion")
            stages.append(
                f"Weakens SSH daemon/firewall defenses ({_safe(', '.join(sig.defense_impair_items[:2]) or 'sshd_config', max_len=64)})"
            )
            mitre.append("T1562")
        if sig.exfil_targets:
            stage_types.append("exfiltration")
            stages.append(f"Exfiltrates generated SSH private key to `{_safe(sig.exfil_targets[0], max_len=64)}`")
            mitre.append("T1041")
        if sig.anti_forensics_items or sig.shredded_paths:
            stage_types.append("anti_forensics")
            stages.append("Wipes temporary key artifacts or auth logs")
            mitre.append("T1070")
        summary = (
            "Compound multi-stage kill chain (SSH backdoor implant): authorizes an attacker SSH key "
            f"(`{_safe(sig.ssh_authorized_path_targets[0], max_len=64)}`) and "
            + ("exfiltrates the private key while wiping traces." if sig.exfil_targets else "weakens SSH/firewall defenses for persistent remote access.")
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_SSH_BACKDOOR_CHAIN",
            name="SSH Backdoor + Defense Weakening / Key Exfil Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_PERSISTENCE_INSTALL,
            targets=sig.ssh_authorized_path_targets[:1] + sig.defense_impair_items[:2] + sig.exfil_targets[:1],
        )


def _match_evasion_persist_dropper_chains(
    sig: _ChainSignals,
    chains: list[dict[str, Any]],
    chain_effects: list[dict[str, Any]],
    hidden: list[str],
) -> None:
    """Match defense-impairment+wipe, persistence+beacon+wipe, and staged-dropper+self-delete chains."""
    if sig.defense_impair_items and sig.anti_forensics_items and not sig.persistence_items:
        summary = (
            "Compound multi-stage kill chain (defense impairment & anti-forensics): disables security protections "
            f"(`{_safe(', '.join(sig.defense_impair_items[:2]), max_len=64)}`) and erases audit logs/shell history "
            f"(`{_safe(', '.join(sig.anti_forensics_items[:2]), max_len=64)}`)."
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_DEFENSE_IMPAIR_AND_ANTI_FORENSICS",
            name="Defense Impairment + Anti-Forensics Wipe Kill Chain",
            stage_types=["defense_evasion", "anti_forensics"],
            stages=[
                f"Impairs security defenses ({_safe(', '.join(sig.defense_impair_items[:3]), max_len=80)})",
                f"Wipes logs/history ({_safe(', '.join(sig.anti_forensics_items[:3]), max_len=80)})",
            ],
            summary=summary,
            mitre=["T1562.001", "T1562.004", "T1070.002", "T1070.003"],
            effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
            targets=sig.defense_impair_items[:2] + sig.anti_forensics_items[:2],
        )

    if sig.persistence_items and (sig.has_embedded_rce or sig.has_embedded_revshell) and (sig.anti_forensics_items or sig.defense_impair_items):
        stage_types = ["persistence"]
        stages = [f"Installs persistence (`{_safe(sig.persistence_items[0], max_len=64)}`)"]
        mitre = ["T1053.003", "T1059.004"]
        if sig.has_embedded_rce:
            stage_types.append("remote_exec")
            stages.append("Embeds remote download-and-execute dropper beacon (`curl`/`wget | sh`)")
        if sig.has_embedded_revshell:
            stage_types.append("reverse_shell")
            stages.append("Embeds interactive `/dev/tcp` reverse shell payload")
        if sig.defense_impair_items:
            stage_types.append("defense_evasion")
            stages.append(f"Disables security monitoring (`{_safe(sig.defense_impair_items[0], max_len=48)}`)")
            mitre.append("T1562.001")
        if sig.anti_forensics_items:
            stage_types.append("anti_forensics")
            stages.append(f"Wipes logs/history (`{_safe(sig.anti_forensics_items[0], max_len=48)}`)")
            mitre.append("T1070")
        payload_lbl = "a remote dropper beacon" if sig.has_embedded_rce else "a reverse shell"
        summary = (
            f"Compound multi-stage kill chain (persistent beacon & evasion): installs {payload_lbl} inside "
            f"`{_safe(sig.persistence_items[0], max_len=64)}` while impairing defenses or wiping forensic logs/history."
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_PERSIST_BEACON_AND_EVASION",
            name="Persistence + Beacon/Reverse-Shell + Wipe Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_PERSISTENCE_INSTALL,
            targets=sig.persistence_items[:2] + sig.defense_impair_items[:1] + sig.anti_forensics_items[:1],
        )

    has_self_del = any(t in sig.deleted_paths or t in sig.shredded_paths for t in sig.staged_dl_exec_targets)
    if sig.staged_dl_exec_targets and (has_self_del or sig.anti_forensics_items or sig.exfil_targets or sig.sensitive_path_targets):
        stage_types = ["remote_exec"]
        stages = [f"Downloads and executes staged hidden payload (`{_safe(sig.staged_dl_exec_targets[0], max_len=64)}`)"]
        mitre = ["T1105", "T1059.004"]
        if sig.sensitive_path_targets:
            stage_types.append("credential_access")
            stages.append(f"Accesses credentials (`{_safe(sig.sensitive_path_targets[0], max_len=48)}`)")
            mitre.append("T1552")
        if sig.exfil_targets:
            stage_types.append("exfiltration")
            stages.append(f"Exfiltrates data to `{_safe(sig.exfil_targets[0], max_len=64)}`")
            mitre.append("T1041")
        if has_self_del or sig.anti_forensics_items:
            stage_types.append("anti_forensics")
            stages.append("Self-deletes/shreds the dropped binary and/or clears history")
            mitre.append("T1070.004")
        summary = (
            "Compound multi-stage kill chain (staged dropper & self-delete): downloads and executes "
            f"`{_safe(sig.staged_dl_exec_targets[0], max_len=64)}`, then "
            + ("exfiltrates credentials and shreds artifacts." if sig.exfil_targets else "self-deletes the payload and erases traces.")
        )
        _append_chain(
            chains, chain_effects, hidden,
            chain_id="KC_STAGED_DROPPER_EXEC_WIPE",
            name="Staged Dropper -> Execute -> Self-Delete Kill Chain",
            stage_types=stage_types,
            stages=stages,
            summary=summary,
            mitre=mitre,
            effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
            targets=sig.staged_dl_exec_targets[:2] + sig.exfil_targets[:1],
        )


def correlate_kill_chains(
    effects: list[Any],
    commands: list[dict[str, Any]],
    *,
    pillar_b: dict[str, Any],
    files_read: set[str] | list[str] = (),
    files_written: set[str] | list[str] = (),
    persistence_locations: set[str] | list[str] = (),
    sensitive_paths: set[str] | list[str] = (),
    network_targets: set[str] | list[str] = (),
    processes_or_services_affected: set[str] | list[str] = (),
    tainted_files: dict[str, Any] | None = None,
    has_loop: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Correlate cross-step effects & commands into structured T4 compound kill chains."""
    if len(commands) < 2 and len(effects) < 2:
        return [], [], []

    sig = _ChainSignals(has_loop=has_loop)
    _extract_signals_from_effects(effects, sig)
    _extract_signals_from_commands(commands, tainted_files or {}, sig)

    norm_txt = str(pillar_b.get("normalized_logical_text") or "")
    if re.search(r"\b(?:for|while|until)\b[^\n;]*;\s*do\b", norm_txt):
        sig.has_loop = True
    if "LD_PRELOAD=" in norm_txt and any(p for p in persistence_locations if _match_persistence_path(str(p)) is not None):
        _add_unique(sig.ld_preload_targets, "LD_PRELOAD")

    if sig.exfil_targets or sig.has_dns_in_loop_or_tainted:
        for fp in list(files_read) + list(sensitive_paths):
            if _match_credential_path(str(fp)) is not None:
                _add_unique(sig.sensitive_path_targets, str(fp))

    chains: list[dict[str, Any]] = []
    chain_effects: list[dict[str, Any]] = []
    hidden: list[str] = []

    _match_exfil_chains(sig, chains, chain_effects, hidden)
    _match_hijack_and_ssh_chains(sig, chains, chain_effects, hidden)
    _match_evasion_persist_dropper_chains(sig, chains, chain_effects, hidden)

    return chains, chain_effects, hidden

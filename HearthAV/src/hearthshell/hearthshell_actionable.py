# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Layer-2 Explanation Fidelity & Actionable Defense Engine (H13/H14).

Pure static, zero-execution, zero-network-I/O module providing:
- H13 (EFI): Risk-prioritized anti-flooding step disclosure (top-12 promotion of
  all T3/T4 threats, TLS bypasses, and missing external IOCs while collapsing
  repetitive benign setup scaffolding), multi-threat TL;DR synthesis with strict
  verdict consistency, zero false-reassurance enforcement, and Pango XML safety.

Imports only Python stdlib and Layer-0 `hearthshell_lex` (zero import cycles).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import hearthshell_lex as hs_lex

DISCLOSURE_WINDOW = 12

FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
    "all security checks passed",
    "verified safe",
    "official hearthav verified updater",
)

BENIGN_SCAFFOLDING_TLDR_PATTERNS: tuple[str, ...] = (
    "builds targets defined in a makefile",
    "applies planned infrastructure changes",
    "creates a directory",
    "creates directories",
    "prints text",
    "changes the working directory",
    "lists files",
    "displays system information",
    "shows git status",
    "checks git status",
    "inspects container",
    "lists running containers",
    "runs make",
    "runs terraform",
    "manages git source-code repositories",
    "lists kubernetes resources",
    "configures cross-platform c/c++ builds",
)

THREAT_TLDR_KEYWORDS: tuple[str, ...] = (
    "danger",
    "critical",
    "malicious",
    "threat",
    "suspicious",
    "download",
    "remote",
    "exec",
    "shell",
    "exfil",
    "upload",
    "steal",
    "credential",
    "ssh",
    "authorized_keys",
    "backdoor",
    "persist",
    "cron",
    "systemd",
    "preload",
    "firewall",
    "ufw",
    "iptables",
    "auditd",
    "hearthd",
    "disable",
    "impair",
    "wipe",
    "delete",
    "destroy",
    "overwrite",
    "shred",
    "history",
    "log",
    "escape",
    "privileged",
    "obfuscat",
    "spoof",
    "bypass",
    "tls",
    "unverified",
    "hook",
    "reverse",
    "inject",
    "tamper",
    "escalat",
    "root",
    "sudo",
    "kill chain",
    "chain",
)

_RAW_PANGO_TAG_RE = re.compile(
    r"</?(?:span|script|b|i|u|tt|big|small)\b[^>]*>",
    re.IGNORECASE,
)

_SECURITY_CONFIG_PATH_RE = re.compile(
    r"(?:/etc/ssh/sshd_config|/etc/sudoers(?:\.d/\S*)?|/etc/pam\.d/\S*|/etc/security/\S*|"
    r"/etc/apparmor(?:\.d)?/\S*|/etc/selinux/\S*|/etc/audit/\S*|/etc/ufw/\S*)",
    re.IGNORECASE,
)

_ANTI_FORENSICS_HINTS: tuple[str, ...] = (
    "history",
    "histfile",
    "shred",
    "auth.log",
    "syslog",
    "wtmp",
    "btmp",
    "/var/log",
    "truncate",
    "erase activity traces",
    "cover tracks",
)

_CONTAINER_ESCAPE_HINTS: tuple[str, ...] = (
    "privileged",
    "hostpid",
    "hostpath",
    "hostnetwork",
    "docker.sock",
    "/:/host",
    "container escape",
    "sys_admin",
    "unconfined",
    "kubectl",
)

_GENERIC_COMMAND_NAMES: frozenset[str] = frozenset(
    {
        "",
        "redirection",
        "assignment",
        "CompoundIf",
        "CompoundWhileUntil",
        "CompoundFor",
        "FunctionDef",
        "stdout_message",
        "visual_spoof",
        "obfuscated_layers",
        "command_obfuscation",
    }
)

_STEP_NUM_PREFIX_RE = re.compile(r"^\d+\.\s*")
_STEP_TAG_PREFIX_RE = re.compile(r"^\[Step \d+\]\s*")
_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def safe_text(text: str, max_len: int = 120) -> str:
    """Escape dynamic literals through C11 `hs_lex.escape_display(escape_pango_xml=True)`."""
    if not text:
        return ""
    s = str(text)
    if len(s) > max_len * 2:
        s = s[: max_len * 2] + "..."
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    if len(rendered) > max_len:
        cut = rendered[:max_len]
        amp = cut.rfind("&")
        if amp != -1 and ";" not in cut[amp:]:
            cut = cut[:amp]
        rendered = cut + "..."
    return rendered


def ensure_pango_safe(text: str) -> str:
    """Guarantee zero unescaped Pango/HTML markup tags remain in a display string."""
    if not text or "<" not in text:
        return text
    if not _RAW_PANGO_TAG_RE.search(text):
        return text
    return _RAW_PANGO_TAG_RE.sub(
        lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"),
        text,
    )


def contains_false_reassurance(text: str) -> bool:
    """Return True if text contains any prohibited false-reassurance phrase."""
    low = (text or "").lower()
    return any(phrase in low for phrase in FORBIDDEN_REASSURANCE_PHRASES)


def is_security_config_detail(text: str) -> bool:
    """Return True if a nested DSL/subcommand summary modifies a host security config."""
    return bool(text and _SECURITY_CONFIG_PATH_RE.search(text))


def _format_backtick_list(items: list[str], *, limit: int = 6) -> str:
    cleaned = [safe_text(x, 64) for x in items if x]
    if not cleaned:
        return ""
    shown = [f"`{c}`" for c in cleaned[:limit]]
    extra = len(cleaned) - len(shown)
    if extra > 0:
        return ", ".join(shown) + f", and {extra} more"
    if len(shown) == 1:
        return shown[0]
    if len(shown) == 2:
        return f"{shown[0]} and {shown[1]}"
    return ", ".join(shown[:-1]) + f", and {shown[-1]}"


def _extract_host(raw: str) -> str:
    s = (raw or "").strip().strip("'\"`(),;")
    if not s:
        return ""
    if "://" in s:
        try:
            parsed = urlparse(s)
            return (parsed.hostname or "").lower()
        except Exception:
            return ""
    return ""


def _pick_target_label(effect: dict[str, Any], *, prefer_path: bool = False, prefer_command: bool = False) -> str:
    cmd = str(effect.get("command") or "").strip()
    if prefer_command and cmd and cmd not in _GENERIC_COMMAND_NAMES:
        return safe_text(cmd, 48)
    targets = [str(t).strip() for t in (effect.get("targets") or ()) if str(t).strip()]
    if prefer_path:
        for t in targets:
            if "://" not in t and (t.startswith(("/", "~", ".")) or "cron" in t.lower() or "service" in t.lower()):
                return safe_text(t, 64)
    for t in targets:
        host = _extract_host(t)
        if host and host not in _LOCALHOST_HOSTS:
            return safe_text(host, 64)
    for t in targets:
        if t not in ("-", "sh", "bash", "dash", "zsh") and not t.startswith(("depth=", "layers=")):
            return safe_text(t, 64)
    if cmd and cmd not in _GENERIC_COMMAND_NAMES:
        return safe_text(cmd, 48)
    return ""


def classify_threat_family(effect: dict[str, Any]) -> tuple[str, int, str]:
    """Map one Pillar C threat effect to `(family_key, priority, concise_clause)`.

    Higher priority integers sort earlier in multi-threat TL;DR synthesis.
    """
    et = str(effect.get("effect_type") or "")
    cmd = str(effect.get("command") or "").strip()
    summary = str(effect.get("summary") or "").strip()
    evidence = str(effect.get("evidence") or "").strip()
    blob = f"{et} {cmd} {summary} {evidence}".lower()
    tgt = _pick_target_label(
        effect,
        prefer_path=(et in ("PERSISTENCE_INSTALL", "CREDENTIAL_SECRET_ACCESS", "DESTRUCTIVE_LOCAL_OP")),
        prefer_command=(et == "GTFOBINS_PROXY_EXEC"),
    )
    tgt_paren = f" (`{tgt}`)" if tgt else ""

    if et == "REMOTE_CODE_EXEC_PIPE":
        via = f" from `{tgt}`" if tgt and "." in tgt else ""
        return ("remote_exec", 100, f"downloads and executes remote code{via}")

    if et == "REVERSE_OR_BIND_SHELL":
        to_part = f" to `{tgt}`" if tgt else ""
        return ("reverse_shell", 98, f"opens a reverse shell{to_part}")

    if et == "DESTRUCTIVE_LOCAL_OP":
        if any(h in blob for h in _ANTI_FORENSICS_HINTS):
            return ("anti_forensics", 84, f"erases logs or shell history{tgt_paren}")
        return ("destructive", 95, f"performs irreversible destructive deletion or disk wipe{tgt_paren}")

    if et == "NETWORK_EXFIL_UPLOAD":
        to_part = f" to `{tgt}`" if tgt and "." in tgt else ""
        return ("exfiltration", 92, f"exfiltrates local data{to_part}")

    if et == "CREDENTIAL_SECRET_ACCESS":
        return ("credential_access", 90, f"accesses sensitive credentials{tgt_paren}")

    if et == "PRIVILEGE_ESCALATION_AUTH":
        if any(h in blob for h in _CONTAINER_ESCAPE_HINTS):
            return ("container_escape", 91, f"attempts privileged container host escape{tgt_paren}")
        return ("privilege_escalation", 88, f"escalates privileges{tgt_paren}")

    if et == "PERSISTENCE_INSTALL":
        return ("persistence", 86, f"installs persistence{tgt_paren}")

    if et == "DEFENSE_EVASION_TAMPER":
        if any(h in blob for h in _ANTI_FORENSICS_HINTS):
            return ("anti_forensics", 82, f"wipes logs or shell history{tgt_paren}")
        return ("defense_evasion", 85, f"disables security or firewall protections{tgt_paren}")

    if et == "ENV_HOOK_OR_MEMORY_LOADER":
        if "memfd" in blob or "memory" in blob:
            return ("in_memory_exec", 87, "loads or executes code directly in memory")
        return ("in_memory_exec", 87, f"injects a dynamic-linker or environment execution hook{tgt_paren}")

    if et == "GTFOBINS_PROXY_EXEC":
        return ("supply_chain_hook", 83, f"abuses a tool or build hook{tgt_paren} to execute arbitrary commands")

    if et == "PACKAGE_OR_REPO_CHANGE":
        return ("supply_chain_hook", 81, f"alters package repositories or targets an untrusted registry{tgt_paren}")

    if et == "VISUAL_SPOOF_OR_PASTEJACK":
        return ("visual_spoof", 79, "uses visual spoofing or terminal deception")

    if et == "OBFUSCATION_OR_OPAQUE_EXEC":
        return ("obfuscation", 78, "hides commands inside obfuscated or unverifiable dynamic layers")

    return ("other_threat", 70, f"performs high-risk activity{tgt_paren}")


def _tldr_contradicts_threat(tldr: str) -> bool:
    """Return True if a T3/T4 TL;DR hides the threat behind benign scaffolding or false reassurance."""
    low = (tldr or "").strip().lower()
    if not low:
        return True
    if contains_false_reassurance(low):
        return True
    has_threat_kw = any(kw in low for kw in THREAT_TLDR_KEYWORDS)
    if not has_threat_kw:
        return True
    has_scaffold = any(pat in low for pat in BENIGN_SCAFFOLDING_TLDR_PATTERNS)
    if has_scaffold and not any(
        kw in low
        for kw in (
            "danger",
            "critical",
            "malicious",
            "remote",
            "exec",
            "exfil",
            "disable",
            "escape",
            "shell",
            "backdoor",
            "persist",
            "curl",
            "dropper",
        )
    ):
        return True
    return False


def _join_clauses(clauses: list[str]) -> str:
    if not clauses:
        return ""
    if len(clauses) == 1:
        return clauses[0]
    if len(clauses) == 2:
        return f"{clauses[0]} and {clauses[1]}"
    return ", ".join(clauses[:-1]) + f", and {clauses[-1]}"


def synthesize_verdict_consistent_tldr(
    *,
    tier_num: int,
    headline: str,
    base_tldr: str,
    effects: list[dict[str, Any]],
    tls_assessment: dict[str, Any] | None = None,
    extra_security_notes: list[str] | None = None,
) -> str:
    """Synthesize a verdict-consistent Zoom-0 TL;DR covering all distinct threat families.

    For benign/caution commands (`tier_num < 3`), preserves `base_tldr` untouched (escaped).
    For `tier_num >= 3`, synthesizes all distinct threat families + TLS bypasses and
    enforces zero benign-scaffolding contradiction and zero false reassurance.
    """
    if tier_num < 3:
        return ensure_pango_safe(str(base_tldr or headline or "No executable shell commands found."))

    families: dict[str, tuple[int, str]] = {}
    threat_summaries: list[str] = []

    for eff in effects:
        if not isinstance(eff, dict) or not eff.get("is_threat"):
            continue
        summ = str(eff.get("summary") or "").strip()
        if summ and summ not in threat_summaries:
            threat_summaries.append(summ)
        fkey, prio, clause = classify_threat_family(eff)
        if fkey not in families or prio > families[fkey][0]:
            families[fkey] = (prio, clause)

    tls = tls_assessment or {}
    if (
        tls.get("tls_disabled")
        or tls.get("rogue_ca")
        or tls.get("ca_store_install")
        or tls.get("ssh_host_key_disabled")
    ):
        if tls.get("rogue_ca") or tls.get("ca_store_install"):
            tls_clause = "trusts an untrusted/rogue TLS CA certificate"
        elif tls.get("ssh_host_key_disabled"):
            tls_clause = "disables SSH host-key verification (MITM risk)"
        else:
            tls_clause = "disables TLS certificate verification (MITM risk)"
        families.setdefault("tls_bypass", (89, tls_clause))

    for note in extra_security_notes or ():
        if is_security_config_detail(note):
            families.setdefault("defense_evasion", (85, "modifies sensitive host security configuration"))

    if len(families) >= 2:
        ranked = sorted(families.items(), key=lambda kv: (-kv[1][0], kv[0]))
        clauses = [clause for _, (_, clause) in ranked[:5]]
        prefix = "CRITICAL" if tier_num >= 4 else "DANGEROUS"
        candidate = f"{prefix} multi-threat command: {_join_clauses(clauses)}."
    elif len(families) == 1:
        only_key, (_, only_clause) = next(iter(families.items()))
        if only_key == "tls_bypass":
            tls_steps = [str(s) for s in (tls.get("plain_english_steps") or ()) if s]
            candidate = tls_steps[0] if tls_steps else f"DANGEROUS: {only_clause}."
        elif threat_summaries and not _tldr_contradicts_threat(threat_summaries[0]):
            candidate = threat_summaries[0]
        else:
            prefix = "CRITICAL" if tier_num >= 4 else "DANGEROUS"
            candidate = f"{prefix}: {only_clause}."
    else:
        candidate = str(base_tldr or headline or "")

    candidate = ensure_pango_safe(candidate)
    if _tldr_contradicts_threat(candidate):
        hl_safe = ensure_pango_safe(str(headline or ""))
        if not _tldr_contradicts_threat(hl_safe):
            candidate = hl_safe
        else:
            prefix = "CRITICAL" if tier_num >= 4 else "DANGEROUS"
            candidate = f"{prefix}: High-risk malicious command detected; review every step carefully before running."
    return candidate


def _collect_external_iocs(extracted_iocs: dict[str, Any] | None) -> list[str]:
    """Return deterministic sorted list of external domain/IP IOCs for top-12 disclosure checks."""
    if not isinstance(extracted_iocs, dict):
        return []
    found: set[str] = set()
    for d in extracted_iocs.get("domains") or ():
        ds = str(d).strip().lower()
        if ds and ds not in _LOCALHOST_HOSTS:
            found.add(ds)
    for ip in extracted_iocs.get("ips") or ():
        ips = str(ip).strip()
        if ips and ips not in _LOCALHOST_HOSTS:
            found.add(ips)
    for u in extracted_iocs.get("urls") or ():
        host = _extract_host(str(u))
        if host and host not in _LOCALHOST_HOSTS:
            found.add(host)
    return sorted(found)


def _dedup_threat_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse exact or near-duplicate RCE pipe pairs while retaining distinct threat findings."""
    out: list[dict[str, Any]] = []
    seen_text: set[str] = set()
    seen_rce_hosts: set[tuple[str, str]] = set()
    for ent in entries:
        txt = str(ent.get("text") or "").strip()
        if not txt or txt in seen_text:
            continue
        et = str(ent.get("effect_type") or "")
        if et == "REMOTE_CODE_EXEC_PIPE":
            low = txt.lower()
            # Avoid spending two top-12 slots on "| sh" and "curl | sh" for the exact same host.
            m = re.search(r"`([a-z0-9.-]+\.[a-z]{2,24})`", low)
            host_key = m.group(1) if m else ""
            if host_key and "immediately executes it" in low:
                rkey = (et, host_key)
                if rkey in seen_rce_hosts:
                    continue
                seen_rce_hosts.add(rkey)
        seen_text.add(txt)
        out.append(ent)
    return out


def _select_prioritized_threats(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order threats so every distinct capability family leads, keeping multi-step pipe pairs adjacent."""
    deduped = _dedup_threat_entries(entries)
    ranked_all = sorted(
        deduped,
        key=lambda e: (-int(e.get("severity_rank", 0)), int(e.get("orig_index", 0))),
    )
    # Keep paired multi-sentence steps from the exact same effect summary adjacent.
    by_summary: dict[str, list[dict[str, Any]]] = {}
    summary_order: list[str] = []
    for ent in ranked_all:
        skey = str(ent.get("summary") or ent.get("text") or "")
        if skey not in by_summary:
            by_summary[skey] = []
            summary_order.append(skey)
        by_summary[skey].append(ent)

    first_per_family: list[dict[str, Any]] = []
    remainder: list[dict[str, Any]] = []
    seen_fams: set[str] = set()
    for skey in summary_order:
        group = sorted(by_summary[skey], key=lambda e: int(e.get("orig_index", 0)))
        lead = group[0]
        if lead.get("is_tls"):
            fam = "tls_bypass"
        elif lead.get("is_security_detail"):
            fam = "defense_evasion_detail"
        else:
            fam, _, _ = classify_threat_family(lead)
        if fam not in seen_fams:
            seen_fams.add(fam)
            first_per_family.extend(group)
        else:
            remainder.extend(group)
    return first_per_family + remainder


def _collapse_benign_summary(benign_entries: list[dict[str, Any]]) -> str:
    """Summarize collapsed benign setup/inspection steps into one compact, safe sentence."""
    n = len(benign_entries)
    cmds: list[str] = []
    seen_cmds: set[str] = set()
    for ent in benign_entries:
        c = str(ent.get("command") or "").strip()
        if not c or c in _GENERIC_COMMAND_NAMES:
            continue
        head = c.split()[0].rsplit("/", 1)[-1]
        if head and head not in _GENERIC_COMMAND_NAMES and head not in seen_cmds:
            seen_cmds.add(head)
            cmds.append(head)
    if cmds:
        preview = ", ".join(f"`{safe_text(c, 32)}`" for c in cmds[:6])
        if len(cmds) > 6:
            preview += ", ..."
        return f"Plus {n} benign setup/inspection step{'s' if n != 1 else ''} ({preview})."
    return f"Plus {n} benign setup/inspection step{'s' if n != 1 else ''}."


def prioritize_and_fold_steps(
    step_entries: list[dict[str, Any]],
    *,
    tier_num: int,
    headline: str,
    tldr: str,
    extracted_iocs: dict[str, Any] | None = None,
    decoy_echo_count: int = 0,
    max_visible: int = DISCLOSURE_WINDOW,
) -> list[str]:
    """Produce numbered plain-English steps with risk-prioritized anti-flooding disclosure.

    - Benign / short (`<= max_visible`) scripts preserve chronological source order.
    - Flooded (`> max_visible`) threat scripts hoist ALL critical/high threat steps,
      TLS bypasses, security-config details, and any undisclosed external IOCs into the
      top `max_visible` window (preserving original `[Step N]` context) and collapse
      repetitive benign setup noise into a single concise summary line.
    """
    if not step_entries:
        return ["1. HearthAV couldn’t identify the effects of this command."]

    has_threat = tier_num >= 3 or any(
        bool(e.get("is_threat")) or bool(e.get("is_tls")) for e in step_entries
    )

    cleaned: list[dict[str, Any]] = []
    for ent in step_entries:
        txt = ensure_pango_safe(str(ent.get("text") or "").strip())
        if not txt:
            continue
        if has_threat and not ent.get("is_threat") and not ent.get("is_tls") and contains_false_reassurance(txt):
            continue
        item = dict(ent)
        item["text"] = txt
        cleaned.append(item)

    if not cleaned:
        return ["1. HearthAV couldn’t identify the effects of this command."]

    external_iocs = _collect_external_iocs(extracted_iocs) if has_threat else []

    # Fast path 1: Clean benign scripts (T0..T2 with no threats) preserve full chronological order.
    if not has_threat:
        return [f"{idx}. {e['text']}" for idx, e in enumerate(cleaned, 1)]

    # Fast path 2: Short threat scripts already fit inside the top-12 disclosure window.
    if len(cleaned) <= max_visible:
        bodies = [e["text"] for e in cleaned]
        vis_blob = "\n".join([headline, tldr, *bodies]).lower()
        missing = [ioc for ioc in external_iocs if ioc.lower() not in vis_blob]
        if missing and len(bodies) + 1 <= max_visible:
            bodies.append(f"External network indicators uncovered: {_format_backtick_list(missing, limit=8)}.")
            missing = []
        if decoy_echo_count > 0 and len(bodies) + 1 <= max_visible:
            bodies.append(
                f"Also prints {decoy_echo_count} terminal status message"
                f"{'s' if decoy_echo_count != 1 else ''} (untrusted decoy text ignored for risk scoring)."
            )
            decoy_echo_count = 0
        if not missing and len(bodies) <= max_visible:
            return [f"{idx}. {b}" for idx, b in enumerate(bodies, 1)]

    # Flooded threat path (> max_visible steps): hoist threats/TLS/security-config/IOCs & fold benign noise!
    threat_bucket: list[dict[str, Any]] = []
    caution_bucket: list[dict[str, Any]] = []
    benign_bucket: list[dict[str, Any]] = []

    for ent in cleaned:
        if (
            ent.get("is_threat")
            or ent.get("is_tls")
            or ent.get("is_security_detail")
            or int(ent.get("severity_rank", 0)) >= 3
        ):
            threat_bucket.append(ent)
        elif int(ent.get("severity_rank", 0)) == 2:
            caution_bucket.append(ent)
        else:
            benign_bucket.append(ent)

    ordered_threats = _select_prioritized_threats(threat_bucket)
    caution_bucket.sort(key=lambda e: int(e.get("orig_index", 0)))

    def _format_promoted(ent: dict[str, Any]) -> str:
        orig = int(ent.get("orig_index", 0))
        txt = str(ent["text"])
        if orig > 0 and not ent.get("is_tls") and not ent.get("is_security_detail"):
            return f"[Step {orig}] {txt}"
        return txt

    # Reserve slots in top-12 for missing IOCs (up to 1) and collapsed benign summary (up to 1).
    reserve_benign = 1 if (benign_bucket or decoy_echo_count > 0) else 0
    reserve_ioc = 1 if external_iocs else 0
    primary_budget = max(1, max_visible - reserve_benign - reserve_ioc)

    top_lines: list[str] = []
    overflow_lines: list[str] = []

    for ent in ordered_threats:
        formatted = _format_promoted(ent)
        if len(top_lines) < primary_budget:
            top_lines.append(formatted)
        else:
            overflow_lines.append(formatted)

    # Promote caution (T2/sudo) steps into remaining top-12 budget before folding.
    unpromoted_caution: list[dict[str, Any]] = []
    for ent in caution_bucket:
        if len(top_lines) < primary_budget:
            top_lines.append(_format_promoted(ent))
        else:
            unpromoted_caution.append(ent)

    # Disclose any external IOCs not yet surfaced in headline + tldr + promoted top steps.
    vis_blob = "\n".join([headline, tldr, *top_lines]).lower()
    missing_iocs = [ioc for ioc in external_iocs if ioc.lower() not in vis_blob]
    if missing_iocs:
        top_lines.append(
            f"External network indicators uncovered: {_format_backtick_list(missing_iocs, limit=8)}."
        )

    collapsed_all = benign_bucket + unpromoted_caution
    if collapsed_all:
        top_lines.append(_collapse_benign_summary(collapsed_all))

    if decoy_echo_count > 0:
        decoy_line = (
            f"Also prints {decoy_echo_count} terminal status message"
            f"{'s' if decoy_echo_count != 1 else ''} (untrusted decoy text ignored for risk scoring)."
        )
        if len(top_lines) < max_visible:
            top_lines.append(decoy_line)
        else:
            overflow_lines.append(decoy_line)

    final_bodies = top_lines + overflow_lines
    return [f"{idx}. {b}" for idx, b in enumerate(final_bodies, 1)]


def sanitize_visible_explanation(
    headline: str,
    tldr: str,
    plain_english_steps: list[str],
    recommendation: str,
    *,
    tier_num: int,
) -> tuple[str, str, list[str], str]:
    """Enforce Pango XML safety across all tiers and zero false reassurance on T3/T4."""
    hl = ensure_pango_safe(str(headline or ""))
    td = ensure_pango_safe(str(tldr or ""))
    rec = ensure_pango_safe(str(recommendation or ""))
    steps = [ensure_pango_safe(str(s)) for s in (plain_english_steps or []) if isinstance(s, str)]

    if tier_num >= 3:
        prefix = "CRITICAL" if tier_num >= 4 else "DANGEROUS"
        if contains_false_reassurance(hl):
            hl = f"{prefix}: High-risk malicious behavior detected in this command."
        if contains_false_reassurance(td):
            td = hl
        if contains_false_reassurance(rec):
            rec = (
                "Do NOT paste or run this command in your terminal. "
                "Clear your clipboard immediately and discard the untrusted source."
            )
        safe_steps: list[str] = []
        for s in steps:
            if contains_false_reassurance(s):
                continue
            safe_steps.append(s)
        if safe_steps and len(safe_steps) != len(steps):
            steps = [
                f"{idx}. {_STEP_NUM_PREFIX_RE.sub('', s).strip()}"
                for idx, s in enumerate(safe_steps, 1)
            ]
        elif safe_steps:
            steps = safe_steps

    return hl, td, steps, rec


def hoist_threat_steps_for_display(
    result: dict[str, Any],
    visible_steps: list[str],
    *,
    max_visible: int = DISCLOSURE_WINDOW,
) -> list[str]:
    """Defense-in-depth step hoist for `display_report()` on raw T3/T4 dicts > 12 steps."""
    if len(visible_steps) <= max_visible:
        return visible_steps
    tier = str(result.get("tier") or "")
    if tier not in ("T3", "T4"):
        return visible_steps
    effects = result.get("effects")
    if not isinstance(effects, list) or not any(isinstance(e, dict) and e.get("is_threat") for e in effects):
        return visible_steps

    threat_cores: set[str] = set()
    for eff in effects:
        if not isinstance(eff, dict) or not eff.get("is_threat"):
            continue
        for sent in eff.get("steps") or (eff.get("summary"),):
            if isinstance(sent, str) and sent.strip():
                core = _STEP_TAG_PREFIX_RE.sub("", _STEP_NUM_PREFIX_RE.sub("", sent.strip()))
                threat_cores.add(re.sub(r"`([^`]+)`", r"“\1”", core).lower())
                threat_cores.add(core.lower())

    hoisted: list[str] = []
    others: list[str] = []
    for st in visible_steps:
        core = _STEP_TAG_PREFIX_RE.sub("", st).strip()
        if st.startswith("[Step ") or core.lower() in threat_cores or any(
            kw in core.lower() for kw in ("disables tls", "disables ssh host-key", "external network indicators")
        ):
            hoisted.append(st)
        else:
            others.append(st)
    if not hoisted or all(st in visible_steps[:max_visible] for st in hoisted):
        return visible_steps
    return hoisted + others

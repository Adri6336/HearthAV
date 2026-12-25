# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Layer-2 Explanation Fidelity & Actionable Defense Engine (H13/H14).

Pure static, zero-execution, zero-network-I/O module providing:
- H13 (EFI): Risk-prioritized anti-flooding step disclosure (top-12 promotion of
  all T3/T4 threats, TLS bypasses, and missing external IOCs while collapsing
  repetitive benign setup scaffolding), multi-threat TL;DR synthesis with strict
  verdict consistency, zero false-reassurance enforcement, and Pango XML safety.
- H14 (ADSS): Structured Blast-Radius & Reversibility assessment, validated
  defanged Safe-Alternative synthesis (mathematically guaranteed zero unsafe
  flags/pipes), and unified MITRE ATT&CK Linux technique mapping.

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


# ============================================================================
# H14 (ADSS): Blast-Radius, Reversibility, MITRE ATT&CK & Safe Alternatives
# ============================================================================

FORBIDDEN_SAFE_ALT_PATTERNS: tuple[str, ...] = (
    " -k ",
    " -k\t",
    "--insecure",
    "--no-check-certificate",
    "-skipcertificatecheck",
    "verify=false",
    "sslverify=false",
    "node_tls_reject_unauthorized=0",
    "stricthostkeychecking=no",
    "| sh",
    "| bash",
    "| zsh",
    "| dash",
    "| sudo sh",
    "| sudo bash",
    "| iex",
    "| invoke-expression",
    "--privileged",
    "chmod 777",
    "chmod -r 777",
    "--trusted-host",
)

_MAX_ACTIONABLE_SCAN_CHARS = 32_768
_SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:/?=&%+-]{4,180}$")
_SAFE_POSIX_PATH_RE = re.compile(r"^[A-Za-z0-9_./~-]{1,120}$")
_SAFE_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9._@-]{1,120}$")

_RE_DISK_WIPE = re.compile(
    r"(?:\bdd\b[^\n]{0,200}\bof=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|md\d|dm-\d|mapper/)"
    r"|\b(?:mkfs(?:\.\w+)?|wipefs|blkdiscard)\b)",
    re.IGNORECASE,
)
_RE_RM_RF = re.compile(r"\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*[rR]|--recursive\b[^\n]{0,40}--force)\b")
_RE_CHMOD_WORLD = re.compile(r"\bchmod\b[^\n]{0,80}(?:\b0?777\b|\b0?666\b|\b[ao]\+w\b)")
_RE_CHMOD_SUID = re.compile(r"\bchmod\b[^\n]{0,80}(?:\b[ug]*\+s\b|\b[246][0-7]{3}\b)")
_RE_CONTAINER_ESCAPE = re.compile(
    r"(?:--privileged\b|/:/host\b|docker\.sock\b|hostpid|hostnetwork|hostpath|"
    r"\"privileged\"\s*:\s*true|privileged\s*:\s*true|cluster-admin\b|sys_admin\b|apparmor=unconfined)",
    re.IGNORECASE,
)
_RE_KERNEL_HOST_OP = re.compile(
    r"(?:/etc/ld\.so\.preload\b|\b(?:insmod|modprobe|rmmod)\b|\bsysctl\s+-w\b|\bsetenforce\s+0\b)",
    re.IGNORECASE,
)
_RE_PRIV_GROUP_MOD = re.compile(
    r"\b(?:usermod|gpasswd|adduser)\b[^\n]{0,100}\b(?:sudo|wheel|docker|root|adm|shadow|disk|lxd)\b",
    re.IGNORECASE,
)
_RE_FIREWALL_MOD = re.compile(
    r"(?:\bufw\s+(?:disable|reset)\b|\biptables\s+(?:-[FXZ]|-P\s+\w+\s+ACCEPT)\b|\bnft\s+flush\b|\bfirewall-cmd\b[^\n]{0,60}--remove)",
    re.IGNORECASE,
)
_RE_SEC_SVC_DISABLE = re.compile(
    r"\bsystemctl\s+(?:disable|stop|mask)\b[^\n]{0,120}\b(auditd|hearthd|hearth\w*|ufw|apparmor|firewalld|clamav\w*|rsyslog|wazuh\w*|falco)\b",
    re.IGNORECASE,
)
_RE_CRED_SEARCH = re.compile(
    r"\bfind\b[^\n]{0,160}(?:\*\.key|\*\.pem|id_rsa|id_ed25519|credentials|/etc/shadow|key4\.db)",
    re.IGNORECASE,
)
_RE_CRED_PATH = re.compile(
    r"(?:\.ssh/id_|\.aws/(?:credentials|config)|\.kube/config|/etc/shadow|key4\.db|logins\.json|\.netrc|\.npmrc|\.pypirc)",
    re.IGNORECASE,
)
_RE_SYSTEM_BOOT_PERSIST = re.compile(
    r"(?:/etc/ld\.so\.preload|/etc/systemd/system|/etc/cron|/etc/init\.d/|/etc/rc\.local|"
    r"/etc/sudoers|/etc/ssh/sshd_config|/etc/profile\.d|/root/\.ssh/authorized_keys|"
    r"\bsystemctl\s+enable\b)",
    re.IGNORECASE,
)
_RE_USER_PERSIST = re.compile(
    r"(?:authorized_keys|\bcrontab\b|\.bashrc|\.profile|\.zshrc|\.config/autostart)",
    re.IGNORECASE,
)
_RE_LOG_HISTORY_WIPE = re.compile(
    r"(?:/var/log\b|auth\.log|syslog|bash_history|\bhistory\s+-[cd]\b|\bunset\s+HISTFILE\b|\bshred\b)",
    re.IGNORECASE,
)
_RE_PIP_HAZARD = re.compile(
    r"\b(?:pip3?|uvx?)\b[^\n]{0,200}(?:--extra-index-url|--default-index|--find-links|"
    r"--trusted-host|--allow-insecure-host|--no-build-isolation|git\+(?:https?|ssh)://|"
    r"--index-url(?:=|\s+)https?://(?!pypi\.org\b|files\.pythonhosted\.org\b))",
    re.IGNORECASE,
)
_RE_NPM_CUSTOM_REG = re.compile(r"\b(?:npm|yarn|pnpm)\b[^\n]{0,160}--registry(?:=|\s+)", re.IGNORECASE)
_RE_HELM_POST_RENDERER = re.compile(r"\bhelm\b[^\n]{0,160}--post-renderer\b", re.IGNORECASE)
_RE_GIT_SSL_FALSE = re.compile(r"\bgit\b[^\n]{0,160}http\.sslverify\s*=\s*false\b", re.IGNORECASE)
_RE_GIT_HOOK_EXEC = re.compile(
    r"\bgit\b[^\n]{0,160}(?:core\.fsmonitor|core\.sshcommand|core\.hookspath)\s*=",
    re.IGNORECASE,
)
_RE_NODE_TLS_ZERO = re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b")
_RE_SSH_PROXY_CMD = re.compile(r"\bssh\b[^\n]{0,160}(?:ProxyCommand|LocalCommand)\s*=", re.IGNORECASE)
_RE_PWSH_REMOTE = re.compile(
    r"(?:\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n]{0,220}(?:\||iex|invoke-expression|-skipcertificatecheck))",
    re.IGNORECASE,
)
_RE_PY_REMOTE_EXEC = re.compile(
    r"\bpython3?\b[^\n]{0,260}(?:urlopen|requests\.get)[^\n]{0,160}\b(?:exec|eval)\b",
    re.IGNORECASE,
)


def _extract_actionable_context(
    *,
    tier_num: int,
    effects: list[dict[str, Any]],
    effect_types: list[str],
    system_changes: dict[str, Any],
    extracted_iocs: dict[str, Any],
    tls_assessment: dict[str, Any] | None = None,
    command_text: str = "",
    recovered_commands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a bounded O(n) normalized context for Blast-Radius, MITRE & Safe Alternatives."""
    text = str(command_text or "")[:_MAX_ACTIONABLE_SCAN_CHARS]
    text_low = text.lower()
    threat_types: set[str] = {
        str(e.get("effect_type") or "")
        for e in effects
        if isinstance(e, dict) and e.get("is_threat")
    }
    all_types: set[str] = {str(et) for et in effect_types if et}
    cmds_set: set[str] = set()
    canonical_cmds: list[str] = []
    for rc in (recovered_commands or ())[:64]:
        if not isinstance(rc, dict):
            continue
        rb = str(rc.get("resolved_binary") or "").strip().rsplit("/", 1)[-1].lower()
        if rb:
            cmds_set.add(rb)
        cc = str(rc.get("canonical_command") or "").strip()
        if cc:
            canonical_cmds.append(cc)
    for eff in effects:
        if isinstance(eff, dict):
            c = str(eff.get("command") or "").strip().split()[0].rsplit("/", 1)[-1].lower() if eff.get("command") else ""
            if c and c not in _GENERIC_COMMAND_NAMES:
                cmds_set.add(c)

    tls = tls_assessment if isinstance(tls_assessment, dict) else {}
    urls = [str(u) for u in (extracted_iocs.get("urls") or ()) if u]
    domains = [str(d) for d in (extracted_iocs.get("domains") or ()) if d]
    ips = [str(ip) for ip in (extracted_iocs.get("ips") or ()) if ip]
    sensitive_paths = [str(p) for p in (extracted_iocs.get("sensitive_paths") or ()) if p]
    files_written = [str(f) for f in (system_changes.get("files_written_or_deleted") or ()) if f]
    persistence_locs = [str(p) for p in (system_changes.get("persistence_locations") or ()) if p]
    network_targets = [str(n) for n in (system_changes.get("network_targets") or ()) if n]
    uses_admin = bool(system_changes.get("uses_admin_privileges"))

    has_disk_wipe = (
        ("dd" in text_low or "mkfs" in text_low or "wipefs" in text_low or "blkdiscard" in text_low)
        and bool(_RE_DISK_WIPE.search(text))
    )
    has_rm_rf = ("rm " in text or "rm\t" in text) and bool(_RE_RM_RF.search(text))
    has_chmod_kw = "chmod" in text
    has_world_writable = has_chmod_kw and bool(_RE_CHMOD_WORLD.search(text))
    has_suid = (has_chmod_kw and bool(_RE_CHMOD_SUID.search(text))) or any(
        "suid" in str(e.get("summary") or "").lower() for e in effects if isinstance(e, dict)
    )
    has_container_escape = (
        any(k in text_low for k in ("privileged", "/:/host", "docker.sock", "hostpid", "hostnetwork", "hostpath", "cluster-admin", "sys_admin", "apparmor=unconfined"))
        and bool(_RE_CONTAINER_ESCAPE.search(text))
    )
    has_kernel_host = (
        has_disk_wipe
        or has_container_escape
        or (
            any(k in text_low for k in ("ld.so.preload", "insmod", "modprobe", "rmmod", "sysctl", "setenforce"))
            and bool(_RE_KERNEL_HOST_OP.search(text))
        )
    )
    has_priv_group = (
        ("usermod" in text_low or "gpasswd" in text_low or "adduser" in text_low)
        and bool(_RE_PRIV_GROUP_MOD.search(text))
    )
    has_firewall = (
        ("ufw" in text_low or "iptables" in text_low or "nft" in text_low or "firewall-cmd" in text_low)
        and bool(_RE_FIREWALL_MOD.search(text))
    )
    sec_svc_m = _RE_SEC_SVC_DISABLE.search(text) if "systemctl" in text_low else None
    has_sec_svc = bool(sec_svc_m)
    sec_svc_name = sec_svc_m.group(1) if sec_svc_m else ""
    has_cred_search = (
        "find" in text_low
        and any(k in text_low for k in ("*.key", "*.pem", "id_rsa", "id_ed25519", "credentials", "/etc/shadow", "key4.db"))
        and bool(_RE_CRED_SEARCH.search(text))
    )
    has_log_wipe = (
        any(k in text_low for k in ("/var/log", "auth.log", "syslog", "history", "histfile", "shred"))
        and bool(_RE_LOG_HISTORY_WIPE.search(text))
    )
    has_ssh_hostkey_bypass = bool(tls.get("ssh_host_key_disabled"))
    has_tls_bypass = bool(
        tls.get("tls_disabled")
        or tls.get("rogue_ca")
        or tls.get("ca_store_install")
        or tls.get("weak_tls_protocol")
        or has_ssh_hostkey_bypass
    )
    has_pip_hazard = ("pip" in text_low or "uv" in text_low) and bool(_RE_PIP_HAZARD.search(text))
    has_npm_reg = ("--registry" in text_low) and bool(_RE_NPM_CUSTOM_REG.search(text))
    has_helm_pr = ("--post-renderer" in text_low) and bool(_RE_HELM_POST_RENDERER.search(text))
    has_git_ssl_false = ("sslverify" in text_low) and bool(_RE_GIT_SSL_FALSE.search(text))
    has_git_hook = ("core." in text_low and "git" in text_low) and bool(_RE_GIT_HOOK_EXEC.search(text))
    has_node_tls_zero = "NODE_TLS_REJECT_UNAUTHORIZED" in text and bool(_RE_NODE_TLS_ZERO.search(text))
    has_ssh_proxy = ("proxycommand" in text_low or "localcommand" in text_low) and bool(_RE_SSH_PROXY_CMD.search(text))
    has_pwsh_remote = (
        any(k in text_low for k in ("irm", "iwr", "invoke-webrequest", "invoke-restmethod"))
        and bool(_RE_PWSH_REMOTE.search(text))
    )
    has_py_remote = ("python" in text_low) and bool(_RE_PY_REMOTE_EXEC.search(text))
    has_supply_chain = has_pip_hazard or has_npm_reg or has_helm_pr or has_git_hook

    return {
        "tier_num": int(tier_num),
        "effects": effects,
        "threat_types": threat_types,
        "all_types": all_types,
        "cmds": cmds_set,
        "canonical_cmds": canonical_cmds,
        "text": text,
        "text_low": text_low,
        "tls": tls,
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "sensitive_paths": sensitive_paths,
        "files_written": files_written,
        "persistence_locs": persistence_locs,
        "network_targets": network_targets,
        "uses_admin": uses_admin,
        "has_disk_wipe": has_disk_wipe,
        "has_rm_rf": has_rm_rf,
        "has_world_writable": has_world_writable,
        "has_suid": has_suid,
        "has_container_escape": has_container_escape,
        "has_kernel_host": has_kernel_host,
        "has_priv_group": has_priv_group,
        "has_firewall": has_firewall,
        "has_sec_svc": has_sec_svc,
        "sec_svc_name": sec_svc_name,
        "has_cred_search": has_cred_search,
        "has_log_wipe": has_log_wipe,
        "has_ssh_hostkey_bypass": has_ssh_hostkey_bypass,
        "has_tls_bypass": has_tls_bypass,
        "has_pip_hazard": has_pip_hazard,
        "has_npm_reg": has_npm_reg,
        "has_helm_pr": has_helm_pr,
        "has_git_ssl_false": has_git_ssl_false,
        "has_git_hook": has_git_hook,
        "has_node_tls_zero": has_node_tls_zero,
        "has_ssh_proxy": has_ssh_proxy,
        "has_pwsh_remote": has_pwsh_remote,
        "has_py_remote": has_py_remote,
        "has_supply_chain": has_supply_chain,
    }


def compute_blast_radius(ctx: dict[str, Any]) -> dict[str, Any]:
    """Compute structured offline Blast-Radius & Reversibility contract."""
    tier_num = ctx["tier_num"]
    threat_types = ctx["threat_types"]
    all_types = ctx["all_types"]
    cmds = ctx["cmds"]
    text_low = ctx["text_low"]

    network_egress = bool(
        ctx["urls"]
        or ctx["domains"]
        or ctx["ips"]
        or ctx["network_targets"]
        or (threat_types & {"REMOTE_CODE_EXEC_PIPE", "REVERSE_OR_BIND_SHELL", "NETWORK_EXFIL_UPLOAD"})
        or "NETWORK_DOWNLOAD" in all_types
        or ctx["has_tls_bypass"]
        or ctx["has_pip_hazard"]
        or ctx["has_npm_reg"]
        or ctx["has_pwsh_remote"]
        or ctx["has_py_remote"]
        or bool(cmds & {"curl", "wget", "ssh", "scp", "nc", "ncat", "netcat", "socat", "dig", "nslookup", "irm", "iwr"})
        or ("fetch(" in text_low or "urlopen" in text_low or "/inet/tcp" in text_low or "/dev/tcp" in text_low)
    )

    is_clean_t0 = (
        tier_num == 0
        and not threat_types
        and not ctx["has_tls_bypass"]
        and not ctx["has_container_escape"]
        and not ctx["has_supply_chain"]
        and not ctx["has_disk_wipe"]
        and not ctx["has_rm_rf"]
        and not ctx["has_suid"]
        and not ctx["has_priv_group"]
        and not ctx["has_firewall"]
        and not ctx["has_sec_svc"]
        and not ctx["has_cred_search"]
        and not network_egress
    )
    if is_clean_t0:
        return {
            "reversibility": "reversible",
            "privilege_scope": "user",
            "persistence_scope": "none",
            "data_exposure": "none",
            "network_egress": False,
            "affected_domains": [],
            "summary": "Read-only local inspection (reversible, user scope, no persistence or network egress).",
        }

    # 1. Reversibility
    if (
        ctx["has_disk_wipe"]
        or ctx["has_rm_rf"]
        or "DESTRUCTIVE_LOCAL_OP" in threat_types
        or ("shred" in cmds and ctx["has_log_wipe"])
    ):
        reversibility = "irreversible"
    elif (
        tier_num >= 2
        or bool(threat_types)
        or ctx["has_tls_bypass"]
        or ctx["has_container_escape"]
        or ctx["has_supply_chain"]
    ):
        reversibility = "partially_reversible"
    else:
        reversibility = "reversible"

    # 2. Privilege scope
    if ctx["has_kernel_host"]:
        privilege_scope = "kernel_or_host"
    elif (
        ctx["uses_admin"]
        or "PRIVILEGE_ESCALATION_AUTH" in threat_types
        or ctx["has_suid"]
        or ctx["has_priv_group"]
        or ctx["has_firewall"]
        or ctx["has_sec_svc"]
        or (ctx["has_world_writable"] and any(p in text_low for p in ("/var/", "/etc/", "/usr/", "/opt/", "/srv/")))
    ):
        privilege_scope = "root"
    else:
        privilege_scope = "user"

    # 3. Persistence scope
    if (
        _RE_SYSTEM_BOOT_PERSIST.search(ctx["text"])
        or ctx["has_suid"]
        or ctx["has_priv_group"]
    ):
        persistence_scope = "system_boot"
    elif (
        "PERSISTENCE_INSTALL" in threat_types
        or bool(ctx["persistence_locs"])
        or _RE_USER_PERSIST.search(ctx["text"])
    ):
        persistence_scope = "user_session"
    else:
        persistence_scope = "none"

    # 4. Data exposure
    if (
        "CREDENTIAL_SECRET_ACCESS" in threat_types
        or ctx["has_cred_search"]
        or any(_RE_CRED_PATH.search(sp) for sp in ctx["sensitive_paths"])
    ):
        data_exposure = "credentials_or_secrets"
    elif (
        "NETWORK_EXFIL_UPLOAD" in threat_types
        or (ctx["has_container_escape"] and ("/:/host" in text_low or "hostpath" in text_low))
    ):
        data_exposure = "local_files"
    else:
        data_exposure = "none"

    # 5. Affected domains (sorted deterministic list)
    domains_set: set[str] = set()
    if data_exposure == "credentials_or_secrets" or "authorized_keys" in text_low:
        domains_set.add("credentials")
    if ctx["has_firewall"]:
        domains_set.add("firewall")
    if ctx["has_tls_bypass"] or ctx["has_sec_svc"] or ctx["has_log_wipe"] or "DEFENSE_EVASION_TAMPER" in threat_types:
        domains_set.add("security_controls")
    if network_egress:
        domains_set.add("network")
    if persistence_scope != "none":
        domains_set.add("persistence")
    if (
        ctx["has_disk_wipe"]
        or ctx["has_rm_rf"]
        or ctx["has_world_writable"]
        or ctx["has_suid"]
        or "DESTRUCTIVE_LOCAL_OP" in threat_types
        or bool(ctx["files_written"])
        or (ctx["has_container_escape"] and ("/:/host" in text_low or "hostpath" in text_low))
    ):
        domains_set.add("filesystem")
    if ctx["has_container_escape"] or bool(cmds & {"docker", "podman", "kubectl", "helm", "nerdctl", "ctr"}):
        domains_set.add("containers")
    if ctx["has_supply_chain"] or "PACKAGE_OR_REPO_CHANGE" in all_types or bool(
        cmds & {"pip", "pip3", "npm", "npx", "yarn", "pnpm", "apt", "apt-get", "dnf", "yum", "pacman", "helm", "cargo", "gem"}
    ):
        domains_set.add("packages")
    if privilege_scope != "user" or "PRIVILEGE_ESCALATION_AUTH" in threat_types:
        domains_set.add("privileges")
    if (
        bool(threat_types & {"REMOTE_CODE_EXEC_PIPE", "REVERSE_OR_BIND_SHELL", "GTFOBINS_PROXY_EXEC", "ENV_HOOK_OR_MEMORY_LOADER", "OBFUSCATION_OR_OPAQUE_EXEC"})
        or ctx["has_helm_pr"]
        or ctx["has_pwsh_remote"]
        or ctx["has_py_remote"]
    ):
        domains_set.add("execution")

    affected_domains = sorted(domains_set)
    parts = [
        reversibility.replace("_", " ").capitalize(),
        f"{privilege_scope.replace('_', '/')} scope",
    ]
    if persistence_scope != "none":
        parts.append(f"persistence: {persistence_scope.replace('_', ' ')}")
    if data_exposure != "none":
        parts.append(f"data exposure: {data_exposure.replace('_', ' ')}")
    if network_egress:
        parts.append("outbound network")
    if affected_domains:
        parts.append("domains: " + ", ".join(affected_domains))

    return {
        "reversibility": reversibility,
        "privilege_scope": privilege_scope,
        "persistence_scope": persistence_scope,
        "data_exposure": data_exposure,
        "network_egress": network_egress,
        "affected_domains": affected_domains,
        "summary": ensure_pango_safe(" · ".join(parts) + "."),
    }


def is_safe_alternative_valid(alt: dict[str, Any]) -> bool:
    """Strictly verify a synthesized alternative contains zero forbidden flags, pipes, or markup."""
    if not isinstance(alt, dict):
        return False
    title = str(alt.get("title") or "").strip()
    cmd = str(alt.get("command") or "").strip()
    rat = str(alt.get("rationale") or "").strip()
    if not (title and cmd and rat):
        return False
    blob = f" {title} {cmd} {rat} ".lower()
    if any(pat in blob for pat in FORBIDDEN_SAFE_ALT_PATTERNS):
        return False
    if contains_false_reassurance(blob):
        return False
    if _RAW_PANGO_TAG_RE.search(blob):
        return False
    return True


def _safe_alt_url(urls: list[str], default: str = "https://example.invalid/script.sh") -> str:
    for raw in urls:
        u = str(raw).strip().strip("'\"`")
        if _SAFE_URL_RE.match(u):
            low = f" {u} ".lower()
            if not any(pat in low for pat in FORBIDDEN_SAFE_ALT_PATTERNS):
                return u
    return default


def _safe_alt_path(candidates: list[str], default: str) -> str:
    for raw in candidates:
        p = str(raw).strip().strip("'\"`")
        if p and "*" not in p and _SAFE_POSIX_PATH_RE.match(p):
            return p
    return default


def _extract_ssh_target(text: str) -> str:
    m = re.search(r"\b([A-Za-z0-9._-]+@[A-Za-z0-9.-]+)\b", text)
    if m and _SAFE_SSH_TARGET_RE.match(m.group(1)):
        return m.group(1)
    return "user@host"


def _extract_path_after_cmd(text: str, cmd_name: str, default: str) -> str:
    m = re.search(rf"\b{re.escape(cmd_name)}\b[^\n]{{0,120}}\s((?:/|\./|~/)[^\s'\"`*|;&()]+)", text)
    if m:
        cand = m.group(1).rstrip("/*")
        if cand and _SAFE_POSIX_PATH_RE.match(cand):
            return cand
    return default


def _collect_remote_tls_alternatives(ctx: dict[str, Any], add_fn: Any) -> None:
    """Synthesize safe alternatives for remote script execution and TLS/SSH bypasses."""
    threat_types = ctx["threat_types"]
    cmds = ctx["cmds"]
    text = ctx["text"]
    text_low = ctx["text_low"]
    url = _safe_alt_url(ctx["urls"])

    if ctx["has_pwsh_remote"] or (bool(cmds & {"pwsh", "powershell", "irm", "iwr"}) and "REMOTE_CODE_EXEC_PIPE" in threat_types):
        add_fn(
            "Save PowerShell script with TLS verification intact and inspect its hash",
            f"pwsh -NoProfile -Command \"Invoke-WebRequest -Uri '{url}' -OutFile ./script.ps1; Get-FileHash ./script.ps1 -Algorithm SHA256\"",
            "Downloading to disk with certificate validation enabled lets you verify the SHA-256 digest and read every line before running.",
        )

    if ctx["has_py_remote"] or ("python3" in cmds and "REMOTE_CODE_EXEC_PIPE" in threat_types):
        add_fn(
            "Download Python script over verified TLS and inspect before running",
            f"curl --proto '=https' --tlsv1.2 -fsSL -o ./script.py '{url}' && sha256sum ./script.py && less ./script.py",
            "Fetching to a local file with TLS verification and reviewing the source prevents blind execution of remote code.",
        )

    if (
        ("REMOTE_CODE_EXEC_PIPE" in threat_types or ctx["tls"].get("tls_disabled"))
        and (bool(cmds & {"curl", "wget"}) or "curl" in text_low or "wget" in text_low)
        and not ctx["has_pwsh_remote"]
    ):
        if "wget" in cmds or ("wget" in text_low and "curl" not in cmds):
            add_fn(
                "Download with strict HTTPS verification, verify checksum, and review first",
                f"wget --https-only -O ./install.sh '{url}' && sha256sum ./install.sh && less ./install.sh",
                "Keeping TLS certificate checks enabled and inspecting the saved file prevents MITM tampering and unreviewed execution.",
            )
        else:
            add_fn(
                "Download over verified TLS 1.2+, verify checksum, and review before running",
                f"curl --proto '=https' --tlsv1.2 -fsSL -o ./install.sh '{url}' && sha256sum ./install.sh && less ./install.sh",
                "Enforcing TLS 1.2+ certificate validation and inspecting the saved script eliminates MITM and unpinned remote execution.",
            )

    if ctx["has_git_ssl_false"]:
        repo_url = _safe_alt_url(ctx["urls"], "https://example.invalid/repo.git")
        add_fn(
            "Pin a trusted CA bundle instead of disabling Git TLS verification",
            f"git -c http.sslCAInfo=/etc/ssl/certs/ca-certificates.crt clone '{repo_url}'",
            "Providing an explicit trusted CA bundle authenticates the server certificate without exposing Git traffic to MITM attacks.",
        )

    if ctx["has_node_tls_zero"]:
        add_fn(
            "Supply an explicit trusted CA certificate via NODE_EXTRA_CA_CERTS",
            "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt node ./app.js",
            "Adding a specific CA bundle preserves strict TLS certificate verification across all Node.js connections.",
        )

    if ctx["has_ssh_hostkey_bypass"] or ctx["has_ssh_proxy"]:
        ssh_tgt = _extract_ssh_target(text)
        add_fn(
            "Connect over SSH with strict host-key verification enabled",
            f"ssh -o StrictHostKeyChecking=yes {ssh_tgt}",
            "Keeping host-key verification enabled and pre-checking fingerprints protects SSH credentials from MITM interception.",
        )


def _collect_fs_priv_alternatives(ctx: dict[str, Any], add_fn: Any) -> None:
    """Synthesize safe alternatives for destructive filesystem, permission, firewall, and privilege operations."""
    threat_types = ctx["threat_types"]
    cmds = ctx["cmds"]
    text = ctx["text"]
    text_low = ctx["text_low"]

    if ctx["has_disk_wipe"]:
        add_fn(
            "Inspect block devices before any raw disk write",
            "lsblk -o NAME,SIZE,MODEL,MOUNTPOINT,FSTYPE",
            "Confirming exact device paths and mountpoints prevents accidental irreversible destruction of system drives.",
        )

    if ctx["has_rm_rf"] or ("DESTRUCTIVE_LOCAL_OP" in threat_types and "rm" in cmds):
        if "/var/log" in text_low:
            add_fn(
                "Rotate and vacuum system logs safely via systemd/logrotate",
                "sudo journalctl --vacuum-time=14d && sudo logrotate -f /etc/logrotate.conf",
                "Using journalctl and logrotate frees log space cleanly without breaking active file descriptors or erasing audit trails.",
            )
        else:
            target = _extract_path_after_cmd(text, "rm", "./target_dir")
            add_fn(
                "Preview matching paths and use interactive confirmation",
                f"ls -la -- {target} && rm -I -r -- {target}",
                "Listing target files first and prompting before bulk removal prevents irreversible data loss.",
            )

    if ctx["has_world_writable"]:
        target = _extract_path_after_cmd(text, "chmod", "/var/www/html")
        add_fn(
            "Apply least-privilege directory (755) and file (644) permissions",
            f"sudo find {target} -type d -exec chmod 755 {{}} + && sudo find {target} -type f -exec chmod 644 {{}} +",
            "Separating directory traversal bits from non-executable file permissions avoids granting world-writable access to every local user.",
        )

    if ctx["has_suid"]:
        add_fn(
            "Grant narrow scoped sudoers permission instead of SUID root bits",
            "sudo visudo -f /etc/sudoers.d/scoped-task",
            "Scoped sudoers rules audit every elevated invocation and avoid leaving a persistent root-escalation binary on disk.",
        )

    if ctx["has_firewall"]:
        if "ufw" in cmds or "ufw" in text_low:
            add_fn(
                "Inspect UFW rules and add a scoped allow rule instead of disabling the firewall",
                "sudo ufw status numbered && sudo ufw allow proto tcp from 127.0.0.1 to any port 8080",
                "Targeted allow rules keep default-deny host protection active while permitting required traffic.",
            )
        else:
            add_fn(
                "Audit existing iptables rules rather than flushing the firewall",
                "sudo iptables -L -n -v --line-numbers",
                "Inspecting rule numbers lets you adjust one specific rule without exposing all network ports.",
            )

    if ctx["has_sec_svc"]:
        svc = ctx["sec_svc_name"] if re.fullmatch(r"[A-Za-z0-9._@-]{2,40}", ctx["sec_svc_name"] or "") else "auditd"
        add_fn(
            f"Inspect {svc} service status and logs without disabling protection",
            f"systemctl status {svc} && sudo journalctl -u {svc} -n 50 --no-pager",
            "Reviewing telemetry logs diagnoses issues safely while keeping host security monitoring active.",
        )

    if ctx["has_priv_group"]:
        add_fn(
            "Use scoped sudoers rules instead of broad root-equivalent group membership",
            "sudo visudo -f /etc/sudoers.d/least-privilege",
            "Granting only specific audited commands limits privilege blast radius compared to unrestricted sudo or docker groups.",
        )


def _collect_container_pkg_persist_alternatives(ctx: dict[str, Any], add_fn: Any) -> None:
    """Synthesize safe alternatives for container escapes, supply-chain hooks, persistence, and exfil."""
    threat_types = ctx["threat_types"]
    cmds = ctx["cmds"]
    text_low = ctx["text_low"]

    if ctx["has_pip_hazard"]:
        add_fn(
            "Install pinned packages in an isolated virtualenv with hash verification",
            "python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.txt",
            "Hash-pinned installs over verified TLS from an official index prevent dependency confusion and MITM package tampering.",
        )

    if ctx["has_npm_reg"]:
        add_fn(
            "Install from official npm registry with lifecycle scripts disabled",
            "npm ci --registry=https://registry.npmjs.org/ --ignore-scripts && npm audit",
            "Pinning the official registry and disabling automatic install scripts prevents supply-chain hijack and arbitrary postinstall execution.",
        )

    if ctx["has_container_escape"] and (bool(cmds & {"docker", "podman", "nerdctl"}) or "docker" in text_low):
        add_fn(
            "Run an unprivileged, read-only container with all capabilities dropped",
            "docker run --rm -it --read-only --cap-drop=ALL --security-opt=no-new-privileges:true alpine sh",
            "Dropping Linux capabilities and avoiding host filesystem mounts preserves container isolation.",
        )

    if ctx["has_container_escape"] and ("kubectl" in cmds or "kubectl" in text_low):
        add_fn(
            "Use an unprivileged ephemeral debug container with restricted profile",
            "kubectl debug -it <pod-name> --image=busybox --profile=restricted",
            "Ephemeral restricted debugging inspects pods without granting host PID namespaces, root filesystem mounts, or cluster-admin roles.",
        )

    if ctx["has_helm_pr"]:
        add_fn(
            "Render Helm manifests in read-only dry-run mode without external hooks",
            "helm template <release> ./chart --dry-run",
            "Omitting external post-renderer scripts prevents arbitrary local command execution during chart rendering.",
        )

    if ctx["has_git_hook"]:
        add_fn(
            "Run Git with external fsmonitor and custom hooks disabled",
            "git -c core.fsmonitor=false -c core.hooksPath=/dev/null status",
            "Disabling custom Git hook overrides prevents untrusted repository configuration from running shell commands.",
        )

    if "authorized_keys" in text_low:
        add_fn(
            "Verify the public key fingerprint before authorizing SSH access",
            "ssh-keygen -lf ./candidate.pub && ssh-copy-id -i ./candidate.pub user@host",
            "Inspecting the key fingerprint and using ssh-copy-id prevents unverified backdoor keys and permission mistakes.",
        )

    if "crontab" in cmds or "crontab" in text_low:
        add_fn(
            "Audit existing scheduled cron jobs before modifying crontab",
            "crontab -l && ls -la /etc/cron.d/",
            "Listing active cron entries and auditing script digests prevents unauthorized recurring background execution.",
        )

    if "/etc/ld.so.preload" in text_low or "ld_preload" in text_low:
        add_fn(
            "Audit dynamic linker preload configuration instead of injecting shared libraries",
            "ls -la /etc/ld.so.preload && ldd -- /usr/bin/env",
            "Avoiding global dynamic-linker preloading prevents system-wide code hijacking across every process.",
        )

    if (
        "NETWORK_EXFIL_UPLOAD" in threat_types
        and ("CREDENTIAL_SECRET_ACCESS" in threat_types or ctx["has_cred_search"] or bool(ctx["sensitive_paths"]))
    ):
        add_fn(
            "Audit credential permissions locally and never upload private keys over HTTP",
            "ls -la ~/.ssh ~/.aws && chmod 600 ~/.ssh/id_* 2>/dev/null || true",
            "Keeping private keys and cloud credentials local with strict owner-only permissions prevents credential compromise.",
        )


def synthesize_safe_alternatives(ctx: dict[str, Any]) -> list[dict[str, str]]:
    """Synthesize deterministic, strictly validated defanged alternatives for hazardous commands."""
    tier_num = ctx["tier_num"]
    is_hazardous = (
        tier_num >= 3
        or bool(ctx["threat_types"])
        or ctx["has_tls_bypass"]
        or ctx["has_container_escape"]
        or ctx["has_supply_chain"]
        or ctx["has_disk_wipe"]
        or ctx["has_rm_rf"]
        or ctx["has_world_writable"]
        or ctx["has_suid"]
        or ctx["has_priv_group"]
        or ctx["has_firewall"]
        or ctx["has_sec_svc"]
        or ctx["has_cred_search"]
        or ctx["has_pwsh_remote"]
        or ctx["has_py_remote"]
    )
    if not is_hazardous:
        return []

    alts: list[dict[str, str]] = []
    seen_titles: set[str] = set()

    def _add(title: str, command: str, rationale: str) -> None:
        if len(alts) >= 3 or title in seen_titles:
            return
        cand = {
            "title": ensure_pango_safe(title),
            "command": ensure_pango_safe(command),
            "rationale": ensure_pango_safe(rationale),
        }
        if is_safe_alternative_valid(cand):
            seen_titles.add(title)
            alts.append(cand)

    _collect_remote_tls_alternatives(ctx, _add)
    _collect_fs_priv_alternatives(ctx, _add)
    _collect_container_pkg_persist_alternatives(ctx, _add)

    if not alts and tier_num >= 3:
        _add(
            "Inspect command structure offline without running it",
            "hearthav inspect-cmd --verbose --stdin",
            "Reviewing decoded layers, targets, and network indicators statically prevents accidental execution of untrusted commands.",
        )

    return alts


def map_mitre_techniques(ctx: dict[str, Any]) -> list[str]:
    """Map command semantics, Effect IR, and TLS posture to accurate MITRE ATT&CK Linux IDs.

    Returns `[]` on clean benign `T0` commands.
    """
    tier_num = ctx["tier_num"]
    threat_types = ctx["threat_types"]
    cmds = ctx["cmds"]
    text_low = ctx["text_low"]

    if (
        tier_num == 0
        and not threat_types
        and not ctx["has_tls_bypass"]
        and not ctx["has_container_escape"]
        and not ctx["has_supply_chain"]
        and not ctx["has_disk_wipe"]
        and not ctx["has_rm_rf"]
        and not ctx["has_suid"]
        and not ctx["has_priv_group"]
        and not ctx["has_firewall"]
        and not ctx["has_sec_svc"]
        and not ctx["has_cred_search"]
    ):
        return []

    mitre: set[str] = set()

    if "REMOTE_CODE_EXEC_PIPE" in threat_types or ctx["has_pwsh_remote"] or ctx["has_py_remote"]:
        mitre.add("T1105")
        if ctx["has_pwsh_remote"] or bool(cmds & {"pwsh", "powershell", "irm", "iwr"}):
            mitre.add("T1059.001")
        elif ctx["has_py_remote"] or bool(cmds & {"python", "python3"}):
            mitre.add("T1059.006")
        else:
            mitre.add("T1059.004")

    if "REVERSE_OR_BIND_SHELL" in threat_types:
        mitre.update(("T1059.004", "T1071"))

    if "NETWORK_EXFIL_UPLOAD" in threat_types:
        mitre.add("T1041")
        if bool(cmds & {"dig", "nslookup", "host"}):
            mitre.add("T1048.003")

    if "CREDENTIAL_SECRET_ACCESS" in threat_types or ctx["has_cred_search"]:
        mitre.add("T1552.001")
        if any(".ssh/id_" in p for p in ctx["sensitive_paths"]) or "id_rsa" in text_low or "id_ed25519" in text_low:
            mitre.add("T1552.004")
        if "/etc/shadow" in text_low:
            mitre.add("T1003.008")

    if ctx["has_disk_wipe"]:
        mitre.update(("T1485", "T1561.001"))
    elif ctx["has_rm_rf"] or "DESTRUCTIVE_LOCAL_OP" in threat_types:
        mitre.add("T1485")
        if "/var/log" in text_low or "auth.log" in text_low or "syslog" in text_low:
            mitre.add("T1070.002")

    if ctx["has_firewall"]:
        mitre.add("T1562.004")
    if ctx["has_sec_svc"] or "setenforce" in text_low or "apparmor" in text_low:
        mitre.add("T1562.001")
    if ctx["has_log_wipe"]:
        if "history" in text_low or "histfile" in text_low:
            mitre.add("T1070.003")
        if "/var/log" in text_low or "auth.log" in text_low or "syslog" in text_low:
            mitre.add("T1070.002")
    if "DEFENSE_EVASION_TAMPER" in threat_types and not (
        mitre & {"T1562.001", "T1562.004", "T1070.002", "T1070.003"}
    ):
        mitre.add("T1562")

    if ctx["has_world_writable"]:
        mitre.add("T1222.002")
    if ctx["has_suid"]:
        mitre.add("T1548.001")
    if "/etc/sudoers" in text_low or "visudo" in cmds:
        mitre.add("T1548.003")
    if ctx["has_priv_group"]:
        mitre.update(("T1098", "T1548"))
    if ctx["has_container_escape"]:
        mitre.update(("T1610", "T1611"))
        if "cluster-admin" in text_low:
            mitre.add("T1098")
    if "PRIVILEGE_ESCALATION_AUTH" in threat_types and not (
        mitre & {"T1222.002", "T1548.001", "T1548.003", "T1548", "T1098", "T1611"}
    ):
        mitre.add("T1548")

    if "authorized_keys" in text_low:
        mitre.add("T1098.004")
    if "crontab" in cmds or "/etc/cron" in text_low or "crontab" in text_low:
        mitre.add("T1053.003")
    if "/etc/ld.so.preload" in text_low or "ld_preload" in text_low or "ld_audit" in text_low:
        mitre.add("T1574.006")
    if "systemctl enable" in text_low or "/etc/systemd/system" in text_low:
        mitre.add("T1543.002")
    if any(p in text_low for p in (".bashrc", ".profile", ".zshrc", "/etc/profile")):
        if "PERSISTENCE_INSTALL" in threat_types or ctx["persistence_locs"]:
            mitre.add("T1546.004")
    if "PERSISTENCE_INSTALL" in threat_types and not (
        mitre & {"T1098.004", "T1053.003", "T1574.006", "T1543.002", "T1546.004"}
    ):
        mitre.add("T1547")

    if "ENV_HOOK_OR_MEMORY_LOADER" in threat_types:
        if "memfd" in text_low:
            mitre.add("T1620")
        elif "path=" in text_low:
            mitre.add("T1574.007")
        else:
            mitre.add("T1574.006")

    if ctx["has_supply_chain"] or "PACKAGE_OR_REPO_CHANGE" in threat_types:
        mitre.add("T1195.001")
        if ctx["has_helm_pr"] or ctx["has_git_hook"]:
            mitre.add("T1059.004")
    if "GTFOBINS_PROXY_EXEC" in threat_types:
        mitre.update(("T1218", "T1059.004"))

    if ctx["has_tls_bypass"] or ctx["has_git_ssl_false"] or ctx["has_node_tls_zero"]:
        mitre.update(("T1557", "T1562.001"))
        if ctx["has_ssh_hostkey_bypass"]:
            mitre.add("T1021.004")

    if "VISUAL_SPOOF_OR_PASTEJACK" in threat_types:
        mitre.add("T1036")
    if "OBFUSCATION_OR_OPAQUE_EXEC" in threat_types:
        mitre.add("T1027")

    return sorted(mitre)


def build_actionable_defense(
    *,
    tier_num: int,
    effects: list[dict[str, Any]],
    effect_types: list[str],
    system_changes: dict[str, Any],
    extracted_iocs: dict[str, Any],
    tls_assessment: dict[str, Any] | None = None,
    command_text: str = "",
    recovered_commands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute structured `blast_radius`, validated `safe_alternatives`, and `mitre_techniques`."""
    ctx = _extract_actionable_context(
        tier_num=tier_num,
        effects=effects,
        effect_types=effect_types,
        system_changes=system_changes,
        extracted_iocs=extracted_iocs,
        tls_assessment=tls_assessment,
        command_text=command_text,
        recovered_commands=recovered_commands,
    )
    return {
        "blast_radius": compute_blast_radius(ctx),
        "safe_alternatives": synthesize_safe_alternatives(ctx),
        "mitre_techniques": map_mitre_techniques(ctx),
    }

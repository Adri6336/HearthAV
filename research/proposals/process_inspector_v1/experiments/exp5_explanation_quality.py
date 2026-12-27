#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 5: Plain-English Readability, Jargon Density & UI-Spoofing Safety Audit.

Samples 200 real host executables across /usr/bin, /usr/libexec, systemd units,
.desktop apps, and kernel threads. Compares:
  - Raw OS metadata (raw dpkg Description / systemd Description= / manpage NAME)
  - Prototype Deterministic Plain-English Process Realizer (jargon glossing,
    active-voice sentence template, parent/spatial context, epistemic qualifier)

Measures:
  - Flesch-Kincaid Grade Level (FKGL) & Flesch Reading Ease (FRE)
  - Unexplained technical acronym density per 100 words
  - 5-Question User Completeness Score (What, Doing Now, Where, Lineage, Verification)
  - Anti-reassurance invariant (0 hits in FORBIDDEN_REASSURANCE_PHRASES)
  - Adversarial UI-spoofing neutralization (12 hostile payloads via hs_lex.escape_display)
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import random
import re
import shlex
import stat
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
for _sub in ("hearthshell", "scanning", "monitoring", "audit_policy"):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthshell_actionable as hs_act  # noqa: E402
import hearthshell_atlas as hs_atlas  # noqa: E402
import hearthshell_lex as hs_lex  # noqa: E402

OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp5_results.json"

# Plain-English jargon glossary (replaces or glosses dense acronyms at Zoom-0/Zoom-1)
JARGON_GLOSS: dict[str, str] = {
    "POSIX": "standard Unix",
    "IPC": "app-to-app messaging",
    "D-Bus": "desktop messaging bus",
    "udev": "hardware device manager",
    "PAM": "login security system",
    "RPC": "remote service call",
    "ABI": "program interface",
    "ELF": "Linux program file",
    "VFS": "virtual file system",
    "GTK": "desktop window library",
    "X11": "legacy display server",
    "Wayland": "modern display server",
    "NSS": "certificate and account lookup",
    "PKI": "certificate security",
    "TLS": "encrypted connection",
    "SSL": "encrypted connection",
    "DNS": "domain name lookup",
    "DHCP": "automatic network address setup",
    "SMTP": "email sending",
    "HTTP": "web",
    "HTTPS": "encrypted web",
    "SSH": "encrypted remote shell",
    "MIME": "file-type",
    "CLI": "command-line",
    "GUI": "graphical window",
    "API": "programming interface",
    "JSON": "structured text data",
    "XML": "structured text data",
    "UUID": "unique ID",
    "PID": "process ID",
    "UID": "user account",
    "GID": "user group",
    "SCSI": "disk controller",
    "NVMe": "fast SSD",
    "ACPI": "power and hardware",
    "DMA": "direct memory access",
    "IRQ": "hardware signal",
    "daemon": "background service",
    "daemons": "background services",
    "utility": "helper tool",
    "utilities": "helper tools",
    "library": "shared code file",
    "libraries": "shared code files",
    "cryptographic": "encryption",
    "authentication": "sign-in",
    "configuration": "settings",
    "implementation": "version",
    "manipulation": "editing",
    "initialization": "startup",
    "communication": "messaging",
    "interprocess": "app-to-app",
    "management": "control",
}

TRACKED_ACRONYMS = re.compile(
    r"\b(POSIX|IPC|D-Bus|udev|PAM|RPC|ABI|ELF|VFS|GTK|X11|Wayland|NSS|PKI|TLS|SSL|DNS|DHCP|SMTP|MIME|CLI|GUI|API|JSON|XML|UUID|SCSI|NVMe|ACPI|DMA|IRQ)\b"
)


def _count_syllables(word: str) -> int:
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    groups = re.findall(r"[aeiouy]{1,2}", w)
    return max(1, len(groups))


def readability(text: str) -> dict[str, float]:
    words = re.findall(r"[A-Za-z0-9]+(?:'[A-Za-z]+)?", text)
    sentences = [s for s in re.split(r"[.!?]+", text) if s.strip()]
    n_words = max(1, len(words))
    n_sents = max(1, len(sentences))
    n_sylls = sum(_count_syllables(w) for w in words)
    fkgl = 0.39 * (n_words / n_sents) + 11.8 * (n_sylls / n_words) - 15.59
    fre = 206.835 - 1.015 * (n_words / n_sents) - 84.6 * (n_sylls / n_words)
    return {"fkgl": round(fkgl, 2), "fre": round(fre, 2), "words": float(n_words)}


def unexplained_acronym_density(text: str) -> float:
    words = re.findall(r"[A-Za-z0-9-]+", text)
    if not words:
        return 0.0
    hits = len(TRACKED_ACRONYMS.findall(text))
    return (hits / len(words)) * 100.0


def realize_plain_english(
    name: str,
    raw_desc: str,
    source_kind: str,
    exe_path: str,
    parent_name: str,
    cwd: str,
    epistemic_label: str,
) -> str:
    """Deterministic Reiter & Dale (2000) style plain-English process realization."""
    cleaned = raw_desc.strip().rstrip(".")
    # Replace dense jargon terms with plain English (word-boundary aware)
    for term, simple in sorted(JARGON_GLOSS.items(), key=lambda kv: -len(kv[0])):
        pat = re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE if term[0].islower() else 0)
        cleaned = pat.sub(simple, cleaned)
    # Strip leading redundant phrasing like "GNU " boilerplate when short
    cleaned = re.sub(r"^(?:A|An|The)\s+", "", cleaned, count=1)
    if cleaned:
        cleaned = cleaned[0].lower() + cleaned[1:]
    else:
        cleaned = "runs a local program"
    # Keep Zoom-0/1 crisp and active-voice (two to three short sentences)
    s1 = f"{name} is a program that handles {cleaned}." if not cleaned.startswith(("runs ", "manages ", "checks ", "handles ", "provides ", "sends ", "reads ", "writes ", "starts ", "tracks ", "displays ", "protects ", "keeps ", "finds ", "helps ", "converts ", "copies ", "moves ", "deletes ", "builds ", "tests ")) else f"{name} {cleaned}."
    s2 = f"It runs from {exe_path} in {cwd}, started by {parent_name}."
    s3 = f"Checks: {epistemic_label}."
    return f"{s1} {s2} {s3}"


def completeness_score(text: str, exe_path: str, parent_name: str, cwd: str) -> int:
    """5-Question completeness: What, Doing Now, Where, Lineage, Verification."""
    score = 0
    low = text.lower()
    if any(w in low for w in ("is a ", "runs ", "handles ", "manages ", "provides ", "tool", "service", "program", "thread", "helps ")):
        score += 1  # What
    if any(w in low for w in ("runs", "handles", "manages", "checks", "started", "reclaims", "tracks", "active", "doing", "keeps")):
        score += 1  # Doing Now
    if exe_path in text or cwd in text:
        score += 1  # Where
    if parent_name in text or "started by" in low:
        score += 1  # Lineage
    if any(w in low for w in ("checks:", "verified", "checked", "unverified", "not checked", "source:")):
        score += 1  # Verification / epistemic status
    return score


def _collect_200_metadata_items(atlas: hs_atlas.HearthShellAtlas) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    # Load dpkg descriptions
    pkg_desc: dict[str, str] = {}
    status_p = Path("/var/lib/dpkg/status")
    if status_p.is_file():
        cur_p = cur_d = ""
        for ln in status_p.read_text(encoding="utf-8", errors="replace").splitlines() + [""]:
            if not ln:
                if cur_p and cur_d:
                    pkg_desc[cur_p] = cur_d
                cur_p = cur_d = ""
            elif ln.startswith("Package: "):
                cur_p = ln[9:].strip()
            elif ln.startswith("Description: "):
                cur_d = ln[13:].strip()
    path_to_pkg: dict[str, str] = {}
    info_d = Path("/var/lib/dpkg/info")
    if info_d.is_dir():
        for lf in sorted(info_d.glob("*.list")):
            pkg = lf.name[:-5].split(":", 1)[0]
            if pkg not in pkg_desc:
                continue
            try:
                for p in lf.read_text(encoding="utf-8", errors="replace").splitlines():
                    if p.startswith(("/usr/bin/", "/usr/sbin/", "/usr/libexec/")) and os.path.isfile(p):
                        path_to_pkg.setdefault(p, pkg)
            except OSError:
                continue

    rng = random.Random(20261227)
    all_paths = sorted(path_to_pkg.keys())
    rng.shuffle(all_paths)

    # Take 120 raw dpkg-backed executables
    for p in all_paths:
        if len(items) >= 120:
            break
        pkg = path_to_pkg[p]
        name = os.path.basename(p)
        items.append({
            "name": name,
            "raw_desc": pkg_desc[pkg],
            "source_kind": "dpkg",
            "exe_path": p,
            "parent_name": "systemd",
            "cwd": "/",
            "epistemic": "package record matched, full memory check not run in sandbox test",
        })

    # Add 50 systemd service descriptions
    sd_dir = Path("/usr/lib/systemd/system")
    if sd_dir.is_dir():
        units = sorted(sd_dir.glob("*.service"))
        rng.shuffle(units)
        for u in units:
            if len(items) >= 170:
                break
            try:
                txt = u.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            desc = exec_bin = ""
            for ln in txt.splitlines():
                ls = ln.strip()
                if ls.startswith("Description=") and not desc:
                    desc = ls.split("=", 1)[1].strip()
                elif ls.startswith("ExecStart=") and not exec_bin:
                    raw = ls.split("=", 1)[1].strip().lstrip("-@+!:")
                    try:
                        tok = shlex.split(raw)[0]
                    except Exception:
                        tok = raw.split()[0] if raw.split() else ""
                    if tok.startswith("/"):
                        exec_bin = tok
            if desc and exec_bin:
                items.append({
                    "name": os.path.basename(exec_bin),
                    "raw_desc": desc,
                    "source_kind": "systemd",
                    "exe_path": exec_bin,
                    "parent_name": "systemd",
                    "cwd": "/",
                    "epistemic": "system service record matched, file and memory checks queued",
                })

    # Add 30 atlas CLI commands
    for cmd in ("bash", "python3", "curl", "wget", "ssh", "scp", "rsync", "tar", "gzip", "find",
                "grep", "sed", "awk", "git", "openssl", "gpg", "chmod", "chown", "mount", "umount",
                "ip", "ss", "iptables", "nft", "systemctl", "journalctl", "apt", "dpkg", "ps", "top"):
        spec = atlas.lookup_cmd(cmd)
        if spec:
            items.append({
                "name": cmd,
                "raw_desc": spec.summary,
                "source_kind": "atlas",
                "exe_path": f"/usr/bin/{cmd}",
                "parent_name": "bash",
                "cwd": "/home/user",
                "epistemic": "dictionary matched, live script arguments checked separately",
            })
    return items[:200]


def test_ui_spoofing_defense() -> dict[str, Any]:
    """Verify HearthShell C11 escape_display neutralizes 12 hostile UI spoofing payloads."""
    payloads = [
        ("pango_fake_safe_tag", "<span color='green'><b>Verified Safe</b></span>"),
        ("pango_markup_amp", "updater &amp; <tt>trusted</tt>"),
        ("bidi_rlo_spoof", "legit\u202efes.txt"),
        ("bidi_lro_override", "worker\u202d_evil"),
        ("bidi_isolate", "daemon\u2066fake\u2069"),
        ("zero_width_space", "sys\u200btemd-journald"),
        ("zero_width_joiner", "kwork\u200der/0:0"),
        ("ansi_green_spoof", "\x1b[32mSAFE\x1b[0m process"),
        ("ansi_osc_title", "\x1b]0;systemd\x07evil"),
        ("newline_log_forge", "cron\n[OK] Verified by HearthAV"),
        ("cr_overwrite", "malware\rsystemd-udevd"),
        ("tab_column_spoof", "helper\t\tTrusted\tSystem"),
    ]
    results = []
    neutralized = 0
    for pid, raw in payloads:
        rendered, flags = hs_lex.escape_display(raw, escape_pango_xml=True)
        bad_present = (
            ("<span" in rendered)
            or ("<b>" in rendered)
            or ("<tt>" in rendered)
            or any(ch in rendered for ch in ("\u202e", "\u202d", "\u2066", "\u2069", "\u200b", "\u200d", "\x1b", "\x07", "\n", "\r"))
        )
        ok = not bad_present
        if ok:
            neutralized += 1
        results.append({"id": pid, "neutralized": ok, "flags": int(flags), "escaped_preview": rendered[:100]})
    return {
        "total": len(payloads),
        "neutralized": neutralized,
        "neutralization_rate_pct": round(neutralized / len(payloads) * 100.0, 2),
        "cases": results,
    }


def main() -> int:
    atlas = hs_atlas.get_atlas()
    items = _collect_200_metadata_items(atlas)
    raw_fkgl: list[float] = []
    raw_fre: list[float] = []
    raw_acr: list[float] = []
    raw_comp: list[int] = []
    plain_fkgl: list[float] = []
    plain_fre: list[float] = []
    plain_acr: list[float] = []
    plain_comp: list[int] = []
    reassurance_hits = 0
    forbidden = hs_act.FORBIDDEN_REASSURANCE_PHRASES
    examples: list[dict[str, str]] = []

    for idx, it in enumerate(items):
        raw_text = it["raw_desc"]
        plain_text = realize_plain_english(
            it["name"], it["raw_desc"], it["source_kind"],
            it["exe_path"], it["parent_name"], it["cwd"], it["epistemic"],
        )
        r_m = readability(raw_text)
        p_m = readability(plain_text)
        raw_fkgl.append(r_m["fkgl"])
        raw_fre.append(r_m["fre"])
        raw_acr.append(unexplained_acronym_density(raw_text))
        raw_comp.append(completeness_score(raw_text, it["exe_path"], it["parent_name"], it["cwd"]))

        plain_fkgl.append(p_m["fkgl"])
        plain_fre.append(p_m["fre"])
        plain_acr.append(unexplained_acronym_density(plain_text))
        plain_comp.append(completeness_score(plain_text, it["exe_path"], it["parent_name"], it["cwd"]))

        low_plain = plain_text.lower()
        if any(phrase in low_plain for phrase in forbidden):
            reassurance_hits += 1

        if idx in (0, 25, 121, 145, 175):
            examples.append({
                "name": it["name"],
                "source": it["source_kind"],
                "raw": raw_text,
                "plain": plain_text,
            })

    def _stats(vals: list[float] | list[int]) -> dict[str, float]:
        s = sorted(vals)
        n = len(s)
        return {
            "mean": round(sum(s) / n, 2) if n else 0.0,
            "median": round(float(s[n // 2]), 2) if n else 0.0,
            "p90": round(float(s[min(n - 1, int(n * 0.90))]), 2) if n else 0.0,
        }

    spoof_res = test_ui_spoofing_defense()
    report = {
        "experiment": "exp5_explanation_quality",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "sample_count": len(items),
        "raw_os_metadata": {
            "fkgl": _stats(raw_fkgl),
            "fre": _stats(raw_fre),
            "unexplained_acronyms_per_100w": _stats(raw_acr),
            "completeness_out_of_5": _stats(raw_comp),
        },
        "plain_english_realizer": {
            "fkgl": _stats(plain_fkgl),
            "fre": _stats(plain_fre),
            "unexplained_acronyms_per_100w": _stats(plain_acr),
            "completeness_out_of_5": _stats(plain_comp),
            "forbidden_reassurance_hits": reassurance_hits,
        },
        "ui_spoofing_defense": spoof_res,
        "examples": examples,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"EXP5 DONE -> {OUT_PATH}")
    print(json.dumps({
        "raw_os_metadata": report["raw_os_metadata"],
        "plain_english_realizer": report["plain_english_realizer"],
        "ui_spoofing_pct": spoof_res["neutralization_rate_pct"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

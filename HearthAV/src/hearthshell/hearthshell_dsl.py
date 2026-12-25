# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic static mini-language analyzers for embedded shell DSLs.

Parses and explains 10 embedded languages (`sed`, `awk`, `jq`, `find`,
`chmod`/`chown`, `crontab`, firewall rules, `openssl`, `tar`/`rsync`/`dd`,
and inline `python`/`node`/`perl`/`ruby`) in strictly bounded linear time
without ever executing untrusted code.
"""

from __future__ import annotations

import ast as py_ast
from dataclasses import dataclass, field
import re
from typing import Any

import hearthshell_lex as hs_lex
import hearthshell_polyglot_rt as hs_poly


def _safe(text: str, max_len: int = 120) -> str:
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


@dataclass
class DslAnalysis:
    dsl_kind: str
    summary: str
    details: list[str] = field(default_factory=list)
    read_paths: list[str] = field(default_factory=list)
    write_paths: list[str] = field(default_factory=list)
    inner_argvs: list[list[str]] = field(default_factory=list)
    inner_shells: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    risk_notes: list[str] = field(default_factory=list)
    impact: int = 0
    is_threat: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "dsl_kind": self.dsl_kind,
            "summary": self.summary,
            "details": list(self.details[:12]),
            "read_paths": list(self.read_paths[:8]),
            "write_paths": list(self.write_paths[:8]),
            "urls": list(self.urls[:8]),
            "risk_notes": list(self.risk_notes[:8]),
            "impact": self.impact,
            "is_threat": self.is_threat,
        }


# ============================================================================
# 1. sed Script Explainer (O(n) zero-backtrack parser)
# ============================================================================

def _parse_sed_subst(expr: str) -> tuple[str, str, str] | None:
    if len(expr) < 4 or expr[0] != "s":
        return None
    delim = expr[1]
    if delim.isalnum() or delim.isspace():
        return None
    parts: list[str] = []
    buf: list[str] = []
    i = 2
    n = len(expr)
    while i < n and len(parts) < 2:
        ch = expr[i]
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(expr[i + 1])
            i += 2
            continue
        if ch == delim:
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if len(parts) != 2:
        return None
    flags = expr[i:].strip()
    return parts[0], parts[1], flags


def explain_sed(args: list[str]) -> DslAnalysis:
    in_place = False
    quiet = False
    scripts: list[str] = []
    files: list[str] = []
    i = 0
    has_e = False
    while i < len(args):
        a = args[i]
        if a == "--":
            files.extend(args[i + 1 :])
            break
        if a in ("-i", "--in-place") or a.startswith(("-i", "--in-place=")):
            in_place = True
        elif a in ("-n", "--quiet", "--silent"):
            quiet = True
        elif a == "-e" and i + 1 < len(args):
            has_e = True
            scripts.append(args[i + 1])
            i += 2
            continue
        elif a.startswith("-e") and len(a) > 2:
            has_e = True
            scripts.append(a[2:])
        elif a in ("-f", "--file") and i + 1 < len(args):
            files.append(args[i + 1])
            i += 2
            continue
        elif not a.startswith("-"):
            if not has_e and not scripts:
                scripts.append(a)
            else:
                files.append(a)
        i += 1

    actions: list[str] = []
    risk_notes: list[str] = []
    is_threat = False
    for sc in scripts[:6]:
        # Strip optional leading line/regex address like 1,10 or /pat/
        body = sc.strip()
        addr = ""
        m_addr = re.match(r"^(\d+(?:,\d+|\$)?|/[^/]{1,40}/)\s*(.*)$", body)
        if m_addr:
            addr, body = m_addr.group(1), m_addr.group(2).strip()
        sub = _parse_sed_subst(body)
        if sub is not None:
            pat, rep, fl = sub
            scope = "every occurrence of" if "g" in fl else "the first match of"
            ci = " (case-insensitive)" if ("i" in fl or "I" in fl) else ""
            where_addr = f" on lines matching `{_safe(addr, 40)}`" if addr else ""
            if rep == "":
                actions.append(f"removes {scope} `{_safe(pat, 48)}`{ci}{where_addr}")
            else:
                actions.append(f"replaces {scope} `{_safe(pat, 48)}` with `{_safe(rep, 48)}`{ci}{where_addr}")
            if "e" in fl:
                is_threat = True
                risk_notes.append("Uses GNU sed `/e` execute flag to run matched output as a shell command.")
        elif body == "d":
            actions.append(f"deletes lines matching `{_safe(addr, 48)}`" if addr else "deletes all lines")
        elif body == "p":
            actions.append(f"prints only lines matching `{_safe(addr, 48)}`" if addr else "prints lines")
        elif body.startswith("y") and len(body) >= 4:
            actions.append("transliterates characters via `sed y///`")
        elif body == "e" or body.startswith("e "):
            is_threat = True
            risk_notes.append("Uses GNU sed `e` command to execute shell commands.")
            actions.append("executes shell commands via GNU `sed e`")
        elif body:
            actions.append(f"applies `sed` rule `{_safe(body, 64)}`")

    if not actions:
        actions.append("transforms text lines with `sed`")

    target_desc = ""
    if files:
        safe_files = ", ".join(f"`{_safe(f, 64)}`" for f in files[:3])
        if len(files) > 3:
            safe_files += f" (and {len(files) - 3} more)"
        target_desc = f" in-place inside {safe_files}" if in_place else f" in {safe_files}"
    elif in_place:
        target_desc = " in-place"
    elif quiet:
        target_desc = " (printing only explicitly selected lines)"

    core = "; ".join(actions)
    summary = core[0].upper() + core[1:] + target_desc + "."
    return DslAnalysis(
        dsl_kind="sed",
        summary=summary,
        details=actions,
        read_paths=files,
        write_paths=files if in_place else [],
        risk_notes=risk_notes,
        impact=3 if is_threat else (1 if in_place else 0),
        is_threat=is_threat,
    )


# ============================================================================
# 2. awk Program Explainer
# ============================================================================

_AWK_PRINT_RE = re.compile(r"\bprint\s+([^;{}]{1,80})")
_AWK_FIELD_RE = re.compile(r"\$(?:NF|\d+)")
_AWK_CMP_RE = re.compile(r"(\$\d+|NF|NR)\s*(==|!=|>=|<=|>|<|~|!~)\s*([^\s&|;{}]{1,40})")


def explain_awk(args: list[str]) -> DslAnalysis:
    awk_rt = hs_poly.analyze_awk_command("awk", args)
    if awk_rt is not None:
        iocs = awk_rt.get("iocs") or {}
        return DslAnalysis(
            dsl_kind="awk",
            summary=str(awk_rt.get("dsl_summary") or "Opens a direct GNU awk network socket."),
            details=list(awk_rt.get("hidden_behaviors") or []),
            urls=list(iocs.get("urls") or []) + list(iocs.get("domains") or []) + list(iocs.get("ips") or []),
            risk_notes=list(awk_rt.get("hidden_behaviors") or ["Opens direct network sockets via GNU awk `/inet/`."]),
            impact=int(awk_rt.get("dsl_impact", 4)),
            is_threat=bool(awk_rt.get("is_threat", True)),
        )
    delim = ""
    prog = ""
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-F" and i + 1 < len(args):
            delim = args[i + 1]
            i += 2
            continue
        if a.startswith("-F") and len(a) > 2:
            delim = a[2:]
        elif a in ("-v", "-f") and i + 1 < len(args):
            if a == "-f":
                files.append(args[i + 1])
            i += 2
            continue
        elif not a.startswith("-"):
            if not prog:
                prog = a
            else:
                files.append(a)
        i += 1

    details: list[str] = []
    risk_notes: list[str] = []
    is_threat = False
    if delim:
        details.append(f"splits each line by delimiter `{_safe(delim, 24)}`")
    if re.search(r"\bsystem\s*\(", prog):
        is_threat = True
        risk_notes.append("Invokes external shell commands via `awk system()`.")
    if "/inet/" in prog:
        is_threat = True
        risk_notes.append("Opens direct network sockets via GNU awk `/inet/`.")
    if re.search(r"\|\s*getline\b|\bgetline\b", prog):
        risk_notes.append("Reads external command/file input via `awk getline`.")

    m_pat = re.match(r"^\s*/([^/]{1,48})/", prog)
    if m_pat:
        details.append(f"filters lines matching `/{_safe(m_pat.group(1), 40)}/`")
    m_cmp = _AWK_CMP_RE.search(prog)
    if m_cmp:
        lhs, op, rhs = m_cmp.groups()
        col_label = f"column {lhs[1:]}" if lhs.startswith("$") and lhs[1:].isdigit() else lhs
        details.append(f"selects rows where {col_label} {op} `{_safe(rhs, 32)}`")
    if re.search(r"\+=|\+\+", prog):
        details.append("accumulates a running sum or count")
    m_pr = _AWK_PRINT_RE.search(prog)
    if m_pr:
        expr = m_pr.group(1).strip()
        cols = _AWK_FIELD_RE.findall(expr)
        if cols:
            col_names = ["last column" if c == "$NF" else f"column {c[1:]}" for c in cols[:4]]
            details.append("extracts " + ", ".join(col_names))
        else:
            details.append(f"prints `{_safe(expr, 48)}`")

    if not details:
        summary = "Processes structured text columns with `awk`"
    else:
        summary = "Uses `awk` to " + " and ".join(details[:3])
    if files:
        summary += " from " + ", ".join(f"`{_safe(f, 64)}`" for f in files[:3])
    summary += "."
    return DslAnalysis(
        dsl_kind="awk",
        summary=summary,
        details=details,
        read_paths=files,
        risk_notes=risk_notes,
        impact=3 if is_threat else 0,
        is_threat=is_threat,
    )


# ============================================================================
# 3. jq JSON Filter Explainer
# ============================================================================

def explain_jq(args: list[str]) -> DslAnalysis:
    raw_out = False
    compact = False
    slurp = False
    filt = ""
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-r", "--raw-output"):
            raw_out = True
        elif a in ("-c", "--compact-output"):
            compact = True
        elif a in ("-s", "--slurp"):
            slurp = True
        elif a in ("--arg", "--argjson") and i + 2 < len(args):
            i += 3
            continue
        elif not a.startswith("-"):
            if not filt:
                filt = a
            else:
                files.append(a)
        i += 1

    details: list[str] = []
    stages = [s.strip() for s in filt.split("|") if s.strip()] if filt else []
    for st in stages[:5]:
        if st == ".":
            details.append("pretty-prints the JSON document")
        elif st == "keys" or st == "keys_unsorted":
            details.append("lists top-level JSON keys")
        elif st == "length":
            details.append("counts JSON elements or string length")
        elif st.startswith("select("):
            details.append(f"filters items matching `{_safe(st[7:-1], 48)}`")
        elif st.startswith("map("):
            details.append(f"transforms every array element via `{_safe(st[4:-1], 48)}`")
        elif st.startswith("."):
            if st.endswith("[]"):
                details.append(f"iterates over array `{_safe(st[:-2] or '.', 48)}`")
            else:
                details.append(f"extracts JSON field `{_safe(st, 48)}`")
        elif st == "@base64d":
            details.append("Base64-decodes the value")
        elif st == "@csv" or st == "@tsv":
            details.append(f"formats output as {st[1:].upper()}")
        else:
            details.append(f"applies jq expression `{_safe(st, 48)}`")

    if raw_out:
        details.append("prints unquoted raw text")
    if compact:
        details.append("emits compact single-line JSON")
    if slurp:
        details.append("combines all JSON inputs into one array")

    if not details:
        summary = "Queries or formats JSON data using `jq`"
    else:
        summary = "Uses `jq` to " + ", then ".join(details[:3])
    if files:
        summary += " from " + ", ".join(f"`{_safe(f, 64)}`" for f in files[:3])
    summary += "."
    return DslAnalysis(dsl_kind="jq", summary=summary, details=details, read_paths=files, impact=0)


# ============================================================================
# 4. find Boolean Predicate Tree & -exec Extractor
# ============================================================================

_FIND_TYPE_MAP = {"f": "regular files", "d": "directories", "l": "symbolic links", "s": "sockets", "p": "named pipes"}


def explain_find(args: list[str]) -> DslAnalysis:
    roots: list[str] = []
    preds: list[str] = []
    inner_argvs: list[list[str]] = []
    has_delete = False
    i = 0
    while i < len(args) and not args[i].startswith("-") and args[i] not in ("(", "!", ","):
        roots.append(args[i])
        i += 1
    if not roots:
        roots = ["."]

    neg = False
    while i < len(args):
        a = args[i]
        if a in ("!", "-not"):
            neg = True
            i += 1
            continue
        prefix = "not " if neg else ""
        neg = False
        if a in ("-name", "-iname") and i + 1 < len(args):
            ci = " (case-insensitive)" if a == "-iname" else ""
            preds.append(f"{prefix}named `{_safe(args[i + 1], 48)}`{ci}")
            i += 2
            continue
        if a == "-type" and i + 1 < len(args):
            t_label = _FIND_TYPE_MAP.get(args[i + 1], f"type `{_safe(args[i + 1], 12)}`")
            preds.append(f"{prefix}{t_label}")
            i += 2
            continue
        if a in ("-mtime", "-mmin") and i + 1 < len(args):
            unit = "days" if a == "-mtime" else "minutes"
            val = args[i + 1]
            if val.startswith("+"):
                preds.append(f"{prefix}modified more than {_safe(val[1:], 12)} {unit} ago")
            elif val.startswith("-"):
                preds.append(f"{prefix}modified within the last {_safe(val[1:], 12)} {unit}")
            else:
                preds.append(f"{prefix}modified {_safe(val, 12)} {unit} ago")
            i += 2
            continue
        if a == "-size" and i + 1 < len(args):
            preds.append(f"{prefix}size `{_safe(args[i + 1], 16)}`")
            i += 2
            continue
        if a == "-perm" and i + 1 < len(args):
            preds.append(f"{prefix}permissions `{_safe(args[i + 1], 16)}`")
            i += 2
            continue
        if a == "-maxdepth" and i + 1 < len(args):
            preds.append(f"up to depth {_safe(args[i + 1], 8)}")
            i += 2
            continue
        if a == "-delete":
            has_delete = True
            i += 1
            continue
        if a in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            cmd_toks: list[str] = []
            while j < len(args) and args[j] not in (";", "+"):
                cmd_toks.append(args[j])
                j += 1
            if cmd_toks:
                inner_argvs.append(cmd_toks)
            i = j + 1
            continue
        i += 1

    roots_str = ", ".join(f"`{_safe(r, 64)}`" for r in roots[:3])
    filt_str = f" for entries {', '.join(preds[:4])}" if preds else ""
    if has_delete:
        act_str = " and permanently deletes every match"
    elif inner_argvs:
        act_str = f" and runs `{_safe(' '.join(inner_argvs[0][:4]), 64)}` on each match"
    else:
        act_str = ""
    summary = f"Searches {roots_str}{filt_str}{act_str}."
    return DslAnalysis(
        dsl_kind="find",
        summary=summary,
        details=preds,
        read_paths=roots,
        write_paths=roots if has_delete else [],
        inner_argvs=inner_argvs,
        impact=2 if (has_delete or inner_argvs) else 0,
    )


# ============================================================================
# 5. chmod / chown / umask Permission Humanizer
# ============================================================================

def _octal_digit_words(d: int) -> str:
    bits = []
    if d & 4:
        bits.append("read")
    if d & 2:
        bits.append("write")
    if d & 1:
        bits.append("execute")
    return "/".join(bits) if bits else "no access"


def describe_chmod_mode(mode: str) -> tuple[str, list[str], int]:
    m = mode.strip()
    risks: list[str] = []
    impact = 1
    if re.fullmatch(r"[0-7]{3,4}", m):
        special = int(m[0]) if len(m) == 4 else 0
        u, g, o = (int(c) for c in m[-3:])
        desc = f"owner: {_octal_digit_words(u)}; group: {_octal_digit_words(g)}; others: {_octal_digit_words(o)}"
        sp_labels = []
        if special & 4:
            sp_labels.append("SUID (runs as file owner)")
            risks.append("Sets SUID bit so the binary executes with its owner's privileges.")
            impact = 3
        if special & 2:
            sp_labels.append("SGID")
            risks.append("Sets SGID bit on the target.")
            impact = max(impact, 3)
        if special & 1:
            sp_labels.append("sticky bit")
        if o & 2:
            risks.append("Grants world-writable access to every local user.")
            impact = max(impact, 2)
        if sp_labels:
            desc += f" plus {', '.join(sp_labels)}"
        return f"`{_safe(m, 12)}` ({desc})", risks, impact

    # Symbolic chmod clauses like u+x,go-rwx or +x or a+rwx
    clauses: list[str] = []
    who_names = {"u": "owner", "g": "group", "o": "others", "a": "everyone"}
    perm_names = {"r": "read", "w": "write", "x": "execute", "X": "conditional execute", "s": "SUID/SGID", "t": "sticky"}
    op_names = {"+": "adds", "-": "removes", "=": "sets exact"}
    for part in m.split(",")[:4]:
        mp = re.fullmatch(r"([ugoa]*)([+\-=])([rwxXst]+)", part.strip())
        if not mp:
            continue
        who_s, op_s, perms_s = mp.groups()
        who_txt = "everyone" if not who_s or "a" in who_s else "/".join(who_names[c] for c in who_s)
        perm_txt = "/".join(perm_names[c] for c in perms_s)
        clauses.append(f"{op_names[op_s]} {perm_txt} for {who_txt}")
        if op_s in ("+", "=") and "s" in perms_s:
            risks.append("Grants SUID/SGID privilege-elevation bit.")
            impact = 3
        if op_s in ("+", "=") and "w" in perms_s and (not who_s or "o" in who_s or "a" in who_s):
            risks.append("Makes target world-writable.")
            impact = max(impact, 2)
    if clauses:
        return f"`{_safe(m, 24)}` ({'; '.join(clauses)})", risks, impact
    return f"mode `{_safe(m, 24)}`", risks, impact


def explain_chmod_chown(cmd: str, args: list[str]) -> DslAnalysis:
    recursive = any(a in ("-R", "--recursive") for a in args)
    pos = [a for a in args if not a.startswith("-")]
    if cmd == "chmod" and pos:
        mode_desc, risks, impact = describe_chmod_mode(pos[0])
        targets = pos[1:]
        tgt_s = ", ".join(f"`{_safe(t, 64)}`" for t in targets[:4]) or "the target files"
        rec_s = " recursively" if recursive else ""
        if recursive:
            impact = max(impact, 2)
        summary = f"Changes permissions{rec_s} on {tgt_s} to {mode_desc}."
        return DslAnalysis(
            dsl_kind="chmod",
            summary=summary,
            details=[mode_desc] + risks,
            write_paths=targets,
            risk_notes=risks,
            impact=impact,
            is_threat=impact >= 3,
        )
    if cmd == "chown" and pos:
        owner = pos[0]
        targets = pos[1:]
        tgt_s = ", ".join(f"`{_safe(t, 64)}`" for t in targets[:4]) or "the target files"
        rec_s = " recursively" if recursive else ""
        summary = f"Changes ownership{rec_s} of {tgt_s} to `{_safe(owner, 48)}`."
        return DslAnalysis(
            dsl_kind="chown",
            summary=summary,
            write_paths=targets,
            impact=2,
        )
    return DslAnalysis(dsl_kind=cmd, summary=f"Adjusts file permissions using `{_safe(cmd, 24)}`.")


# ============================================================================
# 6. Crontab Schedule Humanizer
# ============================================================================

_CRON_MACROS = {
    "@reboot": "once on every system boot",
    "@yearly": "once a year (Jan 1 at 00:00)",
    "@annually": "once a year (Jan 1 at 00:00)",
    "@monthly": "once a month (1st at 00:00)",
    "@weekly": "once a week (Sunday at 00:00)",
    "@daily": "once a day at midnight",
    "@midnight": "once a day at midnight",
    "@hourly": "at the start of every hour",
}
_DOW_NAMES = {"0": "Sunday", "1": "Monday", "2": "Tuesday", "3": "Wednesday", "4": "Thursday", "5": "Friday", "6": "Saturday", "7": "Sunday"}


def humanize_cron_schedule(expr: str) -> str | None:
    s = expr.strip()
    if not s:
        return None
    low = s.lower()
    for macro, desc in _CRON_MACROS.items():
        if low == macro or low.startswith(macro + " "):
            return desc
    parts = s.split()
    if len(parts) < 5:
        return None
    mi, hr, dom, mon, dow = parts[:5]
    if all(p == "*" for p in (mi, hr, dom, mon, dow)):
        return "every minute"
    if mi.startswith("*/") and mi[2:].isdigit() and hr == "*" and dom == "*" and mon == "*" and dow == "*":
        return f"every {mi[2:]} minutes"
    if mi.isdigit() and hr.startswith("*/") and hr[2:].isdigit() and dom == "*" and mon == "*" and dow == "*":
        return f"every {hr[2:]} hours at minute {mi.zfill(2)}"
    if mi.isdigit() and hr.isdigit():
        t_str = f"{hr.zfill(2)}:{mi.zfill(2)}"
        if dom == "*" and mon == "*" and dow == "*":
            return f"daily at {t_str}"
        if dom == "*" and mon == "*" and dow in _DOW_NAMES:
            return f"every {_DOW_NAMES[dow]} at {t_str}"
        if dom.isdigit() and mon == "*" and dow == "*":
            return f"monthly on day {dom} at {t_str}"
    return f"on cron schedule `{_safe(' '.join(parts[:5]), 40)}`"


# ============================================================================
# 7. Firewall Rule Explainer (iptables / nft / ufw / firewall-cmd)
# ============================================================================

def explain_firewall(cmd: str, args: list[str]) -> DslAnalysis:
    if cmd == "ufw":
        pos = [a for a in args if not a.startswith("-")]
        sub = pos[0] if pos else ""
        if sub == "disable":
            return DslAnalysis("firewall", "Disables the UFW host firewall completely.", risk_notes=["Disables host firewall protection."], impact=3, is_threat=True)
        if sub == "allow" and len(pos) > 1:
            return DslAnalysis("firewall", f"Opens the UFW firewall to allow traffic on `{_safe(' '.join(pos[1:4]), 64)}`.", impact=2)
        if sub == "deny" and len(pos) > 1:
            return DslAnalysis("firewall", f"Blocks network traffic on `{_safe(' '.join(pos[1:4]), 64)}` via UFW.", impact=1)
        if sub == "status":
            return DslAnalysis("firewall", "Shows current UFW firewall rules (read-only).", impact=0)
    if cmd in ("iptables", "ip6tables"):
        if any(a in ("-F", "--flush") for a in args):
            return DslAnalysis("firewall", f"Flushes (erases) firewall rules using `{cmd}`.", risk_notes=["Clears packet-filtering rules."], impact=3, is_threat=True)
        if any(a in ("-L", "--list", "-S", "--list-rules") for a in args):
            return DslAnalysis("firewall", f"Lists active `{cmd}` firewall rules (read-only).", impact=0)
        chain = proto = dport = target = src = ""
        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a in ("-A", "-I", "-D", "-P") and nxt:
                chain = nxt
            elif a in ("-p", "--protocol") and nxt:
                proto = nxt.upper()
            elif a in ("--dport", "--destination-port") and nxt:
                dport = nxt
            elif a in ("-j", "--jump") and nxt:
                target = nxt
            elif a in ("-s", "--source") and nxt:
                src = nxt
        bits = [f"chain `{_safe(chain, 24)}`" if chain else "firewall rules"]
        if proto:
            bits.append(proto)
        if dport:
            bits.append(f"port `{_safe(dport, 20)}`")
        if src:
            bits.append(f"from `{_safe(src, 32)}`")
        if target:
            bits.append(f"→ `{_safe(target, 24)}`")
        return DslAnalysis("firewall", f"Configures `{cmd}`: " + " ".join(bits) + ".", impact=2)
    return DslAnalysis("firewall", f"Runs firewall command `{_safe(cmd, 24)} {_safe(' '.join(args[:4]), 64)}`.", impact=2)


# ============================================================================
# 8. OpenSSL Subcommand Explainer
# ============================================================================

def explain_openssl(args: list[str]) -> DslAnalysis:
    sub = args[0] if args else ""
    in_f = out_f = connect = cipher = ""
    decrypt = False
    for i, a in enumerate(args[1:], 1):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a == "-in" and nxt:
            in_f = nxt
        elif a == "-out" and nxt:
            out_f = nxt
        elif a == "-connect" and nxt:
            connect = nxt
        elif a == "-d":
            decrypt = True
        elif sub == "enc" and a.startswith("-") and any(k in a for k in ("aes", "chacha", "des", "rc4", "bf")):
            cipher = a.lstrip("-")

    if sub == "s_client":
        tgt = f" to `{_safe(connect, 64)}`" if connect else ""
        return DslAnalysis("openssl", f"Opens a live TLS/SSL client connection{tgt} using `openssl s_client`.", impact=2)
    if sub == "enc":
        verb = "Decrypts" if decrypt else "Encrypts"
        c_desc = f" using `{_safe(cipher, 32)}`" if cipher else ""
        io_desc = f" from `{_safe(in_f, 48)}`" if in_f else ""
        io_desc += f" into `{_safe(out_f, 48)}`" if out_f else ""
        return DslAnalysis(
            "openssl",
            f"{verb} data{c_desc}{io_desc} with `openssl enc`.",
            read_paths=[in_f] if in_f else [],
            write_paths=[out_f] if out_f else [],
            impact=1,
        )
    if sub == "x509":
        return DslAnalysis("openssl", "Inspects or converts an X.509 TLS certificate with `openssl x509`.", read_paths=[in_f] if in_f else [], impact=0)
    if sub == "req":
        return DslAnalysis("openssl", "Creates or inspects a TLS certificate signing request (CSR) with `openssl req`.", write_paths=[out_f] if out_f else [], impact=1)
    if sub == "dgst":
        return DslAnalysis("openssl", "Computes a cryptographic digest or verifies a signature with `openssl dgst`.", read_paths=[in_f] if in_f else [], impact=0)
    if sub == "rand":
        return DslAnalysis("openssl", "Generates cryptographically secure random bytes with `openssl rand`.", impact=0)
    return DslAnalysis("openssl", f"Runs cryptographic command `openssl {_safe(sub, 32)}`.", impact=1)


# ============================================================================
# 9. Transfer & Archive Explainer (tar, rsync, dd)
# ============================================================================

def explain_transfer(cmd: str, args: list[str]) -> DslAnalysis:
    if cmd == "tar":
        mode = ""
        comp = ""
        archive = ""
        chdir = ""
        files: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-f", "--file") and i + 1 < len(args):
                archive = args[i + 1]
                i += 2
                continue
            if a in ("-C", "--directory") and i + 1 < len(args):
                chdir = args[i + 1]
                i += 2
                continue
            if a.startswith("-") and not a.startswith("--"):
                fl = a[1:]
                if "x" in fl:
                    mode = "extract"
                elif "c" in fl:
                    mode = "create"
                elif "t" in fl:
                    mode = "list"
                if "z" in fl:
                    comp = "gzip"
                elif "j" in fl:
                    comp = "bzip2"
                elif "J" in fl:
                    comp = "xz"
                if "f" in fl:
                    idx_f = fl.find("f")
                    if idx_f + 1 < len(fl):
                        archive = fl[idx_f + 1 :]
                    elif i + 1 < len(args):
                        archive = args[i + 1]
                        i += 2
                        continue
            elif a in ("--extract", "--get"):
                mode = "extract"
            elif a == "--create":
                mode = "create"
            elif a == "--list":
                mode = "list"
            elif a == "--zstd":
                comp = "zstd"
            elif not a.startswith("-"):
                files.append(a)
            i += 1
        comp_s = f"{comp}-compressed " if comp else ""
        arch_s = "standard input/output" if archive == "-" else (f"`{_safe(archive, 64)}`" if archive else "a tar archive")
        dir_s = f" into `{_safe(chdir, 64)}`" if chdir and mode == "extract" else (f" from `{_safe(chdir, 64)}`" if chdir else "")
        if mode == "extract":
            summary = f"Extracts {comp_s}archive {arch_s}{dir_s}."
            return DslAnalysis("transfer", summary, read_paths=[archive] if archive and archive != "-" else [], write_paths=[chdir or "."], impact=1)
        if mode == "create":
            items = ", ".join(f"`{_safe(f, 48)}`" for f in files[:3]) or "specified files"
            summary = f"Creates {comp_s}archive {arch_s} containing {items}{dir_s}."
            return DslAnalysis("transfer", summary, read_paths=files, write_paths=[archive] if archive and archive != "-" else [], impact=1)
        if mode == "list":
            summary = f"Lists contents of {comp_s}archive {arch_s} without extracting."
            return DslAnalysis("transfer", summary, read_paths=[archive] if archive and archive != "-" else [], impact=0)
        return DslAnalysis("transfer", f"Processes tar archive {arch_s}.", impact=1)

    if cmd == "rsync":
        dry = any(a in ("-n", "--dry-run") for a in args)
        delete = any(a in ("--delete", "--delete-before", "--delete-after") for a in args)
        archive = any(a in ("-a", "--archive") or (a.startswith("-") and not a.startswith("--") and "a" in a) for a in args)
        pos = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-e", "--rsh", "--exclude", "--include", "--exclude-from", "--bwlimit") and i + 1 < len(args):
                i += 2
                continue
            if not a.startswith("-"):
                pos.append(a)
            i += 1
        src = pos[:-1] if len(pos) >= 2 else pos[:1]
        dst = pos[-1] if len(pos) >= 2 else ""
        src_s = ", ".join(f"`{_safe(s, 48)}`" for s in src[:2]) or "source files"
        dst_s = f"`{_safe(dst, 64)}`" if dst else "the destination"
        mods = []
        if archive:
            mods.append("recursively preserving permissions and timestamps")
        if delete:
            mods.append("DELETING destination files missing from the source")
        if dry:
            mods.append("in dry-run preview mode (no changes written)")
        mod_s = f" ({'; '.join(mods)})" if mods else ""
        summary = f"Synchronizes {src_s} to {dst_s} using `rsync`{mod_s}."
        return DslAnalysis(
            "transfer",
            summary,
            details=mods,
            read_paths=src,
            write_paths=[] if dry else ([dst] if dst else []),
            risk_notes=["`--delete` removes files at the destination not present in source."] if (delete and not dry) else [],
            impact=0 if dry else (2 if delete else 1),
        )

    if cmd == "dd":
        kv = dict(a.split("=", 1) for a in args if "=" in a)
        in_f = kv.get("if", "standard input")
        out_f = kv.get("of", "standard output")
        bs = kv.get("bs", "")
        cnt = kv.get("count", "")
        size_s = f" ({_safe(cnt, 16)} × {_safe(bs, 16)} blocks)" if (bs and cnt) else (f" (block size `{_safe(bs, 16)}`)" if bs else "")
        summary = f"Copies raw bytes from `{_safe(in_f, 64)}` to `{_safe(out_f, 64)}`{size_s} using `dd`."
        return DslAnalysis(
            "transfer",
            summary,
            read_paths=[in_f] if "if" in kv else [],
            write_paths=[out_f] if "of" in kv else [],
            impact=2 if "of" in kv else 0,
        )

    return DslAnalysis("transfer", f"Transfers files using `{_safe(cmd, 24)}`.")


# ============================================================================
# 10. Inline Interpreter Static AST Explainer (Python / Node / Perl / Ruby / PHP)
# ============================================================================

_PY_STDLIB_MODULE_ROLES = {
    "json.tool": "validates and pretty-prints JSON data",
    "http.server": "starts a local HTTP file server",
    "venv": "creates an isolated Python virtual environment",
    "pip": "runs the pip Python package manager",
    "unittest": "runs Python unit tests",
    "pytest": "runs Python pytest suites",
    "base64": "encodes or decodes Base64 data",
    "zipfile": "creates, lists, or extracts ZIP archives",
    "tarfile": "creates, lists, or extracts tar archives",
    "py_compile": "syntax-checks and compiles Python files to bytecode",
    "site": "prints Python environment search paths",
    "sysconfig": "prints Python build and platform configuration",
}


def _explain_python_ast(code: str) -> DslAnalysis:
    if len(code) > 32_768 or "\x00" in code:
        return DslAnalysis("interpreter", "Runs a large or binary-containing inline Python snippet.", impact=2)
    try:
        tree = py_ast.parse(code)
    except SyntaxError:
        return DslAnalysis("interpreter", "Runs an inline Python snippet (could not parse cleanly as Python AST).", impact=2)

    imports: set[str] = set()
    calls: set[str] = set()
    urls: list[str] = []
    paths: list[str] = []
    nodes_seen = 0
    for node in py_ast.walk(tree):
        nodes_seen += 1
        if nodes_seen > 2048:
            break
        if isinstance(node, py_ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, py_ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
        elif isinstance(node, py_ast.Call):
            if isinstance(node.func, py_ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, py_ast.Attribute):
                calls.add(node.func.attr)
        elif isinstance(node, py_ast.Constant) and isinstance(node.value, str):
            val = node.value
            if val.startswith(("http://", "https://", "ftp://")) and len(urls) < 6:
                urls.append(val)
            elif val.startswith(("/", "~/", ".")) and len(val) < 120 and len(paths) < 6:
                paths.append(val)

    actions: list[str] = []
    risk_notes: list[str] = []
    impact = 1
    is_threat = False

    if calls & {"eval", "exec", "compile", "__import__"}:
        actions.append("dynamically evaluates or executes code")
        risk_notes.append("Uses dynamic Python code evaluation (`eval`/`exec`).")
        impact = max(impact, 3)
        is_threat = True
    has_exec = bool(
        imports & {"subprocess", "pty"}
        or calls & {
            "system", "popen", "Popen", "run", "call", "check_output", "check_call",
            "getoutput", "getstatusoutput", "spawn", "fork", "forkexec", "fork_exec",
            "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
            "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
            "posix_spawn", "posix_spawnp",
        }
    )
    has_net = bool(imports & {"socket", "urllib", "requests", "http", "ftplib", "smtplib"} or urls)
    if has_exec:
        actions.append("spawns external system commands")
        risk_notes.append("Spawns external system commands from inline Python (`subprocess`/`pty`/`os`).")
        impact = max(impact, 2)
    if has_net:
        actions.append("performs network communication" + (f" with `{_safe(urls[0], 64)}`" if urls else ""))
        impact = max(impact, 2)
    if has_exec and has_net:
        risk_notes.append("Combines network communication with subprocess/shell execution (reverse-shell / downloader risk).")
        impact = max(impact, 3)
        is_threat = True
    if imports & {"base64", "zlib", "gzip", "codecs", "binascii"} or calls & {"b64decode", "fromhex", "decompress"}:
        actions.append("decodes or decompresses encoded data")
    if calls & {"open", "write_text", "write_bytes", "unlink", "rmtree", "remove", "rename"}:
        actions.append("reads or modifies local files")
    if imports & {"json", "yaml", "csv", "re", "math", "datetime", "hashlib"} and not actions:
        actions.append(f"processes data using {', '.join(sorted(imports & {'json', 'yaml', 'csv', 're', 'math', 'datetime', 'hashlib'})[:3])}")
    if "print" in calls and not actions:
        actions.append("computes and prints a value to standard output")
        impact = 0

    if not actions:
        summary = "Runs an inline Python expression."
    else:
        summary = "Runs inline Python code that " + " and ".join(actions[:3]) + "."
    return DslAnalysis(
        dsl_kind="python",
        summary=summary,
        details=actions,
        read_paths=paths,
        urls=urls,
        risk_notes=risk_notes,
        impact=impact,
        is_threat=is_threat,
    )


def explain_inline_interpreter(cmd: str, args: list[str]) -> DslAnalysis:
    b = cmd.rsplit("/", 1)[-1]
    if b.startswith("python"):
        for i, a in enumerate(args):
            if a == "-m" and i + 1 < len(args):
                mod = args[i + 1]
                if any(x in ("-h", "--help") for x in args[i + 2 :]):
                    return DslAnalysis("python", f"Displays help information for Python module `{_safe(mod, 48)}`.", impact=0)
                mod_desc = _PY_STDLIB_MODULE_ROLES.get(mod)
                if mod_desc:
                    return DslAnalysis("python", f"Runs Python module `{_safe(mod, 40)}`, which {mod_desc}.", impact=0 if mod in ("json.tool", "site", "sysconfig", "unittest") else 1)
                return DslAnalysis("python", f"Runs Python module `{_safe(mod, 48)}`.", impact=1)
            if a == "-c" and i + 1 < len(args):
                return _explain_python_ast(args[i + 1])
        pos = [a for a in args if not a.startswith("-")]
        if pos:
            return DslAnalysis("python", f"Runs local Python script `{_safe(pos[0], 80)}`.", read_paths=[pos[0]], impact=1)
        return DslAnalysis("python", f"Starts an interactive `{_safe(b, 20)}` interpreter.", impact=0)

    # Node / Bun / Deno / Perl / Ruby / PHP / Lua inline (delegated to Layer-2 polyglot static unfolder)
    if b.lower() in hs_poly.POLYGLOT_INTERP_BINS:
        poly_rt = hs_poly.analyze_polyglot_interpreter(b, args)
        if poly_rt is not None:
            iocs = poly_rt.get("iocs") or {}
            return DslAnalysis(
                dsl_kind="interpreter",
                summary=str(poly_rt.get("dsl_summary") or f"Runs an inline `{_safe(b, 20)}` snippet."),
                details=list(poly_rt.get("hidden_behaviors") or []),
                read_paths=list(poly_rt.get("files_read") or []),
                urls=list(iocs.get("urls") or []),
                risk_notes=list(poly_rt.get("hidden_behaviors") or []),
                impact=int(poly_rt.get("dsl_impact", 0)),
                is_threat=bool(poly_rt.get("is_threat", False)),
            )

    # Node / Perl / Ruby / PHP / Lua inline
    code = ""
    for i, a in enumerate(args):
        if a in ("-e", "--eval", "-r", "-p", "--print", "eval") and i + 1 < len(args):
            code = args[i + 1]
            break
    if not code:
        pos = [a for a in args if not a.startswith("-")]
        if pos:
            return DslAnalysis("interpreter", f"Runs `{_safe(b, 20)}` script `{_safe(pos[0], 80)}`.", read_paths=[pos[0]], impact=1)
        return DslAnalysis("interpreter", f"Starts `{_safe(b, 20)}`.", impact=0)

    acts: list[str] = []
    impact = 1
    is_threat = False
    if re.search(r"\b(?:child_process|execSync|spawn|system|shell_exec|passthru|os\.execute)\b", code):
        acts.append("spawns system commands")
        impact = 3
        is_threat = True
    if re.search(r"\b(?:fetch|https?|net\.connect|Socket|TCPSocket|LWP|curl_exec|fsockopen)\b", code):
        acts.append("performs network operations")
        impact = max(impact, 2)
    if re.search(r"\b(?:fs\.|readFile|writeFile|File\.|open\(|file_put_contents)\b", code):
        acts.append("reads or writes files")
    if re.search(r"\b(?:JSON\.parse|JSON\.stringify|console\.log|puts|print)\b", code) and not acts:
        acts.append("formats or prints data")
        impact = 0
    summary = (
        f"Runs inline `{_safe(b, 20)}` code that {' and '.join(acts[:3])}."
        if acts
        else f"Runs an inline `{_safe(b, 20)}` snippet."
    )
    return DslAnalysis("interpreter", summary, details=acts, impact=impact, is_threat=is_threat)


def analyze_dsl(dsl_kind: int, cmd: str, args: list[str]) -> DslAnalysis | None:
    """Dispatch to the matching deterministic mini-language analyzer."""
    if dsl_kind == 1:
        return explain_sed(args)
    if dsl_kind == 2:
        return explain_awk(args)
    if dsl_kind == 3:
        return explain_jq(args)
    if dsl_kind == 4:
        return explain_find(args)
    if dsl_kind == 5:
        return explain_chmod_chown(cmd, args)
    if dsl_kind == 7:
        return explain_firewall(cmd, args)
    if dsl_kind == 8:
        return explain_openssl(args)
    if dsl_kind == 9:
        return explain_transfer(cmd, args)
    if dsl_kind == 10:
        return explain_inline_interpreter(cmd, args)
    return None
